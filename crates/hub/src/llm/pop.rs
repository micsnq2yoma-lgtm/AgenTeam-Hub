//! Device Proof-of-Possession for the LLM proxy.
//!
//! Every proxied request must be signed by the Ed25519 key that the client
//! registered with `POST /v1/auth/*` and that Hub stores in
//! `devices.device_pubkey`. A stolen `at_...` access token is useless without the
//! private key, which never leaves the OS keychain.

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Allowed clock skew for `X-Hub-Timestamp`.
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 60;
/// How long a nonce is remembered to block replay.
pub const NONCE_TTL_SECONDS: u64 = 120;
pub const NONCE_MIN_LEN: usize = 16;
pub const NONCE_MAX_LEN: usize = 64;

/// The four security headers of a signed request.
#[derive(Clone, Debug)]
pub struct PopHeaders<'a> {
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub body_sha256: &'a str,
    pub signature: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopError {
    MissingHeader,
    TimestampOutOfWindow,
    BadNonce,
    BodyHashMismatch,
    BadSignature,
    Replay,
}

impl PopError {
    pub fn as_str(self) -> &'static str {
        match self {
            PopError::MissingHeader => "missing PoP header",
            PopError::TimestampOutOfWindow => "timestamp outside the allowed window",
            PopError::BadNonce => "malformed nonce",
            PopError::BodyHashMismatch => "body hash mismatch",
            PopError::BadSignature => "signature does not verify",
            PopError::Replay => "nonce already used",
        }
    }
}

/// The canonical string signed by the client. Line endings are `\n` and the
/// path is the static route template with the organization slug substituted.
pub fn canonical_string(
    method: &str,
    path: &str,
    timestamp: &str,
    nonce: &str,
    body_sha256: &str,
) -> String {
    format!("{method}\n{path}\n{timestamp}\n{nonce}\n{body_sha256}")
}

/// Lowercase hex SHA-256 of the raw request body.
pub fn body_sha256(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// Validate the timestamp, nonce shape and body hash. Nonce replay is checked
/// separately by the caller's in-memory cache.
pub fn check_envelope(
    headers: &PopHeaders<'_>,
    body: &[u8],
    now_unix: i64,
) -> Result<(), PopError> {
    let timestamp: i64 = headers
        .timestamp
        .trim()
        .parse()
        .map_err(|_| PopError::TimestampOutOfWindow)?;
    if now_unix.abs_diff(timestamp) > MAX_CLOCK_SKEW_SECONDS as u64 {
        return Err(PopError::TimestampOutOfWindow);
    }
    if !valid_nonce(headers.nonce) {
        return Err(PopError::BadNonce);
    }
    let expected = body_sha256(body);
    let provided = headers.body_sha256.trim().to_ascii_lowercase();
    if expected.len() != provided.len()
        || expected.as_bytes().ct_eq(provided.as_bytes()).unwrap_u8() != 1
    {
        return Err(PopError::BodyHashMismatch);
    }
    Ok(())
}

/// Verify the Ed25519 signature over `canonical` with the device public key.
pub fn verify_signature(
    device_pubkey: &[u8],
    canonical: &str,
    signature_b64url: &str,
) -> Result<(), PopError> {
    let key_bytes: [u8; 32] = device_pubkey
        .try_into()
        .map_err(|_| PopError::BadSignature)?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| PopError::BadSignature)?;
    let raw = decode_signature(signature_b64url)?;
    let signature = Signature::from_slice(&raw).map_err(|_| PopError::BadSignature)?;
    key.verify(canonical.as_bytes(), &signature)
        .map_err(|_| PopError::BadSignature)
}

fn decode_signature(value: &str) -> Result<Vec<u8>, PopError> {
    URL_SAFE_NO_PAD
        .decode(value.trim())
        .or_else(|_| URL_SAFE.decode(value.trim()))
        .map_err(|_| PopError::BadSignature)
}

fn valid_nonce(nonce: &str) -> bool {
    let len = nonce.len();
    (NONCE_MIN_LEN..=NONCE_MAX_LEN).contains(&len)
        && nonce
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'"')
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const PATH: &str = "/v1/orgs/eentmzk/llm/anthropic/v1/messages";

    fn signed() -> (SigningKey, String, String, String) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let body = br#"{"model":"deepseek-chat","stream":true}"#;
        let digest = body_sha256(body);
        let nonce = "0f9a4c1d8e2b7a6350c4d1e2".to_string();
        let canonical = canonical_string("POST", PATH, "1767225600", &nonce, &digest);
        let sig = URL_SAFE_NO_PAD.encode(key.sign(canonical.as_bytes()).to_bytes());
        (key, digest, nonce, sig)
    }

    #[test]
    fn verifies_a_correctly_signed_request() {
        let (key, digest, nonce, sig) = signed();
        let headers = PopHeaders {
            timestamp: "1767225600",
            nonce: &nonce,
            body_sha256: &digest,
            signature: &sig,
        };
        let body = br#"{"model":"deepseek-chat","stream":true}"#;
        check_envelope(&headers, body, 1767225600 + 30).unwrap();
        verify_signature(
            key.verifying_key().as_bytes(),
            &canonical_string("POST", PATH, "1767225600", &nonce, &digest),
            &sig,
        )
        .unwrap();
    }

    #[test]
    fn rejects_tampering_and_stale_requests() {
        let (key, digest, nonce, sig) = signed();
        let body = br#"{"model":"deepseek-chat","stream":true}"#;
        let headers = PopHeaders {
            timestamp: "1767225600",
            nonce: &nonce,
            body_sha256: &digest,
            signature: &sig,
        };
        assert_eq!(
            check_envelope(&headers, body, 1767225600 + 61),
            Err(PopError::TimestampOutOfWindow)
        );
        assert_eq!(
            check_envelope(&headers, br#"{"model":"other","stream":true}"#, 1767225600),
            Err(PopError::BodyHashMismatch)
        );
        assert_eq!(
            check_envelope(
                &PopHeaders {
                    nonce: "short",
                    ..headers.clone()
                },
                body,
                1767225600
            ),
            Err(PopError::BadNonce)
        );
        let other = canonical_string("POST", PATH, "1767225600", &nonce, &digest) + "x";
        assert_eq!(
            verify_signature(key.verifying_key().as_bytes(), &other, &sig),
            Err(PopError::BadSignature)
        );
        assert_eq!(
            verify_signature(
                &[9u8; 32],
                &canonical_string("POST", PATH, "1767225600", &nonce, &digest),
                &sig
            ),
            Err(PopError::BadSignature)
        );
    }

    #[test]
    fn base64url_without_padding_is_accepted_alongside_padded_form() {
        let (key, digest, nonce, sig) = signed();
        let canonical = canonical_string("POST", PATH, "1767225600", &nonce, &digest);
        let padded = URL_SAFE.encode(
            URL_SAFE_NO_PAD
                .decode(sig.as_bytes())
                .expect("valid base64url"),
        );
        verify_signature(key.verifying_key().as_bytes(), &canonical, &padded).unwrap();
    }
}
