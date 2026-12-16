//! `AT-UPD-POP-1` Device Proof-of-Possession for desktop update endpoints.
//!
//! The canonical string is exactly 8 LF-separated lines with no trailing
//! newline:
//!
//! ```text
//! AT-UPD-POP-1
//! {METHOD}
//! {PATH_AND_QUERY}
//! {TIMESTAMP}
//! {NONCE}
//! {BODY_SHA256_HEX}
//! {DEVICE_ID}
//! {PURPOSE}
//! ```

use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Duration;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::service::{AuthContext, AuthService};
use crate::user_agent::extract_app_version;

use super::{DesktopError, DesktopUpdatesService};

pub const POP_DOMAIN: &str = "AT-UPD-POP-1";
pub const HEADER_DEVICE_ID: &str = "x-agenteam-device-id";
pub const HEADER_POP_VERSION: &str = "x-agenteam-pop-version";
pub const HEADER_PURPOSE: &str = "x-agenteam-pop-purpose";
pub const HEADER_TIMESTAMP: &str = "x-agenteam-timestamp";
pub const HEADER_NONCE: &str = "x-agenteam-nonce";
pub const HEADER_SIGNATURE: &str = "x-agenteam-signature";

pub const MAX_CLOCK_SKEW_SECONDS: i64 = 300;
/// Nonce retention window (2x clock skew so a nonce cannot be replayed while
/// its timestamp is still within the accepted window).
pub const NONCE_TTL_SECONDS: i64 = 600;
pub const MIN_NONCE_LEN: usize = 16;
pub const MAX_NONCE_LEN: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PopPurpose {
    Eligibility,
    BetaCheck,
    AuthorizeInstall,
}

impl PopPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            PopPurpose::Eligibility => "eligibility",
            PopPurpose::BetaCheck => "beta-check",
            PopPurpose::AuthorizeInstall => "authorize-install",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "eligibility" => Some(PopPurpose::Eligibility),
            "beta-check" => Some(PopPurpose::BetaCheck),
            "authorize-install" => Some(PopPurpose::AuthorizeInstall),
            _ => None,
        }
    }
}

/// Build the exact 8-line canonical string signed by the device.
pub fn canonical_string(
    method_upper: &str,
    path_and_query: &str,
    timestamp: &str,
    nonce: &str,
    body_sha256_lower_hex: &str,
    device_id: &str,
    purpose: &str,
) -> String {
    format!(
        "{POP_DOMAIN}\n{method_upper}\n{path_and_query}\n{timestamp}\n{nonce}\n{body_sha256_lower_hex}\n{device_id}\n{purpose}"
    )
}

pub fn body_sha256_hex(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

pub fn valid_nonce(nonce: &str) -> bool {
    (MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict unpadded Base64url decoding for a 64-byte Ed25519 signature.
/// Padding (`=`) and standard Base64 (`+`, `/`) are rejected.
fn decode_signature(signature_b64url: &str) -> Option<Vec<u8>> {
    if signature_b64url.is_empty() || signature_b64url.contains('=') {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(signature_b64url).ok()?;
    (raw.len() == 64).then_some(raw)
}

/// Decimal Unix seconds with no `+`, fractional part, or whitespace.
fn parse_timestamp(raw: &str) -> Option<i64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok()
}

pub fn verify_ed25519_signature(
    device_pubkey: &[u8],
    canonical: &str,
    signature_b64url: &str,
) -> bool {
    let Ok(key_bytes) = <[u8; 32]>::try_from(device_pubkey) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Some(raw) = decode_signature(signature_b64url) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw) else {
        return false;
    };
    key.verify(canonical.as_bytes(), &sig).is_ok()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Verify the session Bearer token, device/User binding, PoP headers,
/// Ed25519 signature and atomically consume the nonce.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_request(
    auth: &AuthService,
    service: &DesktopUpdatesService,
    method_upper: &str,
    path_with_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    expected_purpose: PopPurpose,
) -> Result<AuthContext, DesktopError> {
    let token = bearer_token(headers).ok_or_else(DesktopError::unauthorized)?;
    let app_version = extract_app_version(headers);
    let ctx = auth
        .authenticate_with_app_version(token, app_version)
        .await
        .map_err(|_| DesktopError::unauthorized())?;

    // Step 2: all PoP headers present and syntactically valid. Every PoP
    // failure is reported uniformly as 401 POP_INVALID.
    let version = header_str(headers, HEADER_POP_VERSION).ok_or_else(DesktopError::pop_invalid)?;
    if version != POP_DOMAIN {
        return Err(DesktopError::pop_invalid());
    }

    let purpose_raw = header_str(headers, HEADER_PURPOSE).ok_or_else(DesktopError::pop_invalid)?;
    let purpose = PopPurpose::parse(purpose_raw).ok_or_else(DesktopError::pop_invalid)?;
    if purpose != expected_purpose {
        return Err(DesktopError::pop_invalid());
    }

    let device_id_raw =
        header_str(headers, HEADER_DEVICE_ID).ok_or_else(DesktopError::pop_invalid)?;
    let device_id = Uuid::parse_str(device_id_raw).map_err(|_| DesktopError::pop_invalid())?;

    let timestamp_raw =
        header_str(headers, HEADER_TIMESTAMP).ok_or_else(DesktopError::pop_invalid)?;
    let timestamp = parse_timestamp(timestamp_raw).ok_or_else(DesktopError::pop_invalid)?;

    let nonce = header_str(headers, HEADER_NONCE).ok_or_else(DesktopError::pop_invalid)?;
    if !valid_nonce(nonce) {
        return Err(DesktopError::pop_invalid());
    }

    let signature = header_str(headers, HEADER_SIGNATURE).ok_or_else(DesktopError::pop_invalid)?;
    if decode_signature(signature).is_none() {
        return Err(DesktopError::pop_invalid());
    }

    // Step 3: timestamp window.
    let now = service.clock.now();
    let now_ts = now.timestamp();
    if timestamp < now_ts - MAX_CLOCK_SKEW_SECONDS || timestamp > now_ts + MAX_CLOCK_SKEW_SECONDS {
        return Err(DesktopError::pop_invalid());
    }

    // Step 4: real-time device check: registered, belongs to the
    // authenticated user, not revoked, and carries an Ed25519 public key.
    let device = service
        .store
        .get_device(device_id)
        .await
        .map_err(DesktopError::from_store_error)?;
    let device = device
        .filter(|d| d.user_id == ctx.user_id && d.revoked_at.is_none())
        .ok_or_else(DesktopError::pop_invalid)?;
    let Some(pubkey) = device.device_pubkey.as_deref() else {
        return Err(DesktopError::pop_invalid());
    };

    // Step 5: verify Ed25519 signature over the canonical 8-line string.
    let body_hash = body_sha256_hex(body);
    let canonical = canonical_string(
        method_upper,
        path_with_query,
        timestamp_raw,
        nonce,
        &body_hash,
        device_id_raw,
        purpose.as_str(),
    );
    if !verify_ed25519_signature(pubkey, &canonical, signature) {
        return Err(DesktopError::pop_invalid());
    }

    // Step 6: atomic nonce consumption (replay/concurrency protection).
    let expires_at = now + Duration::seconds(NONCE_TTL_SECONDS);
    let fresh = service
        .store
        .consume_desktop_update_pop_nonce(device_id, nonce, expires_at, now)
        .await
        .map_err(DesktopError::from_store_error)?;
    if !fresh {
        return Err(DesktopError::pop_invalid());
    }
    Ok(ctx)
}

/// Real-time membership check against the configured developer organization
/// (default `agenteam-dev`).
pub async fn is_active_beta_member(
    service: &DesktopUpdatesService,
    user_id: Uuid,
) -> Result<bool, DesktopError> {
    let membership = service
        .store
        .resolve_team_membership_by_slug(&service.config.org_slug, user_id)
        .await
        .map_err(DesktopError::from_store_error)?;
    Ok(membership.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn canonical_matches_contract_exactly() {
        let empty = body_sha256_hex(b"");
        assert_eq!(
            empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let canonical = canonical_string(
            "GET",
            "/v1/desktop-updates/beta/latest/windows-x86_64?current_version=0.8.15",
            "1800000000",
            "0123456789abcdef",
            &empty,
            "11111111-1111-4111-8111-111111111111",
            "beta-check",
        );
        assert_eq!(canonical.split('\n').count(), 8);
        assert!(!canonical.ends_with('\n'));
        assert_eq!(
            canonical,
            "AT-UPD-POP-1\nGET\n/v1/desktop-updates/beta/latest/windows-x86_64?current_version=0.8.15\n1800000000\n0123456789abcdef\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n11111111-1111-4111-8111-111111111111\nbeta-check"
        );
    }

    #[test]
    fn signature_verifies_and_tampering_fails() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let canonical = canonical_string(
            "POST",
            "/v1/desktop-updates/beta/authorize-install",
            "1800000000",
            "0123456789abcdef",
            &body_sha256_hex(br#"{"release_id":"rel-1"}"#),
            "11111111-1111-4111-8111-111111111111",
            "authorize-install",
        );
        let sig = URL_SAFE_NO_PAD.encode(sk.sign(canonical.as_bytes()).to_bytes());
        assert!(verify_ed25519_signature(
            sk.verifying_key().as_bytes(),
            &canonical,
            &sig
        ));
        assert!(!verify_ed25519_signature(
            sk.verifying_key().as_bytes(),
            &format!("{canonical}\n"),
            &sig
        ));
    }

    #[test]
    fn nonce_and_purpose_validation() {
        assert!(valid_nonce("0123456789abcdef"));
        assert!(valid_nonce(&"a".repeat(MAX_NONCE_LEN)));
        assert!(!valid_nonce(""));
        assert!(!valid_nonce("0123456789abcde"));
        assert!(!valid_nonce(&"a".repeat(MAX_NONCE_LEN + 1)));
        assert!(!valid_nonce("0123456789ABCDEF"));
        assert!(!valid_nonce("nonce-0123456789abcdef"));
        assert!(!valid_nonce("has space"));
        assert!(!valid_nonce("line\nbreak"));
        assert_eq!(
            PopPurpose::parse("eligibility"),
            Some(PopPurpose::Eligibility)
        );
        assert_eq!(PopPurpose::parse("beta-check"), Some(PopPurpose::BetaCheck));
        assert_eq!(
            PopPurpose::parse("authorize-install"),
            Some(PopPurpose::AuthorizeInstall)
        );
        assert_eq!(PopPurpose::parse("admin"), None);
    }

    // RFC 8032 test vector 1 seed; test-only fixture, never used in production.
    const VECTOR_SEED_HEX: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const VECTOR_PUBKEY_HEX: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const VECTOR_PUBKEY_B64URL: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    fn vector_signing_key() -> SigningKey {
        let seed: [u8; 32] = hex::decode(VECTOR_SEED_HEX).unwrap().try_into().unwrap();
        let sk = SigningKey::from_bytes(&seed);
        assert_eq!(
            hex::encode(sk.verifying_key().as_bytes()),
            VECTOR_PUBKEY_HEX
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes()),
            VECTOR_PUBKEY_B64URL
        );
        sk
    }

    #[test]
    fn contract_vector_v1_beta_check_matches_byte_for_byte() {
        let sk = vector_signing_key();
        let canonical = canonical_string(
            "GET",
            "/v1/desktop-updates/beta/latest/windows-x86_64?current_version=0.8.14",
            "1797310800",
            "0123456789abcdef0123456789abcdef",
            &body_sha256_hex(b""),
            "11111111-2222-4333-8444-555555555555",
            "beta-check",
        );
        assert_eq!(canonical.len(), 243);
        assert_eq!(canonical.split('\n').count(), 8);
        assert!(!canonical.ends_with('\n'));
        let sig = URL_SAFE_NO_PAD.encode(sk.sign(canonical.as_bytes()).to_bytes());
        assert_eq!(
            sig,
            "nEJtKBOVMglp2zG7Rs6mL4EK_DuXyB1UPhRF__ky5wcrZjNTIR9iJZsahT1u-LpfCKpVsdrBoyG0gCyiwW9FCQ"
        );
        let vk = sk.verifying_key();
        assert!(verify_ed25519_signature(vk.as_bytes(), &canonical, &sig));
        // Padded Base64url signatures are rejected.
        assert!(!verify_ed25519_signature(
            vk.as_bytes(),
            &canonical,
            &format!("{sig}==")
        ));
        // Tampered query string fails verification.
        let tampered = canonical_string(
            "GET",
            "/v1/desktop-updates/beta/latest/windows-x86_64?current_version=0.8.15",
            "1797310800",
            "0123456789abcdef0123456789abcdef",
            &body_sha256_hex(b""),
            "11111111-2222-4333-8444-555555555555",
            "beta-check",
        );
        assert_ne!(tampered, canonical);
        assert!(!verify_ed25519_signature(vk.as_bytes(), &tampered, &sig));
        // Non-hex nonce fails validation.
        assert!(!valid_nonce("nonce-not-hex-0000"));
        assert!(!valid_nonce("0123456789abcdef0123456789abcdeZ"));
    }

    #[test]
    fn contract_vector_v2_authorize_install_matches_byte_for_byte() {
        let sk = vector_signing_key();
        let body = br#"{"release_id":"rel_01j9z3k4m5n6p7q8r9s0t1u2v3","target":"windows-x86_64","version":"0.8.16","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;
        assert_eq!(body.len(), 168);
        let body_hash = body_sha256_hex(body);
        assert_eq!(
            body_hash,
            "ff01053e2353fcf491adf9e6f3a51fca2d5977c7893530d74dc636f7c6815080"
        );
        let canonical = canonical_string(
            "POST",
            "/v1/desktop-updates/beta/authorize-install",
            "1797310805",
            "fedcba9876543210fedcba9876543210",
            &body_hash,
            "11111111-2222-4333-8444-555555555555",
            "authorize-install",
        );
        assert_eq!(canonical.len(), 224);
        assert_eq!(canonical.split('\n').count(), 8);
        assert!(!canonical.ends_with('\n'));
        let sig = URL_SAFE_NO_PAD.encode(sk.sign(canonical.as_bytes()).to_bytes());
        assert_eq!(
            sig,
            "GT2Jf372kTm7jJ8F-_ftE0ABotcU3F1MrIJjHrlZqWvFVL6KbDweM1FAJ8EIAvPsy7AziTyUYgPSrQNSv5EABQ"
        );
        let expected_hex = "193d897f7ef69139bb8c9f05fbf7ed134001a2d714dc5d4cac82631eb959a96bc554be8a6c3c1e33514027c10802f3eccbb033893c946203d2ad0352bf910005";
        let raw = URL_SAFE_NO_PAD.decode(&sig).unwrap();
        assert_eq!(hex::encode(&raw), expected_hex);
        let vk = sk.verifying_key();
        assert!(verify_ed25519_signature(vk.as_bytes(), &canonical, &sig));
        assert!(!verify_ed25519_signature(
            vk.as_bytes(),
            &canonical,
            &format!("{sig}=")
        ));
        // A signature missing its last character fails.
        assert!(!verify_ed25519_signature(
            vk.as_bytes(),
            &canonical,
            &sig[..sig.len() - 1]
        ));
    }
}
