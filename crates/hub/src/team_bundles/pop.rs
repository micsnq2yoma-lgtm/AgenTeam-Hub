//! Independent Ed25519 Device Proof-of-Possession for organization team bundles
//! (domain tag `AT-TB-POP-1`, DB-backed replay protection in `team_bundle_pop_nonces`).

use axum::http::HeaderMap;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Duration;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::clock::Clock;
use crate::error::{ApiError, ErrorCode};
use crate::service::AuthContext;
use crate::store::Store;

pub const POP_DOMAIN: &str = "AT-TB-POP-1";
pub const HEADER_DEVICE_ID: &str = "x-agenteam-device-id";
pub const HEADER_TIMESTAMP: &str = "x-agenteam-timestamp";
pub const HEADER_NONCE: &str = "x-agenteam-nonce";
pub const HEADER_SIGNATURE: &str = "x-agenteam-signature";
pub const HEADER_IF_MATCH: &str = "if-match";
pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";

pub const MAX_CLOCK_SKEW_SECONDS: i64 = 300;
/// Nonce retention window (2x clock skew so a nonce cannot be replayed while its timestamp is valid).
pub const NONCE_TTL_SECONDS: i64 = 600;
pub const NONCE_MIN_HEX_LEN: usize = 16;
pub const NONCE_MAX_HEX_LEN: usize = 64;

/// Build the exact 8-line canonical string signed by the client (no trailing newline).
#[allow(clippy::too_many_arguments)]
pub fn canonical_string(
    method_upper: &str,
    path_with_query: &str,
    timestamp: &str,
    nonce: &str,
    body_sha256_lower_hex: &str,
    if_match: &str,
    idempotency_key: &str,
) -> String {
    format!(
        "{POP_DOMAIN}\n{method_upper}\n{path_with_query}\n{timestamp}\n{nonce}\n{body_sha256_lower_hex}\n{if_match}\n{idempotency_key}"
    )
}

pub fn body_sha256_hex(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

pub fn valid_hex_nonce(nonce: &str) -> bool {
    (NONCE_MIN_HEX_LEN..=NONCE_MAX_HEX_LEN).contains(&nonce.len())
        && nonce.bytes().all(|b| b.is_ascii_hexdigit())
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
    let trimmed = signature_b64url.trim();
    let Ok(raw) = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
    else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw) else {
        return false;
    };
    key.verify(canonical.as_bytes(), &sig).is_ok()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}

/// Verify Device PoP headers, Ed25519 signature, and atomically record nonce in DB.
pub async fn verify_and_consume(
    store: &dyn Store,
    clock: &dyn Clock,
    ctx: &AuthContext,
    method_upper: &str,
    path_with_query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), ApiError> {
    let device_id_str = header_str(headers, HEADER_DEVICE_ID).ok_or_else(|| {
        ApiError::with_message(ErrorCode::InvalidToken, "missing device id header")
    })?;
    let header_device_id = Uuid::parse_str(device_id_str)
        .map_err(|_| ApiError::with_message(ErrorCode::InvalidToken, "invalid device id header"))?;
    if header_device_id != ctx.device_id {
        return Err(ApiError::with_message(
            ErrorCode::InvalidToken,
            "device id does not match access token",
        ));
    }

    let ts_str = header_str(headers, HEADER_TIMESTAMP).ok_or_else(|| {
        ApiError::with_message(ErrorCode::InvalidToken, "missing timestamp header")
    })?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| ApiError::with_message(ErrorCode::InvalidToken, "invalid timestamp header"))?;

    let now = clock.now();
    if (now.timestamp() - ts).abs() > MAX_CLOCK_SKEW_SECONDS {
        return Err(ApiError::with_message(
            ErrorCode::InvalidToken,
            "timestamp outside allowed ±300s window",
        ));
    }

    let nonce = header_str(headers, HEADER_NONCE)
        .ok_or_else(|| ApiError::with_message(ErrorCode::InvalidToken, "missing nonce header"))?;
    if !valid_hex_nonce(nonce) {
        return Err(ApiError::with_message(
            ErrorCode::InvalidToken,
            "nonce must be 16-64 hex characters",
        ));
    }

    let signature = header_str(headers, HEADER_SIGNATURE).ok_or_else(|| {
        ApiError::with_message(ErrorCode::InvalidToken, "missing signature header")
    })?;

    let device = store
        .get_device(ctx.device_id)
        .await?
        .filter(|d| d.user_id == ctx.user_id && d.revoked_at.is_none())
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidToken))?;
    let Some(pubkey) = device.device_pubkey.as_deref() else {
        return Err(ApiError::with_message(
            ErrorCode::InvalidToken,
            "device does not have a registered Ed25519 public key",
        ));
    };

    let if_match = header_str(headers, HEADER_IF_MATCH).unwrap_or("");
    let idempotency_key = header_str(headers, HEADER_IDEMPOTENCY_KEY).unwrap_or("");
    let body_hash = body_sha256_hex(body);
    let canonical = canonical_string(
        method_upper,
        path_with_query,
        ts_str,
        nonce,
        &body_hash,
        if_match,
        idempotency_key,
    );

    if !verify_ed25519_signature(pubkey, &canonical, signature) {
        return Err(ApiError::with_message(
            ErrorCode::InvalidToken,
            "invalid device PoP signature",
        ));
    }

    let expires_at = now + Duration::seconds(NONCE_TTL_SECONDS);
    let fresh = store
        .consume_team_bundle_pop_nonce(ctx.device_id, nonce, expires_at, now)
        .await?;
    if !fresh {
        return Err(ApiError::with_message(
            ErrorCode::InvalidToken,
            "device PoP nonce replay detected",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn canonical_and_signature_match_contract_spec() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let empty_hash = body_sha256_hex(b"");
        assert_eq!(
            empty_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let canonical = canonical_string(
            "GET",
            "/v1/orgs/agenteam-dev/team-bundles?limit=50&offset=0",
            "1797120000",
            "0123456789abcdef0123456789abcdef",
            &empty_hash,
            "",
            "",
        );
        assert_eq!(canonical.split('\n').count(), 8);
        let canonical_non_empty = canonical_string(
            "POST",
            "/v1/orgs/agenteam-dev/team-bundles",
            "1797120000",
            "0123456789abcdef0123456789abcdef",
            &empty_hash,
            "\"1\"",
            "idem-key-1",
        );
        assert_eq!(canonical_non_empty.split('\n').count(), 8);
        assert!(!canonical_non_empty.ends_with('\n'));
        let sig = URL_SAFE_NO_PAD.encode(sk.sign(canonical.as_bytes()).to_bytes());
        assert!(verify_ed25519_signature(
            sk.verifying_key().as_bytes(),
            &canonical,
            &sig
        ));
        assert!(!verify_ed25519_signature(
            sk.verifying_key().as_bytes(),
            &format!("{canonical}x"),
            &sig
        ));
    }

    #[test]
    fn validates_hex_nonce_bounds() {
        assert!(valid_hex_nonce("0123456789abcdef"));
        assert!(valid_hex_nonce("ABCDEF0123456789abcdef0123456789"));
        assert!(!valid_hex_nonce("0123456789abcde")); // 15 chars
        assert!(!valid_hex_nonce("zzzzzzzzzzzzzzzz")); // non-hex
        assert!(!valid_hex_nonce(&"a".repeat(65))); // 65 chars
    }
}
