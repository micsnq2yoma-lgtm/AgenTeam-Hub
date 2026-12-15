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
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Duration;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::service::{AuthContext, AuthService};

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
pub const MAX_NONCE_LEN: usize = 128;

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
    !nonce.is_empty() && nonce.len() <= MAX_NONCE_LEN && nonce.bytes().all(|b| b.is_ascii_graphic())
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
    let ctx = auth
        .authenticate(token)
        .await
        .map_err(|_| DesktopError::unauthorized())?;

    let version = header_str(headers, HEADER_POP_VERSION).ok_or_else(DesktopError::unauthorized)?;
    if version != POP_DOMAIN {
        return Err(DesktopError::unauthorized());
    }

    let purpose_raw = header_str(headers, HEADER_PURPOSE).ok_or_else(DesktopError::unauthorized)?;
    let purpose = PopPurpose::parse(purpose_raw).ok_or_else(DesktopError::unauthorized)?;
    if purpose != expected_purpose {
        return Err(DesktopError::unauthorized());
    }

    let device_id_raw =
        header_str(headers, HEADER_DEVICE_ID).ok_or_else(DesktopError::unauthorized)?;
    let device_id = Uuid::parse_str(device_id_raw).map_err(|_| DesktopError::unauthorized())?;

    let timestamp_raw =
        header_str(headers, HEADER_TIMESTAMP).ok_or_else(DesktopError::unauthorized)?;
    let timestamp: i64 = timestamp_raw
        .parse()
        .map_err(|_| DesktopError::unauthorized())?;
    let now = service.clock.now();
    let now_ts = now.timestamp();
    if timestamp < now_ts - MAX_CLOCK_SKEW_SECONDS || timestamp > now_ts + MAX_CLOCK_SKEW_SECONDS {
        return Err(DesktopError::unauthorized());
    }

    let nonce = header_str(headers, HEADER_NONCE).ok_or_else(DesktopError::unauthorized)?;
    if !valid_nonce(nonce) {
        return Err(DesktopError::unauthorized());
    }

    let signature = header_str(headers, HEADER_SIGNATURE)
        .filter(|s| !s.is_empty())
        .ok_or_else(DesktopError::unauthorized)?;

    // Real-time device check: registered, belongs to the authenticated user,
    // not revoked, and carries an Ed25519 public key.
    let device = service
        .store
        .get_device(device_id)
        .await
        .map_err(DesktopError::from_store_error)?;
    let device = device
        .filter(|d| d.user_id == ctx.user_id && d.revoked_at.is_none())
        .ok_or_else(DesktopError::unauthorized)?;
    let Some(pubkey) = device.device_pubkey.as_deref() else {
        return Err(DesktopError::unauthorized());
    };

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
        return Err(DesktopError::unauthorized());
    }

    let expires_at = now + Duration::seconds(NONCE_TTL_SECONDS);
    let fresh = service
        .store
        .consume_desktop_update_pop_nonce(device_id, nonce, expires_at, now)
        .await
        .map_err(DesktopError::from_store_error)?;
    if !fresh {
        return Err(DesktopError::unauthorized());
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
            "nonce-0123456789abcdef",
            &empty,
            "11111111-1111-4111-8111-111111111111",
            "beta-check",
        );
        assert_eq!(canonical.split('\n').count(), 8);
        assert!(!canonical.ends_with('\n'));
        assert_eq!(
            canonical,
            "AT-UPD-POP-1\nGET\n/v1/desktop-updates/beta/latest/windows-x86_64?current_version=0.8.15\n1800000000\nnonce-0123456789abcdef\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n11111111-1111-4111-8111-111111111111\nbeta-check"
        );
    }

    #[test]
    fn signature_verifies_and_tampering_fails() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let canonical = canonical_string(
            "POST",
            "/v1/desktop-updates/beta/authorize-install",
            "1800000000",
            "nonce-abc",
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
        assert!(valid_nonce("nonce-123"));
        assert!(valid_nonce(&"a".repeat(MAX_NONCE_LEN)));
        assert!(!valid_nonce(""));
        assert!(!valid_nonce(&"a".repeat(MAX_NONCE_LEN + 1)));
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
}
