//! Self-hosted anti-automation challenge (dynamic SHA-256 PoW + Ed25519 Device
//! Proof-of-Possession), subnet normalization, disposable email domain
//! filtering, and keyed HMAC helpers.

use std::net::IpAddr;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::identity::{Identifier, IdentityKind};

pub const CHALLENGE_TTL_SECONDS: i64 = 120;
pub const MIN_POW_DIFFICULTY: u8 = 8;
pub const MAX_POW_DIFFICULTY: u8 = 28;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengePurpose {
    SendCode,
    DeleteAccount,
}

impl ChallengePurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            ChallengePurpose::SendCode => "send_code",
            ChallengePurpose::DeleteAccount => "delete_account",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "send_code" => Some(ChallengePurpose::SendCode),
            "delete_account" => Some(ChallengePurpose::DeleteAccount),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChallengeKind {
    Sms,
    Email,
}

impl ChallengeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChallengeKind::Sms => "sms",
            ChallengeKind::Email => "email",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sms" => Some(ChallengeKind::Sms),
            "email" => Some(ChallengeKind::Email),
            _ => None,
        }
    }

    pub fn identity_kind(self) -> IdentityKind {
        match self {
            ChallengeKind::Sms => IdentityKind::Phone,
            ChallengeKind::Email => IdentityKind::Email,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthChallenge {
    pub id: Uuid,
    pub purpose: ChallengePurpose,
    pub kind: ChallengeKind,
    pub target_hmac: Vec<u8>,
    pub subnet_prefix: String,
    pub device_pubkey: Option<Vec<u8>>,
    pub difficulty: u8,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Keyed HMAC-SHA256 digest of a normalized identifier (used as rate-limit key
/// and challenge target binding without storing raw PII).
pub fn identifier_hmac(pepper: &[u8], domain: &str, kind: IdentityKind, value: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(domain.as_bytes());
    mac.update(&[0]);
    mac.update(kind.as_str().as_bytes());
    mac.update(&[0]);
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Hex-encoded HMAC for text bucket keys (e.g. `target:cd:sms:<hex>`).
pub fn target_bucket_tag(pepper: &[u8], id: &Identifier) -> String {
    hex::encode(identifier_hmac(pepper, "target", id.kind(), id.value()))
}

/// 32-byte anonymous tombstone key stored after `DELETE /v1/me`.
pub fn tombstone_hmac(pepper: &[u8], id: &Identifier) -> Vec<u8> {
    identifier_hmac(pepper, "tombstone", id.kind(), id.value())
}

/// Unkeyed SHA-256 of normalized identifier (what the client passes as
/// `target_sha256` to `POST /v1/auth/challenge`, which Hub re-HMACs with its
/// server pepper before persisting).
pub fn target_sha256_hex(id: &Identifier) -> String {
    hex::encode(Sha256::digest(id.value().as_bytes()))
}

/// Bind a client-supplied lowercase 64-hex `target_sha256` with server pepper.
pub fn challenge_target_hmac_from_sha256(
    pepper: &[u8],
    kind: ChallengeKind,
    target_sha256_hex: &str,
) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(b"challenge-target\0");
    mac.update(kind.as_str().as_bytes());
    mac.update(&[0]);
    mac.update(target_sha256_hex.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Compute the expected challenge target HMAC directly from a verified
/// `Identifier` at `/send` time.
pub fn challenge_target_hmac(pepper: &[u8], kind: ChallengeKind, id: &Identifier) -> Vec<u8> {
    challenge_target_hmac_from_sha256(pepper, kind, &target_sha256_hex(id))
}

pub fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decode a base64 (standard or URL-safe) 32-byte Ed25519 public key.
pub fn decode_device_pubkey(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    let bytes = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()?;
    Some(arr)
}

pub fn pubkey_sha256_hex(pubkey: &[u8]) -> String {
    hex::encode(Sha256::digest(pubkey))
}

/// Count leading zero bits in a 32-byte SHA-256 digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &byte in digest {
        if byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Verify SHA-256 PoW: `leading_zero_bits(SHA256("{challenge_id}:{counter}")) >= difficulty`.
pub fn verify_pow(challenge_id: Uuid, counter: u64, difficulty: u8) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(challenge_id.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(counter.to_string().as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    leading_zero_bits(&digest) >= u32::from(difficulty)
}

/// Deterministic PoW solver (used in tests and benchmarks).
pub fn solve_pow(challenge_id: Uuid, difficulty: u8) -> u64 {
    let mut counter = 0u64;
    loop {
        if verify_pow(challenge_id, counter, difficulty) {
            return counter;
        }
        counter += 1;
    }
}

/// Canonical Ed25519 Device Proof-of-Possession signing payload.
pub fn device_pop_message(
    purpose: ChallengePurpose,
    challenge_id: Uuid,
    kind: ChallengeKind,
    normalized_identifier: &str,
    counter: u64,
) -> String {
    let tag = match purpose {
        ChallengePurpose::SendCode => "hub-send-v1",
        ChallengePurpose::DeleteAccount => "hub-delete-v1",
    };
    format!(
        "{tag}\n{challenge_id}\n{}\n{normalized_identifier}\n{counter}",
        kind.as_str()
    )
}

/// Verify strict Ed25519 Device PoP signature over [`device_pop_message`].
pub fn verify_device_pop(
    pubkey: &[u8; 32],
    purpose: ChallengePurpose,
    challenge_id: Uuid,
    kind: ChallengeKind,
    normalized_identifier: &str,
    counter: u64,
    signature_b64: &str,
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let trimmed = signature_b64.trim();
    let Ok(raw) = STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
    else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&raw) else {
        return false;
    };
    let msg = device_pop_message(
        purpose,
        challenge_id,
        kind,
        normalized_identifier,
        counter,
    );
    vk.verify_strict(msg.as_bytes(), &sig).is_ok()
}

/// Collapse an IP address to its anti-proxy-pool aggregation subnet:
/// `/24` for IPv4, `/48` for IPv6.
pub fn subnet_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}::/48")
        }
    }
}

/// Mainland China virtual carrier prefixes (165 / 170 / 171) carry higher
/// SMS-bombing risk and use a tighter daily send cap.
pub fn is_virtual_carrier_phone(normalized_phone: &str) -> bool {
    let digits = normalized_phone
        .strip_prefix("+86")
        .unwrap_or(normalized_phone);
    digits.starts_with("165") || digits.starts_with("170") || digits.starts_with("171")
}

/// Extract normalized domain part from an email address.
pub fn email_domain(normalized_email: &str) -> Option<&str> {
    let (_, domain) = normalized_email.rsplit_once('@')?;
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

/// Built-in high-volume disposable / throwaway email domains blocked even
/// before dynamic PG `blocked_email_domains` entries are added.
const BUILTIN_DISPOSABLE_EMAIL_DOMAINS: &[&str] = &[
    "10minutemail.com",
    "10minutemail.net",
    "20minutemail.com",
    "bccto.me",
    "chacuo.net",
    "dispostable.com",
    "dropmail.me",
    "emailondeck.com",
    "fakeinbox.com",
    "getairmail.com",
    "getnada.com",
    "guerrillamail.biz",
    "guerrillamail.com",
    "guerrillamail.de",
    "guerrillamail.net",
    "guerrillamail.org",
    "guerrillamailblock.com",
    "harakirimail.com",
    "inboxbear.com",
    "linshiyouxiang.net",
    "mailcatch.com",
    "maildrop.cc",
    "mailinator.com",
    "mailinator.net",
    "mailnesia.com",
    "mintemail.com",
    "moakt.com",
    "mohmal.com",
    "mytemp.email",
    "sharklasers.com",
    "spam4.me",
    "spambox.us",
    "temp-mail.io",
    "temp-mail.org",
    "tempmail.com",
    "tempmail.de",
    "tempmail.net",
    "tempmailo.com",
    "throwawaymail.com",
    "tmpmail.net",
    "tmpmail.org",
    "trashmail.com",
    "trashmail.me",
    "trashmail.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
];

pub fn is_builtin_disposable_domain(domain: &str) -> bool {
    let lower = domain.trim().to_ascii_lowercase();
    BUILTIN_DISPOSABLE_EMAIL_DOMAINS.iter().any(|&blocked| {
        lower == blocked || lower.ends_with(&format!(".{blocked}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn pow_solve_and_verify_roundtrip() {
        let id = Uuid::new_v4();
        let counter = solve_pow(id, 12);
        assert!(verify_pow(id, counter, 12));
        assert!(!verify_pow(Uuid::new_v4(), counter, 12));
    }

    #[test]
    fn device_pop_verifies_exact_payload() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let cid = Uuid::new_v4();
        let msg = device_pop_message(
            ChallengePurpose::SendCode,
            cid,
            ChallengeKind::Sms,
            "+8613812345678",
            42,
        );
        let sig = STANDARD.encode(sk.sign(msg.as_bytes()).to_bytes());
        assert!(verify_device_pop(
            &pk,
            ChallengePurpose::SendCode,
            cid,
            ChallengeKind::Sms,
            "+8613812345678",
            42,
            &sig
        ));
        assert!(!verify_device_pop(
            &pk,
            ChallengePurpose::SendCode,
            cid,
            ChallengeKind::Sms,
            "+8613812345679",
            42,
            &sig
        ));
        assert!(!verify_device_pop(
            &pk,
            ChallengePurpose::SendCode,
            cid,
            ChallengeKind::Sms,
            "+8613812345678",
            43,
            &sig
        ));
    }

    #[test]
    fn subnet_and_virtual_carrier_and_disposable_checks() {
        assert_eq!(
            subnet_prefix("203.0.113.42".parse().unwrap()),
            "203.0.113.0/24"
        );
        assert_eq!(
            subnet_prefix("2001:db8:abcd:1::5".parse().unwrap()),
            "2001:db8:abcd::/48"
        );
        assert!(is_virtual_carrier_phone("+8617012345678"));
        assert!(is_virtual_carrier_phone("+8617112345678"));
        assert!(is_virtual_carrier_phone("+8616512345678"));
        assert!(!is_virtual_carrier_phone("+8613812345678"));
        assert!(is_builtin_disposable_domain("mailinator.com"));
        assert!(is_builtin_disposable_domain("sub.yopmail.com"));
        assert!(!is_builtin_disposable_domain("example.com"));
    }
}
