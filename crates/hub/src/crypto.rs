//! Token, code and hash primitives.
//!
//! * Access / refresh tokens are 256-bit random values. Only their SHA-256 digest is
//!   stored, so a database leak does not yield usable tokens. Lookup is by digest, so
//!   no secret-dependent comparison happens in application code.
//! * Email codes are stored as `HMAC-SHA256(pepper, salt ‖ email ‖ code)` with a
//!   per-code random salt. The pepper lives only in the process environment, which
//!   makes offline brute force of the 10^6 code space impossible from a DB dump alone.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const ACCESS_TOKEN_PREFIX: &str = "at_";
pub const REFRESH_TOKEN_PREFIX: &str = "rt_";

/// A fresh opaque token: `prefix` + base64url(32 random bytes).
pub fn random_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Digest under which a token is stored and looked up.
pub fn token_digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Uniformly random decimal code of `len` digits (leading zeros allowed).
pub fn numeric_code(len: usize) -> String {
    let mut rng = OsRng;
    (0..len)
        .map(|_| char::from(b'0' + rng.gen_range(0..10u8)))
        .collect()
}

pub fn random_salt() -> Vec<u8> {
    let mut salt = vec![0u8; 16];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn email_code_hash(pepper: &[u8], salt: &[u8], email: &str, code: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(salt);
    mac.update(&[0]);
    mac.update(email.as_bytes());
    mac.update(&[0]);
    mac.update(code.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Constant-time equality for secret-derived byte strings.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_prefixed_unique_and_long() {
        let a = random_token(ACCESS_TOKEN_PREFIX);
        let b = random_token(ACCESS_TOKEN_PREFIX);
        assert!(a.starts_with("at_"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 3 + 43);
    }

    #[test]
    fn numeric_code_shape() {
        for _ in 0..100 {
            let c = numeric_code(6);
            assert_eq!(c.len(), 6);
            assert!(c.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn email_hash_depends_on_every_input() {
        let base = email_code_hash(b"p", b"s", "a@b.cn", "123456");
        assert_ne!(base, email_code_hash(b"q", b"s", "a@b.cn", "123456"));
        assert_ne!(base, email_code_hash(b"p", b"t", "a@b.cn", "123456"));
        assert_ne!(base, email_code_hash(b"p", b"s", "c@b.cn", "123456"));
        assert_ne!(base, email_code_hash(b"p", b"s", "a@b.cn", "123457"));
        assert!(ct_eq(
            &base,
            &email_code_hash(b"p", b"s", "a@b.cn", "123456")
        ));
        assert!(!ct_eq(&base, &base[..31]));
    }
}
