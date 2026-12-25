//! AES-256-GCM custody for upstream API keys.
//!
//! The master key never leaves the process: it is read from the environment on
//! startup into `Zeroizing` memory, and the database only ever sees a 12-byte
//! random nonce, the ciphertext and a 16-bit fingerprint of the key that sealed
//! it. Ciphertexts are bound to their tenant and vendor through the AEAD
//! associated data, so a copied row cannot be replayed for another team.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context as _};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// A freshly sealed secret, ready to store.
pub struct SealedSecret {
    pub key_version: i16,
    pub nonce: [u8; NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

/// Current and (optionally) previous master keys. The previous key exists so an
/// operator can rotate without downtime; every stored row names the key that
/// sealed it.
pub struct MasterKey {
    current: Zeroizing<[u8; KEY_BYTES]>,
    previous: Option<Zeroizing<[u8; KEY_BYTES]>>,
}

impl MasterKey {
    /// Load `current_env` and, when present, `previous_env`. `Ok(None)` means the
    /// gateway is not configured and must stay disabled.
    pub fn from_env(current_env: &str, previous_env: &str) -> anyhow::Result<Option<Self>> {
        let Some(current) = read_key(current_env)? else {
            return Ok(None);
        };
        let previous = read_key(previous_env)?;
        Ok(Some(MasterKey {
            current: Zeroizing::new(current),
            previous: previous.map(Zeroizing::new),
        }))
    }

    /// Test/CLI constructor from a base64-encoded 32-byte key.
    pub fn from_base64(encoded: &str) -> anyhow::Result<Self> {
        let current = parse_key(encoded)?;
        Ok(MasterKey {
            current: Zeroizing::new(current),
            previous: None,
        })
    }

    /// Build from raw bytes (tests).
    pub fn from_bytes(current: [u8; KEY_BYTES], previous: Option<[u8; KEY_BYTES]>) -> Self {
        MasterKey {
            current: Zeroizing::new(current),
            previous: previous.map(Zeroizing::new),
        }
    }

    pub fn seal_route(
        &self,
        id: Uuid,
        endpoint: Uuid,
        url: &str,
        secret: &str,
    ) -> anyhow::Result<SealedSecret> {
        self.encrypt(id, &format!("route-v2:{endpoint}:{url}"), secret)
    }

    pub fn encrypt(
        &self,
        team_id: Uuid,
        vendor: &str,
        secret: &str,
    ) -> anyhow::Result<SealedSecret> {
        anyhow::ensure!(!secret.trim().is_empty(), "empty upstream key");
        let mut nonce = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(self.current.as_ref())
            .map_err(|_| anyhow::anyhow!("master key must be {KEY_BYTES} bytes"))?;
        let aad = associated_data(team_id, vendor);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: secret.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("upstream key encryption failed"))?;
        Ok(SealedSecret {
            key_version: key_id(&self.current),
            nonce,
            ciphertext,
        })
    }

    /// Decrypt a stored upstream key. Fails if the key version is unknown or the
    /// ciphertext was bound to another team/vendor.
    pub fn decrypt(
        &self,
        team_id: Uuid,
        vendor: &str,
        key_version: i16,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> anyhow::Result<Zeroizing<String>> {
        anyhow::ensure!(
            nonce.len() == NONCE_BYTES,
            "stored nonce has the wrong length"
        );
        anyhow::ensure!(
            ciphertext.len() >= TAG_BYTES,
            "stored ciphertext is too short"
        );
        let key = self.key_for_version(key_version)?;
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("master key must be {KEY_BYTES} bytes"))?;
        let aad = associated_data(team_id, vendor);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("upstream key decryption failed"))?;
        let text = String::from_utf8(plaintext).context("upstream key is not UTF-8")?;
        Ok(Zeroizing::new(text))
    }

    fn key_for_version(&self, key_version: i16) -> anyhow::Result<&[u8; KEY_BYTES]> {
        if key_id(&self.current) == key_version {
            return Ok(&*self.current);
        }
        if let Some(previous) = &self.previous {
            if key_id(previous) == key_version {
                return Ok(previous);
            }
        }
        bail!("no master key with version {key_version}")
    }
}

/// Stable 15-bit fingerprint of a key, used as `key_version`. Always positive so
/// it satisfies the `SMALLINT > 0` column check.
fn key_id(key: &[u8; KEY_BYTES]) -> i16 {
    let digest = Sha256::digest(key);
    let raw = u16::from_be_bytes([digest[0], digest[1]]) & 0x7fff;
    if raw == 0 {
        1
    } else {
        raw as i16
    }
}

/// AEAD associated data: pins a ciphertext to one tenant and one vendor.
pub fn associated_data(team_id: Uuid, vendor: &str) -> String {
    format!("agenteam-org-llm-v1:{}:{vendor}", team_id.hyphenated())
}

fn read_key(name: &str) -> anyhow::Result<Option<[u8; KEY_BYTES]>> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(parse_key(v.trim())?)),
        _ => Ok(None),
    }
}

fn parse_key(encoded: &str) -> anyhow::Result<[u8; KEY_BYTES]> {
    let bytes = BASE64
        .decode(encoded)
        .context("master key is not valid base64")?;
    let bytes: [u8; KEY_BYTES] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("master key must decode to exactly {KEY_BYTES} bytes"))?;
    Ok(bytes)
}

/// Masked, non-reversible hint for operators, e.g. `sk-...9f2a` or `pk-...9f2a`.
///
/// The real leading prefix (1–12 ASCII word characters before the first `-`)
/// is preserved only when at least four characters stay masked between the
/// prefix and the four-character suffix (`dash + 9 <= total`); otherwise only
/// the suffix is shown, so the hint never reveals the whole secret. The result
/// always satisfies the `llm_credentials.key_hint` constraint: `***`,
/// `...xxxx`, or `<prefix>-...xxxx`.
pub fn key_hint(secret: &str) -> String {
    let trimmed = secret.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let total = chars.len();
    if total <= 8 {
        return "***".into();
    }
    let suffix: String = chars[total - 4..].iter().collect();
    let prefix: Option<String> = chars
        .iter()
        .position(|&ch| ch == '-')
        .filter(|&dash| {
            (1..=12).contains(&dash)
                && dash + 9 <= total
                && chars[..dash]
                    .iter()
                    .all(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        })
        .map(|dash| chars[..dash].iter().collect());
    match prefix {
        Some(prefix) => format!("{prefix}-...{suffix}"),
        None => format!("...{suffix}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; KEY_BYTES] {
        [byte; KEY_BYTES]
    }

    #[test]
    fn round_trips_and_binds_to_tenant() {
        let uuid = Uuid::from_u128(7);
        let vault = MasterKey::from_bytes(key(3), None);
        let sealed = vault.encrypt(uuid, "deepseek", "sk-secret-value").unwrap();
        let plain = vault
            .decrypt(
                uuid,
                "deepseek",
                sealed.key_version,
                &sealed.nonce,
                &sealed.ciphertext,
            )
            .unwrap();
        assert_eq!(plain.as_str(), "sk-secret-value");
        assert!(vault
            .decrypt(
                Uuid::from_u128(8),
                "deepseek",
                sealed.key_version,
                &sealed.nonce,
                &sealed.ciphertext,
            )
            .is_err());
        assert!(vault
            .decrypt(
                uuid,
                "qwen",
                sealed.key_version,
                &sealed.nonce,
                &sealed.ciphertext,
            )
            .is_err());
    }

    #[test]
    fn rotation_reads_both_keys() {
        let uuid = Uuid::from_u128(9);
        let old = MasterKey::from_bytes(key(1), None);
        let sealed = old.encrypt(uuid, "deepseek", "sk-old").unwrap();
        let rotated = MasterKey::from_bytes(key(2), Some(key(1)));
        let plain = rotated
            .decrypt(
                uuid,
                "deepseek",
                sealed.key_version,
                &sealed.nonce,
                &sealed.ciphertext,
            )
            .unwrap();
        assert_eq!(plain.as_str(), "sk-old");
        assert_ne!(sealed.key_version, key_id(&key(2)));
        assert!(rotated
            .decrypt(uuid, "deepseek", 30000, &sealed.nonce, &sealed.ciphertext)
            .is_err());
    }

    #[test]
    fn hint_never_reveals_the_key() {
        assert_eq!(key_hint("sk-abcdef9f2a"), "sk-...9f2a");
        assert_eq!(key_hint("ab"), "***");
    }

    #[test]
    fn hint_keeps_the_real_prefix() {
        assert_eq!(key_hint("pk-abcdef9f2a"), "pk-...9f2a");
        assert_eq!(key_hint("  pk-abcdef9f2a  "), "pk-...9f2a");
        assert_eq!(key_hint("sk-or-v1-abcdef9f2a"), "sk-...9f2a");
        assert_eq!(key_hint("key_123-abcdef9f2a"), "key_123-...9f2a");
        assert_eq!(key_hint("abcdef9f2a"), "...9f2a");
        assert_eq!(key_hint("sk-12345"), "***");
        assert_eq!(key_hint("12345678"), "***");
        assert_eq!(key_hint("123456789"), "...6789");
    }

    #[test]
    fn hint_handles_unicode_boundaries() {
        assert_eq!(key_hint("密钥密钥密钥密钥"), "***");
        assert_eq!(key_hint("密钥密钥密钥密钥密"), "...钥密钥密");
        assert_eq!(key_hint("pk-密钥abcdef9f2a"), "pk-...9f2a");
        assert_eq!(key_hint("密钥-abcdef9f2a"), "...9f2a");
        assert_eq!(key_hint("-abcdef9f2a"), "...9f2a");
        assert_eq!(key_hint("abcdefghijklm-12345678"), "...5678");
    }

    #[test]
    fn hint_requires_at_least_four_masked_characters() {
        // Prefix + suffix must leave at least four characters hidden;
        // otherwise the hint would expose the whole secret.
        assert_eq!(key_hint("abcd-1234"), "...1234");
        assert_eq!(key_hint("abcdefghijkl-1234"), "...1234");
        assert_eq!(key_hint("pk-1234567"), "...4567");
        assert_eq!(key_hint("pk-12345678"), "pk-...5678");
        assert_eq!(key_hint("pk-123456789"), "pk-...6789");
    }
}
