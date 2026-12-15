//! AWS SigV4 query-string presigning for private Cloudflare R2 beta artifacts.
//!
//! Produces a 300-second, `GET`, `UNSIGNED-PAYLOAD` presigned URL compatible
//! with the Cloudflare R2 S3 API. Presigned URLs are bearer secrets: they are
//! never logged or placed in error messages, and `Debug` redacts them.

use std::fmt;

use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use url::Url;

use super::BetaR2Config;

pub const PRESIGN_EXPIRY_SECONDS: i64 = 300;
pub const PRESIGN_REGION: &str = "auto";
pub const PRESIGN_SERVICE: &str = "s3";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresignError {
    InvalidConfig,
    InvalidKey,
}

impl fmt::Display for PresignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PresignError::InvalidConfig => f.write_str("invalid beta storage configuration"),
            PresignError::InvalidKey => f.write_str("invalid beta artifact key"),
        }
    }
}

impl std::error::Error for PresignError {}

/// Presigned URL; `Debug` never prints the URL or query string.
#[derive(Clone)]
pub struct PresignedUrl {
    url: String,
    expires_at: DateTime<Utc>,
}

impl PresignedUrl {
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// Consume the wrapper and return the full URL string.
    pub fn into_url(self) -> String {
        self.url
    }
}

impl fmt::Debug for PresignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignedUrl")
            .field("url", &"<redacted presigned url>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// RFC 3986 percent-encoding used by SigV4. `/` is preserved for object-key
/// path segments when `encode_slash` is false.
fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && byte == b'/') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn validate_key(key: &str) -> Result<(), PresignError> {
    if key.is_empty()
        || key.len() > 2048
        || key.starts_with('/')
        || key.bytes().any(|b| b.is_ascii_control())
    {
        return Err(PresignError::InvalidKey);
    }
    Ok(())
}

/// Presign a private-bucket object `GET` URL valid for 300 seconds.
pub fn presign_get(
    cfg: &BetaR2Config,
    key: &str,
    now: DateTime<Utc>,
) -> Result<PresignedUrl, PresignError> {
    validate_key(key)?;
    if cfg.access_key_id.is_empty() || cfg.secret_access_key.is_empty() || cfg.bucket.is_empty() {
        return Err(PresignError::InvalidConfig);
    }

    let issued = DateTime::from_timestamp(now.timestamp(), 0).ok_or(PresignError::InvalidConfig)?;
    let expires_at = issued + Duration::seconds(PRESIGN_EXPIRY_SECONDS);

    let (scheme, host, base_path) = if let Some(endpoint) = &cfg.endpoint {
        let url = Url::parse(endpoint).map_err(|_| PresignError::InvalidConfig)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(PresignError::InvalidConfig);
        }
        let host = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        if host.is_empty() {
            return Err(PresignError::InvalidConfig);
        }
        (
            url.scheme().to_string(),
            host,
            url.path().trim_end_matches('/').to_string(),
        )
    } else {
        if cfg.account_id.is_empty() {
            return Err(PresignError::InvalidConfig);
        }
        let raw = format!("https://{}.r2.cloudflarestorage.com", cfg.account_id);
        let url = Url::parse(&raw).map_err(|_| PresignError::InvalidConfig)?;
        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(PresignError::InvalidConfig)?
            .to_string();
        if url.host_str() != Some(format!("{}.r2.cloudflarestorage.com", cfg.account_id).as_str()) {
            return Err(PresignError::InvalidConfig);
        }
        ("https".to_string(), host, String::new())
    };

    let canonical_uri = format!(
        "{}/{}/{}",
        base_path,
        uri_encode(&cfg.bucket, true),
        uri_encode(key, false)
    );
    let host_lower = host.to_ascii_lowercase();

    let amz_date = format!("{}Z", issued.format("%Y%m%dT%H%M%S"));
    let date_scope = issued.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_scope}/{PRESIGN_REGION}/{PRESIGN_SERVICE}/aws4_request");
    let credential = format!("{}/{credential_scope}", cfg.access_key_id);

    // Sorted query parameters (X-Amz-Signature is appended after signing).
    let canonical_query = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={}&X-Amz-Expires={}&X-Amz-SignedHeaders=host",
        uri_encode(&credential, true),
        uri_encode(&amz_date, true),
        PRESIGN_EXPIRY_SECONDS,
    );

    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\nhost:{host_lower}\n\nhost\nUNSIGNED-PAYLOAD"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_secret = format!("AWS4{}", cfg.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_scope.as_bytes());
    let k_region = hmac_sha256(&k_date, PRESIGN_REGION.as_bytes());
    let k_service = hmac_sha256(&k_region, PRESIGN_SERVICE.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let url =
        format!("{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}");
    Ok(PresignedUrl { url, expires_at })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> BetaR2Config {
        BetaR2Config {
            account_id: "acct123".to_string(),
            bucket: "beta-private".to_string(),
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "super-secret-beta-r2-key".to_string(),
            endpoint: None,
        }
    }

    fn ts() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    #[test]
    fn presigns_r2_path_style_url_with_300s_expiry() {
        let p = presign_get(
            &cfg(),
            "candidates/rel-1/windows-x86_64/abc/App Setup.exe",
            ts(),
        )
        .unwrap();
        let url = p.url();
        assert!(url.starts_with(
            "https://acct123.r2.cloudflarestorage.com/beta-private/candidates/rel-1/windows-x86_64/abc/App%20Setup.exe?"
        ));
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-Expires=300"));
        assert!(url.contains("X-Amz-SignedHeaders=host"));
        assert!(url.contains("X-Amz-Credential=AKIDEXAMPLE%2F"));
        assert!(url.contains("%2Fauto%2Fs3%2Faws4_request"));
        assert!(!url.contains("super-secret-beta-r2-key"));
        assert_eq!(p.expires_at(), ts() + Duration::seconds(300));

        let sig = url.split("X-Amz-Signature=").nth(1).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn presign_is_deterministic_and_sensitive_to_inputs() {
        let key = "candidates/rel-1/windows-x86_64/abc/app.exe";
        let a = presign_get(&cfg(), key, ts()).unwrap().into_url();
        let b = presign_get(&cfg(), key, ts()).unwrap().into_url();
        assert_eq!(a, b);
        let c = presign_get(&cfg(), key, ts() + Duration::seconds(1))
            .unwrap()
            .into_url();
        assert_ne!(a, c);
        let other_key = presign_get(&cfg(), "candidates/rel-2/windows-x86_64/abc/app.exe", ts())
            .unwrap()
            .into_url();
        assert_ne!(a, other_key);
        let mut other_cfg = cfg();
        other_cfg.secret_access_key = "different-secret".to_string();
        let d = presign_get(&other_cfg, key, ts()).unwrap().into_url();
        assert_ne!(a, d);
    }

    #[test]
    fn endpoint_override_uses_path_style_host_header() {
        let mut c = cfg();
        c.endpoint = Some("http://127.0.0.1:9000/".to_string());
        let p = presign_get(&c, "candidates/rel-1/app.exe", ts()).unwrap();
        assert!(p
            .url()
            .starts_with("http://127.0.0.1:9000/beta-private/candidates/rel-1/app.exe?"));
    }

    #[test]
    fn key_encoding_and_validation() {
        assert_eq!(uri_encode("a b/c+d", false), "a%20b/c%2Bd");
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
        assert_eq!(uri_encode("é", true), "%C3%A9");
        let mut c = cfg();
        c.account_id = "bad/account".to_string();
        assert_eq!(
            presign_get(&c, "k", ts()).unwrap_err(),
            PresignError::InvalidConfig
        );
        assert_eq!(
            presign_get(&cfg(), "", ts()).unwrap_err(),
            PresignError::InvalidKey
        );
        assert_eq!(
            presign_get(&cfg(), "/abs", ts()).unwrap_err(),
            PresignError::InvalidKey
        );
        assert_eq!(
            presign_get(&cfg(), "bad\nkey", ts()).unwrap_err(),
            PresignError::InvalidKey
        );
    }

    #[test]
    fn debug_redacts_url_query_and_secret() {
        let p = presign_get(&cfg(), "candidates/app.exe", ts()).unwrap();
        let debug = format!("{p:?}");
        assert!(!debug.contains("X-Amz-Signature"));
        assert!(!debug.contains("super-secret-beta-r2-key"));
        assert!(debug.contains("redacted"));
        let cfg_debug = format!("{:?}", cfg());
        assert!(!cfg_debug.contains("super-secret-beta-r2-key"));
    }
}
