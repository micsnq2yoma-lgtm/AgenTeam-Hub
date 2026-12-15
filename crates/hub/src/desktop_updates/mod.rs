//! Developer-only desktop beta update channel and lightweight two-table
//! release control plane (ISS-023).
//!
//! Endpoints under `/v1/desktop-updates/*` are split into:
//! * user endpoints gated by a session token + independent Ed25519 Device PoP
//!   (`AT-UPD-POP-1`) and real-time `agenteam-dev` organization membership;
//! * release control-plane endpoints gated by an independent admin token
//!   (`DESKTOP_RELEASE_ADMIN_TOKEN`), never by Skills publisher tokens (`pt_`).

pub mod auth;
pub mod presign;
pub mod routes;
pub mod semver;

use std::fmt;
use std::sync::Arc;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};

use crate::clock::Clock;
use crate::store::Store;

pub const DEFAULT_BETA_ORG_SLUG: &str = "agenteam-dev";
pub const TARGET_WINDOWS_X86_64: &str = "windows-x86_64";
pub const TARGET_DARWIN_AARCH64: &str = "darwin-aarch64";
pub const SUPPORTED_TARGETS: [&str; 2] = [TARGET_WINDOWS_X86_64, TARGET_DARWIN_AARCH64];

pub const ENV_BETA_ORG_SLUG: &str = "DESKTOP_BETA_ORG_SLUG";
pub const ENV_ADMIN_TOKEN: &str = "DESKTOP_RELEASE_ADMIN_TOKEN";
pub const ENV_BETA_R2_ACCOUNT_ID: &str = "BETA_R2_ACCOUNT_ID";
pub const ENV_BETA_R2_BUCKET: &str = "BETA_R2_BUCKET";
pub const ENV_BETA_R2_ACCESS_KEY_ID: &str = "BETA_R2_ACCESS_KEY_ID";
pub const ENV_BETA_R2_SECRET_ACCESS_KEY: &str = "BETA_R2_SECRET_ACCESS_KEY";
pub const ENV_BETA_R2_ENDPOINT: &str = "BETA_R2_ENDPOINT";

pub fn is_supported_target(target: &str) -> bool {
    SUPPORTED_TARGETS.contains(&target)
}

/// Independent private-bucket R2 credentials for beta artifact presigning.
/// Never populated from public bucket credentials.
#[derive(Clone)]
pub struct BetaR2Config {
    pub account_id: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Optional S3-compatible endpoint override (used by tests/local S3).
    pub endpoint: Option<String>,
}

impl fmt::Debug for BetaR2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BetaR2Config")
            .field("account_id", &self.account_id)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

#[derive(Clone)]
pub struct DesktopUpdatesConfig {
    pub org_slug: String,
    pub admin_token: Option<String>,
    pub r2: Option<BetaR2Config>,
}

impl Default for DesktopUpdatesConfig {
    fn default() -> Self {
        Self {
            org_slug: DEFAULT_BETA_ORG_SLUG.to_string(),
            admin_token: None,
            r2: None,
        }
    }
}

impl fmt::Debug for DesktopUpdatesConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopUpdatesConfig")
            .field("org_slug", &self.org_slug)
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "<redacted>"),
            )
            .field("r2", &self.r2)
            .finish()
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl DesktopUpdatesConfig {
    /// Load configuration from the process environment. Missing independent
    /// credentials disable the corresponding capability (fail closed).
    pub fn from_env() -> Self {
        let org_slug =
            env_nonempty(ENV_BETA_ORG_SLUG).unwrap_or_else(|| DEFAULT_BETA_ORG_SLUG.to_string());
        let admin_token = env_nonempty(ENV_ADMIN_TOKEN);
        let account_id = env_nonempty(ENV_BETA_R2_ACCOUNT_ID);
        let bucket = env_nonempty(ENV_BETA_R2_BUCKET);
        let access_key_id = env_nonempty(ENV_BETA_R2_ACCESS_KEY_ID);
        let secret_access_key = env_nonempty(ENV_BETA_R2_SECRET_ACCESS_KEY);
        let r2 = match (account_id, bucket, access_key_id, secret_access_key) {
            (Some(account_id), Some(bucket), Some(access_key_id), Some(secret_access_key)) => {
                Some(BetaR2Config {
                    account_id,
                    bucket,
                    access_key_id,
                    secret_access_key,
                    endpoint: env_nonempty(ENV_BETA_R2_ENDPOINT),
                })
            }
            (None, None, None, None) => None,
            _ => {
                tracing::warn!(
                    "BETA_R2_* configuration incomplete; developer beta presigning disabled"
                );
                None
            }
        };
        Self {
            org_slug,
            admin_token,
            r2,
        }
    }
}

pub struct DesktopUpdatesService {
    pub(crate) store: Arc<dyn Store>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) config: DesktopUpdatesConfig,
}

impl DesktopUpdatesService {
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>, config: DesktopUpdatesConfig) -> Self {
        Self {
            store,
            clock,
            config,
        }
    }

    pub fn from_env(store: Arc<dyn Store>, clock: Arc<dyn Clock>) -> Self {
        Self::new(store, clock, DesktopUpdatesConfig::from_env())
    }
}

/// Flat JSON error body used by `/v1/desktop-updates/*`.
#[derive(Clone, Debug)]
pub struct DesktopError {
    pub status: StatusCode,
    pub body: Value,
}

impl DesktopError {
    pub fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": code, "message": message.into() }),
        }
    }

    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "unauthorized")
    }

    pub fn pop_invalid() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "POP_INVALID",
            "invalid device proof of possession",
        )
    }

    pub fn admin_unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "ADMIN_UNAUTHORIZED",
            "release control plane authentication failed",
        )
    }

    pub fn admin_not_configured() -> Self {
        Self::service_unavailable(
            "ADMIN_NOT_CONFIGURED",
            "release control plane is not configured",
        )
    }

    pub fn bad_request(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn not_found(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    pub fn conflict(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn beta_not_eligible() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "BETA_NOT_ELIGIBLE",
            "user is not an active member of the developer organization",
        )
    }

    pub fn release_revoked(release_id: &str) -> Self {
        Self {
            status: StatusCode::GONE,
            body: json!({
                "error": "RELEASE_REVOKED",
                "message": "此版本已撤回",
                "release_id": release_id,
            }),
        }
    }

    pub fn service_unavailable(code: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "internal error",
        )
    }

    pub fn from_store_error(err: anyhow::Error) -> Self {
        // Never include raw DB errors or request material in client responses.
        tracing::error!(error = %err, "desktop updates storage failure");
        Self::internal()
    }
}

impl IntoResponse for DesktopError {
    fn into_response(self) -> Response {
        no_store_json(self.status, self.body)
    }
}

/// JSON response with `Cache-Control: private, no-store`.
pub fn no_store_json<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

/// Empty response with `Cache-Control: private, no-store`.
pub fn no_store_empty(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}
