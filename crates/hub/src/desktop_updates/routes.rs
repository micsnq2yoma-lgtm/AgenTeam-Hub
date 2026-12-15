//! HTTP handlers for `/v1/desktop-updates/*` (ISS-023).
//!
//! * User endpoints: session Bearer + `AT-UPD-POP-1` + real-time
//!   `agenteam-dev` membership; all responses carry `Cache-Control: private, no-store`.
//! * Control-plane endpoints: independent `DESKTOP_RELEASE_ADMIN_TOKEN`
//!   compared in constant time; `pt_` Skills publisher tokens are never accepted.

use std::collections::BTreeMap;

use crate::crypto::ct_eq;
use crate::http::AppState;
use crate::store::desktop_updates::{
    ActivateReleaseOutcome, BetaRelease, BetaReleaseStatus, InsertBetaReleaseOutcome,
    PromoteReleaseOutcome, RevokeReleaseOutcome,
};
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, State};
use axum::http::{header as http_header, HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::auth::{self, PopPurpose};
use super::presign::presign_get;
use super::semver::parse_strict_version;
use super::{is_supported_target, no_store_empty, no_store_json, DesktopError};

const CHANNEL_BETA: &str = "beta";
const CHANNEL_STABLE: &str = "stable";
const DEFAULT_PROMOTED_BY: &str = "desktop-release-admin";

fn path_with_query(uri: &OriginalUri) -> &str {
    uri.0
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.0.path())
}

fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

// ------------------------------------------------------------------ user endpoints

async fn authorize_user(
    st: &AppState,
    method: &str,
    uri: &OriginalUri,
    headers: &HeaderMap,
    body: &[u8],
    purpose: PopPurpose,
) -> Result<crate::service::AuthContext, DesktopError> {
    auth::authenticate_request(
        st.svc.as_ref(),
        st.desktop_updates.as_ref(),
        method,
        path_with_query(uri),
        headers,
        body,
        purpose,
    )
    .await
}

#[derive(Debug, Serialize)]
struct EligibilityResponse {
    eligible: bool,
    org_slug: String,
    default_channel: &'static str,
}

/// `GET /v1/desktop-updates/eligibility`
pub async fn eligibility(
    State(st): State<AppState>,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, DesktopError> {
    let ctx = authorize_user(&st, "GET", &uri, &headers, &body, PopPurpose::Eligibility).await?;
    let eligible = auth::is_active_beta_member(&st.desktop_updates, ctx.user_id).await?;
    Ok(no_store_json(
        StatusCode::OK,
        EligibilityResponse {
            eligible,
            org_slug: st.desktop_updates.config.org_slug.clone(),
            default_channel: CHANNEL_STABLE,
        },
    ))
}

#[derive(Debug, Serialize)]
struct PlatformUpdate {
    url: String,
    signature: String,
}

#[derive(Debug, Serialize)]
struct BetaLatestResponse {
    version: String,
    notes: String,
    pub_date: String,
    platforms: BTreeMap<String, PlatformUpdate>,
    release_id: String,
    channel: &'static str,
    sha256: String,
    size_bytes: i64,
    generation: i64,
    expires_at: String,
}

fn parse_current_version(uri: &OriginalUri) -> Result<Option<String>, DesktopError> {
    let Some(query) = uri.0.query() else {
        return Ok(None);
    };
    let mut current = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "current_version" {
            if current.is_some() {
                return Err(DesktopError::bad_request(
                    "INVALID_REQUEST",
                    "duplicate current_version",
                ));
            }
            if value.is_empty() {
                return Err(DesktopError::bad_request(
                    "INVALID_VERSION",
                    "current_version must be a strict MAJOR.MINOR.PATCH version",
                ));
            }
            current = Some(value.into_owned());
        }
    }
    Ok(current)
}

/// `GET /v1/desktop-updates/beta/latest/{target}[?current_version=X.Y.Z]`
pub async fn beta_latest(
    State(st): State<AppState>,
    Path(target): Path<String>,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, DesktopError> {
    let ctx = authorize_user(&st, "GET", &uri, &headers, &body, PopPurpose::BetaCheck).await?;

    if !is_supported_target(&target) {
        return Err(DesktopError::not_found(
            "INVALID_TARGET",
            "unknown desktop target",
        ));
    }
    if !auth::is_active_beta_member(&st.desktop_updates, ctx.user_id).await? {
        return Err(DesktopError::beta_not_eligible());
    }

    let current = parse_current_version(&uri)?;
    let current_version = match current {
        Some(raw) => Some(parse_strict_version(&raw).ok_or_else(|| {
            DesktopError::bad_request(
                "INVALID_VERSION",
                "current_version must be a strict MAJOR.MINOR.PATCH version",
            )
        })?),
        None => None,
    };

    let head = st
        .desktop_updates
        .store
        .get_beta_head(&target)
        .await
        .map_err(DesktopError::from_store_error)?;
    let Some(head) = head else {
        return Ok(no_store_empty(StatusCode::NO_CONTENT));
    };
    let Some(active_release_id) = head.active_release_id.as_deref() else {
        return Ok(no_store_empty(StatusCode::NO_CONTENT));
    };
    let release = st
        .desktop_updates
        .store
        .get_beta_release(active_release_id)
        .await
        .map_err(DesktopError::from_store_error)?;
    let Some(release) = release else {
        return Ok(no_store_empty(StatusCode::NO_CONTENT));
    };
    if !matches!(
        release.status,
        BetaReleaseStatus::Active | BetaReleaseStatus::Promoted
    ) {
        return Ok(no_store_empty(StatusCode::NO_CONTENT));
    }

    let active_version =
        parse_strict_version(&release.version).ok_or_else(DesktopError::internal)?;
    if let Some(current_version) = current_version {
        if current_version >= active_version {
            return Ok(no_store_empty(StatusCode::NO_CONTENT));
        }
    }

    let Some(r2) = st.desktop_updates.config.r2.as_ref() else {
        return Err(DesktopError::service_unavailable(
            "BETA_STORAGE_UNAVAILABLE",
            "beta artifact storage is not configured",
        ));
    };
    let now = st.desktop_updates.clock.now();
    let presigned = presign_get(r2, &release.artifact_key, now).map_err(|err| {
        tracing::warn!(error = %err, "beta artifact presign failed");
        DesktopError::service_unavailable(
            "BETA_STORAGE_UNAVAILABLE",
            "beta artifact storage is unavailable",
        )
    })?;

    let expires_at = presigned.expires_at();
    let mut platforms = BTreeMap::new();
    platforms.insert(
        release.target.clone(),
        PlatformUpdate {
            url: presigned.into_url(),
            signature: release.signature.clone(),
        },
    );

    Ok(no_store_json(
        StatusCode::OK,
        BetaLatestResponse {
            version: release.version.clone(),
            notes: release.notes.clone(),
            pub_date: format_ts(release.pub_date),
            platforms,
            release_id: release.release_id.clone(),
            channel: CHANNEL_BETA,
            sha256: release.sha256.clone(),
            size_bytes: release.size_bytes,
            generation: head.generation,
            expires_at: format_ts(expires_at),
        },
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizeInstallRequest {
    release_id: String,
    target: String,
    version: String,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct AuthorizeInstallResponse {
    authorized: bool,
    release_id: String,
    version: String,
    generation: i64,
}

/// `POST /v1/desktop-updates/beta/authorize-install`
pub async fn authorize_install(
    State(st): State<AppState>,
    uri: OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, DesktopError> {
    let ctx = authorize_user(
        &st,
        "POST",
        &uri,
        &headers,
        &body,
        PopPurpose::AuthorizeInstall,
    )
    .await?;

    let request: AuthorizeInstallRequest = serde_json::from_slice(&body)
        .map_err(|_| DesktopError::bad_request("INVALID_REQUEST", "invalid JSON body"))?;
    if !valid_release_id(&request.release_id)
        || !is_supported_target(&request.target)
        || parse_strict_version(&request.version).is_none()
        || !valid_sha256(&request.sha256)
    {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "invalid release metadata",
        ));
    }

    if !auth::is_active_beta_member(&st.desktop_updates, ctx.user_id).await? {
        return Err(DesktopError::beta_not_eligible());
    }

    let release = st
        .desktop_updates
        .store
        .get_beta_release(&request.release_id)
        .await
        .map_err(DesktopError::from_store_error)?;
    let Some(release) = release else {
        return Err(DesktopError::not_found(
            "RELEASE_NOT_FOUND",
            "release candidate not found",
        ));
    };
    if release.status == BetaReleaseStatus::Revoked {
        return Err(DesktopError::release_revoked(&release.release_id));
    }
    if !matches!(
        release.status,
        BetaReleaseStatus::Active | BetaReleaseStatus::Promoted
    ) {
        return Err(DesktopError::conflict(
            "RELEASE_STATE_CONFLICT",
            "release candidate is not active",
        ));
    }
    if release.target != request.target
        || release.version != request.version
        || release.sha256 != request.sha256
    {
        return Err(DesktopError::conflict(
            "RELEASE_STATE_CONFLICT",
            "release metadata does not match the active candidate",
        ));
    }

    let head = st
        .desktop_updates
        .store
        .get_beta_head(&release.target)
        .await
        .map_err(DesktopError::from_store_error)?;
    let generation = head.map(|h| h.generation).unwrap_or(1);

    Ok(no_store_json(
        StatusCode::OK,
        AuthorizeInstallResponse {
            authorized: true,
            release_id: release.release_id,
            version: release.version,
            generation,
        },
    ))
}

// ------------------------------------------------------------------ admin auth

fn require_admin(st: &AppState, headers: &HeaderMap) -> Result<(), DesktopError> {
    let Some(configured) = st
        .desktop_updates
        .config
        .admin_token
        .as_deref()
        .filter(|t| !t.is_empty())
    else {
        return Err(DesktopError::admin_not_configured());
    };
    let Some(token) = headers
        .get(http_header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return Err(DesktopError::admin_unauthorized());
    };
    // Never accept a Skills publisher token, even if one was misconfigured as
    // the admin secret: every failure is a uniform 401 ADMIN_UNAUTHORIZED.
    if token.starts_with("pt_") || configured.starts_with("pt_") {
        return Err(DesktopError::admin_unauthorized());
    }
    if !ct_eq(token.as_bytes(), configured.as_bytes()) {
        return Err(DesktopError::admin_unauthorized());
    }
    Ok(())
}

// ------------------------------------------------------------------ admin endpoints

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCandidateRequest {
    release_id: String,
    version: String,
    target: String,
    artifact_key: String,
    sha256: String,
    size_bytes: i64,
    signature: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    pub_date: Option<String>,
    source_sha: String,
}

/// Immutable candidate identifier: `^rel_[a-z0-9]{16,48}$`.
fn valid_release_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("rel_") else {
        return false;
    };
    (16..=48).contains(&rest.len())
        && rest
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `artifact_key` must be exactly
/// `candidates/{release_id}/{target}/{sha256}/{artifact_filename}` with a
/// single safe filename segment after the bound prefix.
fn valid_artifact_key(key: &str, release_id: &str, target: &str, sha256: &str) -> bool {
    if key.is_empty() || key.len() > 1024 || key.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let prefix = format!("candidates/{release_id}/{target}/{sha256}/");
    let Some(filename) = key.strip_prefix(&prefix) else {
        return false;
    };
    !filename.is_empty()
        && filename.len() <= 255
        && filename != "."
        && !filename.contains('/')
        && !filename.contains('\\')
        && !filename.contains("..")
}

fn valid_source_sha(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_pub_date(
    raw: Option<&str>,
    fallback: DateTime<Utc>,
) -> Result<DateTime<Utc>, DesktopError> {
    match raw {
        None => Ok(fallback),
        Some(raw) => DateTime::parse_from_rfc3339(raw)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| DesktopError::bad_request("INVALID_REQUEST", "invalid pub_date")),
    }
}

/// `POST /v1/desktop-updates/admin/candidates`
pub async fn admin_create_candidate(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, DesktopError> {
    require_admin(&st, &headers)?;
    let request: CreateCandidateRequest = serde_json::from_slice(&body)
        .map_err(|_| DesktopError::bad_request("INVALID_REQUEST", "invalid JSON body"))?;

    if !valid_release_id(&request.release_id) {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "release_id must match rel_[a-z0-9]{16,48}",
        ));
    }
    if parse_strict_version(&request.version).is_none() {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "version must be a strict MAJOR.MINOR.PATCH version",
        ));
    }
    if !valid_sha256(&request.sha256) {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "sha256 must be 64 lowercase hex characters",
        ));
    }
    if !is_supported_target(&request.target) {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "unsupported desktop target",
        ));
    }
    if request.size_bytes <= 0 {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "size_bytes must be positive",
        ));
    }
    let signature = request.signature;
    if signature.trim().is_empty() || signature.len() > 16 * 1024 {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "signature must be non-empty",
        ));
    }
    if !valid_artifact_key(
        &request.artifact_key,
        &request.release_id,
        &request.target,
        &request.sha256,
    ) {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "artifact_key must match candidates/<release_id>/<target>/<sha256>/<filename>",
        ));
    }
    if !valid_source_sha(&request.source_sha) {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "invalid source_sha",
        ));
    }
    let notes = request.notes.unwrap_or_default();
    if notes.len() > 64 * 1024 {
        return Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "notes too long",
        ));
    }

    let now = st.desktop_updates.clock.now();
    let pub_date = parse_pub_date(request.pub_date.as_deref(), now)?;
    let release = BetaRelease {
        release_id: request.release_id,
        version: request.version,
        target: request.target,
        artifact_key: request.artifact_key,
        sha256: request.sha256,
        size_bytes: request.size_bytes,
        signature,
        notes,
        pub_date,
        source_sha: request.source_sha,
        status: BetaReleaseStatus::Staged,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        revoked_reason: None,
        promoted_at: None,
        promoted_by: None,
    };

    let inserted = st
        .desktop_updates
        .store
        .insert_beta_release(release.clone())
        .await
        .map_err(DesktopError::from_store_error)?;
    match inserted {
        InsertBetaReleaseOutcome::Inserted => Ok(no_store_json(StatusCode::CREATED, &release)),
        InsertBetaReleaseOutcome::TombstoneConflict => Err(DesktopError::conflict(
            "TOMBSTONE_CONFLICT",
            "target/version is a permanently revoked tombstone and cannot be reused",
        )),
        InsertBetaReleaseOutcome::VersionConflict => Err(DesktopError::conflict(
            "VERSION_CONFLICT",
            "target/version or release_id already exists",
        )),
    }
}

/// `POST /v1/desktop-updates/admin/candidates/{release_id}/activate`
pub async fn admin_activate_candidate(
    State(st): State<AppState>,
    Path(release_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, DesktopError> {
    require_admin(&st, &headers)?;
    let now = st.desktop_updates.clock.now();
    let outcome = st
        .desktop_updates
        .store
        .activate_beta_release(&release_id, now)
        .await
        .map_err(DesktopError::from_store_error)?;
    match outcome {
        ActivateReleaseOutcome::Activated {
            release,
            generation,
        } => Ok(no_store_json(
            StatusCode::OK,
            json!({
                "release_id": release.release_id.clone(),
                "target": release.target,
                "version": release.version,
                "status": release.status,
                "generation": generation,
                "active_release_id": release.release_id,
            }),
        )),
        ActivateReleaseOutcome::NotFound => Err(DesktopError::not_found(
            "RELEASE_NOT_FOUND",
            "release candidate not found",
        )),
        ActivateReleaseOutcome::Revoked => Err(DesktopError::conflict(
            "RELEASE_REVOKED",
            "revoked releases are permanent tombstones and cannot be activated",
        )),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    #[serde(default)]
    reason: Option<String>,
}

fn parse_optional_reason(body: &[u8]) -> Result<Option<String>, DesktopError> {
    if body.is_empty() {
        return Ok(None);
    }
    let request: RevokeRequest = serde_json::from_slice(body)
        .map_err(|_| DesktopError::bad_request("INVALID_REQUEST", "invalid JSON body"))?;
    let reason = request.reason.map(|r| r.trim().to_string());
    match reason {
        Some(r) if r.is_empty() => Ok(None),
        Some(r) if r.len() > 512 => Err(DesktopError::bad_request(
            "INVALID_REQUEST",
            "reason is too long",
        )),
        other => Ok(other),
    }
}

/// `POST /v1/desktop-updates/admin/candidates/{release_id}/revoke`
pub async fn admin_revoke_candidate(
    State(st): State<AppState>,
    Path(release_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, DesktopError> {
    require_admin(&st, &headers)?;
    let reason = parse_optional_reason(&body)?;
    let now = st.desktop_updates.clock.now();
    let outcome = st
        .desktop_updates
        .store
        .revoke_beta_release(&release_id, reason.as_deref(), now)
        .await
        .map_err(DesktopError::from_store_error)?;
    match outcome {
        RevokeReleaseOutcome::Revoked {
            release,
            generation,
            active_release_id,
        } => Ok(no_store_json(
            StatusCode::OK,
            json!({
                "release_id": release.release_id,
                "target": release.target,
                "version": release.version,
                "status": release.status,
                "generation": generation,
                "active_release_id": active_release_id,
                "revoked_at": release.revoked_at.map(format_ts),
                "revoked_reason": release.revoked_reason,
            }),
        )),
        RevokeReleaseOutcome::NotFound => Err(DesktopError::not_found(
            "RELEASE_NOT_FOUND",
            "release candidate not found",
        )),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PromoteRequest {
    #[serde(default)]
    promoted_by: Option<String>,
}

fn parse_promoted_by(body: &[u8]) -> Result<String, DesktopError> {
    if body.is_empty() {
        return Ok(DEFAULT_PROMOTED_BY.to_string());
    }
    let request: PromoteRequest = serde_json::from_slice(body)
        .map_err(|_| DesktopError::bad_request("INVALID_REQUEST", "invalid JSON body"))?;
    match request.promoted_by {
        None => Ok(DEFAULT_PROMOTED_BY.to_string()),
        Some(actor) => {
            let actor = actor.trim().to_string();
            if actor.is_empty() || actor.len() > 128 || actor.bytes().any(|b| b.is_ascii_control())
            {
                return Err(DesktopError::bad_request(
                    "INVALID_REQUEST",
                    "invalid promoted_by",
                ));
            }
            Ok(actor)
        }
    }
}

/// `POST /v1/desktop-updates/admin/candidates/{release_id}/promote`
pub async fn admin_promote_candidate(
    State(st): State<AppState>,
    Path(release_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, DesktopError> {
    require_admin(&st, &headers)?;
    let promoted_by = parse_promoted_by(&body)?;
    let now = st.desktop_updates.clock.now();
    let outcome = st
        .desktop_updates
        .store
        .promote_beta_release(&release_id, &promoted_by, now)
        .await
        .map_err(DesktopError::from_store_error)?;
    match outcome {
        PromoteReleaseOutcome::Promoted { release } => Ok(no_store_json(
            StatusCode::OK,
            json!({
                "release_id": release.release_id,
                "target": release.target,
                "version": release.version,
                "status": release.status,
                "promoted_at": release.promoted_at.map(format_ts),
                "promoted_by": release.promoted_by,
            }),
        )),
        PromoteReleaseOutcome::NotFound => Err(DesktopError::not_found(
            "RELEASE_NOT_FOUND",
            "release candidate not found",
        )),
        PromoteReleaseOutcome::Revoked => Err(DesktopError::conflict(
            "RELEASE_REVOKED",
            "revoked releases are permanent tombstones and cannot be promoted",
        )),
        PromoteReleaseOutcome::VersionNotMonotonic { .. } => Err(DesktopError::conflict(
            "VERSION_NOT_MONOTONIC",
            "version must be strictly greater than the highest promoted version",
        )),
    }
}
