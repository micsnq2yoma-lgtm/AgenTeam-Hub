//! HTTP handlers for the 8 `/v1/orgs/{slug}/team-bundles...` endpoints (ISS-020).

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequest, OriginalUri, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Duration;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::http::{AppState, Authed};
use crate::service::AuthContext;
use crate::store::team_bundles::{
    BundleStatus, ClaimBundleOutcome, CreateBundleOutcome, DeleteBundleOutcome, NewTeamBundle,
    NewTeamBundleVersion, PublishVersionOutcome, TeamBundleSummary, TeamMemberContext,
    YankVersionOutcome,
};

use super::pop::{self, HEADER_IDEMPOTENCY_KEY, HEADER_IF_MATCH};
use super::validator::{validate_bundle_zip, ValidationError};

pub const MAX_UPLOAD_BODY_BYTES: usize = super::zip_reader::MAX_ARCHIVE_BYTES;
const IDEMPOTENCY_TTL_HOURS: i64 = 24;

const RATE_READ_PER_MIN: u32 = 120;
const RATE_DOWNLOAD_PER_MIN: u32 = 60;
const RATE_WRITE_PER_HOUR: u32 = 30;

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReasonBody {
    reason: Option<String>,
}

/// Raw body extractor that maps body-limit rejections into structured `ApiError`.
pub struct RawBody(pub Bytes);

impl<S> FromRequest<S> for RawBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        Bytes::from_request(req, state)
            .await
            .map(RawBody)
            .map_err(|rej: BytesRejection| {
                if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    ApiError::new(ErrorCode::PayloadTooLarge)
                } else {
                    ApiError::new(ErrorCode::InvalidRequest)
                }
            })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BundleSummaryView {
    id: Uuid,
    slug: String,
    title: String,
    description: String,
    icon_key: String,
    owner_user_id: Uuid,
    owner_name: Option<String>,
    status: BundleStatus,
    current_version: i32,
    revision: i64,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<TeamBundleSummary> for BundleSummaryView {
    fn from(s: TeamBundleSummary) -> Self {
        Self {
            id: s.id,
            slug: s.slug,
            title: s.title,
            description: s.description,
            icon_key: s.icon_key,
            owner_user_id: s.owner_user_id,
            owner_name: s.owner_name,
            status: s.status,
            current_version: s.current_version,
            revision: s.revision,
            updated_at: s.updated_at,
        }
    }
}

async fn authorize_member(
    st: &AppState,
    ctx: &AuthContext,
    slug: &str,
    method_upper: &str,
    uri: &OriginalUri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<TeamMemberContext, ApiError> {
    let path_with_query = uri
        .0
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.0.path());
    pop::verify_and_consume(
        st.team_bundles.store.as_ref(),
        st.team_bundles.clock.as_ref(),
        ctx,
        method_upper,
        path_with_query,
        headers,
        body,
    )
    .await?;

    st.team_bundles
        .store
        .resolve_team_membership_by_slug(slug, ctx.user_id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))
}

async fn check_rate(
    st: &AppState,
    bucket: &str,
    limit: u32,
    window_secs: i64,
) -> Result<(), ApiError> {
    let now = st.team_bundles.clock.now();
    let hit = st
        .team_bundles
        .store
        .rate_bucket_hit(bucket, Duration::seconds(window_secs), now)
        .await?;
    if hit.hits > limit {
        return Err(ApiError::retry_after(
            ErrorCode::RateLimited,
            hit.retry_after_seconds,
        ));
    }
    Ok(())
}

fn require_zip_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/zip") {
        return Err(ApiError::with_message(
            ErrorCode::InvalidRequest,
            "Content-Type must be application/zip",
        ));
    }
    Ok(())
}

fn require_idempotency_key(headers: &HeaderMap) -> Result<String, ApiError> {
    let key = headers
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if key.is_empty()
        || key.len() > 128
        || !key.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::with_message(
            ErrorCode::InvalidRequest,
            "Idempotency-Key header is required (1-128 printable ASCII chars)",
        ));
    }
    Ok(key.to_string())
}

fn require_if_match_revision(headers: &HeaderMap) -> Result<i64, ApiError> {
    let raw = headers
        .get(HEADER_IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() || raw == "*" || raw.starts_with("W/") || raw.starts_with("w/") {
        return Err(ApiError::with_message(
            ErrorCode::InvalidRequest,
            "If-Match header must specify a strong revision ETag (e.g. \"1\")",
        ));
    }
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    let rev: i64 = inner.parse().map_err(|_| {
        ApiError::with_message(
            ErrorCode::InvalidRequest,
            "If-Match header must contain a positive integer revision",
        )
    })?;
    if rev < 1 {
        return Err(ApiError::with_message(
            ErrorCode::InvalidRequest,
            "If-Match revision must be >= 1",
        ));
    }
    Ok(rev)
}

fn parse_optional_reason(body: &[u8]) -> Result<Option<String>, ApiError> {
    if body.is_empty() {
        return Ok(None);
    }
    let parsed: ReasonBody = serde_json::from_slice(body)
        .map_err(|_| ApiError::with_message(ErrorCode::InvalidRequest, "invalid JSON body"))?;
    let trimmed = parsed
        .reason
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref r) = trimmed {
        if r.chars().count() > 500 || r.chars().any(char::is_control) {
            return Err(ApiError::with_message(
                ErrorCode::InvalidRequest,
                "reason must be 1-500 characters without control characters",
            ));
        }
    }
    Ok(trimmed)
}

fn map_validation_error(err: ValidationError) -> ApiError {
    match err {
        ValidationError::PayloadTooLarge(msg) => {
            ApiError::with_message(ErrorCode::PayloadTooLarge, msg)
        }
        ValidationError::InvalidBundle(msg) => {
            ApiError::with_message(ErrorCode::InvalidBundle, msg)
        }
        ValidationError::DlpBlocked { .. } => {
            ApiError::with_message(ErrorCode::UnprocessableEntity, err.to_string())
        }
    }
}

fn etag_header(revision: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{revision}\"")).expect("numeric revision etag is valid ASCII")
}

/// 1. `GET /v1/orgs/{slug}/team-bundles?limit=50&offset=0`
pub async fn list_bundles(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<ListQuery>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "GET", &uri, &headers, b"").await?;
    check_rate(
        &st,
        &format!("tb:read:{}", member.user_id),
        RATE_READ_PER_MIN,
        60,
    )
    .await?;

    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let offset = query.offset.unwrap_or(0).max(0);
    let (items, total) = st
        .team_bundles
        .store
        .list_team_bundles(member.team_id, limit, offset)
        .await?;
    let views: Vec<BundleSummaryView> = items.into_iter().map(Into::into).collect();
    Ok(Json(serde_json::json!({
        "items": views,
        "total": total,
    }))
    .into_response())
}

/// 2. `GET /v1/orgs/{slug}/team-bundles/{bundle_id}`
pub async fn get_bundle_detail(
    State(st): State<AppState>,
    Path((slug, bundle_id)): Path<(String, Uuid)>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "GET", &uri, &headers, b"").await?;
    check_rate(
        &st,
        &format!("tb:read:{}", member.user_id),
        RATE_READ_PER_MIN,
        60,
    )
    .await?;

    let detail = st
        .team_bundles
        .store
        .get_team_bundle_detail(member.team_id, bundle_id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;

    let revision = detail.summary.revision;
    let body = serde_json::json!({
        "id": detail.summary.id,
        "slug": detail.summary.slug,
        "title": detail.summary.title,
        "description": detail.summary.description,
        "iconKey": detail.summary.icon_key,
        "ownerUserId": detail.summary.owner_user_id,
        "ownerName": detail.summary.owner_name,
        "status": detail.summary.status,
        "currentVersion": detail.summary.current_version,
        "revision": detail.summary.revision,
        "createdAt": detail.created_at,
        "updatedAt": detail.summary.updated_at,
        "manifest": detail.manifest_json,
        "manifestSha256": detail.manifest_sha256,
        "archiveSha256": detail.archive_sha256,
        "archiveSize": detail.archive_size,
        "unpackedSize": detail.unpacked_size,
        "fileCount": detail.file_count,
        "currentVersionYanked": detail.current_version_yanked,
    });
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(header::ETAG, etag_header(revision));
    Ok(resp)
}

/// 3. `GET /v1/orgs/{slug}/team-bundles/{bundle_id}/versions/{version}/archive`
pub async fn download_archive(
    State(st): State<AppState>,
    Path((slug, bundle_id, version)): Path<(String, Uuid, i32)>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "GET", &uri, &headers, b"").await?;
    check_rate(
        &st,
        &format!("tb:download:{}", member.user_id),
        RATE_DOWNLOAD_PER_MIN,
        60,
    )
    .await?;
    if version < 1 {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }

    let archive = st
        .team_bundles
        .store
        .get_team_bundle_archive(member.team_id, bundle_id, version)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;

    if archive.bundle_status == BundleStatus::Deleted || archive.yanked {
        return Err(ApiError::new(ErrorCode::VersionYanked));
    }

    st.team_bundles
        .store
        .record_team_bundle_download_event(
            member.team_id,
            bundle_id,
            version,
            member.user_id,
            member.grant_id,
            st.team_bundles.clock.now(),
        )
        .await?;

    let mut resp = (StatusCode::OK, archive.archive_bytes).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if let Ok(v) = HeaderValue::from_str(&archive.manifest_sha256) {
        h.insert(HeaderName::from_static("x-bundle-manifest-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&archive.archive_sha256) {
        h.insert(HeaderName::from_static("x-bundle-archive-sha256"), v);
    }
    Ok(resp)
}

/// 4. `POST /v1/orgs/{slug}/team-bundles`
pub async fn create_bundle(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
    RawBody(body): RawBody,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "POST", &uri, &headers, &body).await?;
    check_rate(
        &st,
        &format!("tb:write:{}", member.user_id),
        RATE_WRITE_PER_HOUR,
        3600,
    )
    .await?;
    require_zip_content_type(&headers)?;
    let idem_key = require_idempotency_key(&headers)?;

    let validated = validate_bundle_zip(&body).map_err(map_validation_error)?;
    let now = st.team_bundles.clock.now();
    let idem_req_sha256 = validated.archive_sha256.clone();

    let outcome = st
        .team_bundles
        .store
        .create_team_bundle(NewTeamBundle {
            team_id: member.team_id,
            slug: validated.slug,
            title: validated.title,
            description: validated.description,
            icon_key: validated.icon_key,
            owner_user_id: member.user_id,
            owner_grant_id: member.grant_id,
            manifest_json: validated.manifest_json,
            manifest_sha256: validated.manifest_sha256,
            archive_sha256: validated.archive_sha256,
            archive_bytes: body.to_vec(),
            unpacked_size: validated.unpacked_size,
            file_count: validated.file_count,
            idempotency_key: idem_key,
            idempotency_request_sha256: idem_req_sha256,
            idempotency_expires_at: now + Duration::hours(IDEMPOTENCY_TTL_HOURS),
            now,
        })
        .await?;

    match outcome {
        CreateBundleOutcome::Created(created) => {
            let mut resp = (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "bundleId": created.bundle_id,
                    "slug": created.slug,
                    "title": created.title,
                    "version": created.version,
                    "revision": created.revision,
                    "manifestSha256": created.manifest_sha256,
                    "archiveSha256": created.archive_sha256,
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::ETAG, etag_header(created.revision));
            Ok(resp)
        }
        CreateBundleOutcome::IdempotencyReplay {
            status_code,
            response_json,
        } => {
            let status = StatusCode::from_u16(status_code as u16).unwrap_or(StatusCode::CREATED);
            let mut resp = (status, Json(response_json.clone())).into_response();
            if let Some(rev) = response_json.get("revision").and_then(|v| v.as_i64()) {
                resp.headers_mut().insert(header::ETAG, etag_header(rev));
            }
            Ok(resp)
        }
        CreateBundleOutcome::SlugConflict => Err(ApiError::with_message(
            ErrorCode::Conflict,
            "a team bundle with this slug already exists in the organization",
        )),
        CreateBundleOutcome::IdempotencyConflict => Err(ApiError::with_message(
            ErrorCode::Conflict,
            "Idempotency-Key was already used with a different payload",
        )),
    }
}

/// 5. `POST /v1/orgs/{slug}/team-bundles/{bundle_id}/versions`
pub async fn publish_version(
    State(st): State<AppState>,
    Path((slug, bundle_id)): Path<(String, Uuid)>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
    RawBody(body): RawBody,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "POST", &uri, &headers, &body).await?;
    check_rate(
        &st,
        &format!("tb:write:{}", member.user_id),
        RATE_WRITE_PER_HOUR,
        3600,
    )
    .await?;
    require_zip_content_type(&headers)?;
    let expected_revision = require_if_match_revision(&headers)?;
    let idem_key = require_idempotency_key(&headers)?;

    let validated = validate_bundle_zip(&body).map_err(map_validation_error)?;
    let now = st.team_bundles.clock.now();
    let idem_req_sha256 = hex::encode(Sha256::digest(
        format!("{expected_revision}\n{}", validated.archive_sha256).as_bytes(),
    ));

    let outcome = st
        .team_bundles
        .store
        .publish_team_bundle_version(NewTeamBundleVersion {
            team_id: member.team_id,
            bundle_id,
            expected_revision,
            title: validated.title,
            description: validated.description,
            icon_key: validated.icon_key,
            actor_user_id: member.user_id,
            actor_grant_id: member.grant_id,
            manifest_json: validated.manifest_json,
            manifest_sha256: validated.manifest_sha256,
            archive_sha256: validated.archive_sha256,
            archive_bytes: body.to_vec(),
            unpacked_size: validated.unpacked_size,
            file_count: validated.file_count,
            idempotency_key: idem_key,
            idempotency_request_sha256: idem_req_sha256,
            idempotency_expires_at: now + Duration::hours(IDEMPOTENCY_TTL_HOURS),
            now,
        })
        .await?;

    match outcome {
        PublishVersionOutcome::Published(created) => {
            let mut resp = (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "bundleId": created.bundle_id,
                    "version": created.version,
                    "revision": created.revision,
                    "manifestSha256": created.manifest_sha256,
                    "archiveSha256": created.archive_sha256,
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::ETAG, etag_header(created.revision));
            Ok(resp)
        }
        PublishVersionOutcome::IdempotencyReplay {
            status_code,
            response_json,
        } => {
            let status = StatusCode::from_u16(status_code as u16).unwrap_or(StatusCode::CREATED);
            let mut resp = (status, Json(response_json.clone())).into_response();
            if let Some(rev) = response_json.get("revision").and_then(|v| v.as_i64()) {
                resp.headers_mut().insert(header::ETAG, etag_header(rev));
            }
            Ok(resp)
        }
        PublishVersionOutcome::NotFound => Err(ApiError::new(ErrorCode::NotFound)),
        PublishVersionOutcome::Forbidden => Err(ApiError::with_message(
            ErrorCode::Forbidden,
            "only the active bundle owner with the original membership grant may publish versions",
        )),
        PublishVersionOutcome::RevisionMismatch => {
            Err(ApiError::new(ErrorCode::PreconditionFailed))
        }
        PublishVersionOutcome::IdempotencyConflict => Err(ApiError::with_message(
            ErrorCode::Conflict,
            "Idempotency-Key was already used with a different payload or If-Match revision",
        )),
    }
}

/// 6. `POST /v1/orgs/{slug}/team-bundles/{bundle_id}/versions/{version}/yank`
pub async fn yank_version(
    State(st): State<AppState>,
    Path((slug, bundle_id, version)): Path<(String, Uuid, i32)>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "POST", &uri, &headers, &body).await?;
    check_rate(
        &st,
        &format!("tb:write:{}", member.user_id),
        RATE_WRITE_PER_HOUR,
        3600,
    )
    .await?;
    if version < 1 {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }
    let reason = parse_optional_reason(&body)?;

    // Check whether caller is acting via admin authority (non-owner admin must supply reason).
    let is_admin = member.is_admin();
    if is_admin && reason.is_none() {
        let Some(detail) = st
            .team_bundles
            .store
            .get_team_bundle_detail(member.team_id, bundle_id)
            .await?
        else {
            return Err(ApiError::new(ErrorCode::NotFound));
        };
        let acting_as_owner = detail.summary.status == BundleStatus::Active
            && detail.summary.owner_user_id == member.user_id
            && detail.owner_grant_id == member.grant_id;
        if !acting_as_owner {
            return Err(ApiError::with_message(
                ErrorCode::InvalidRequest,
                "reason is required for organization admin yank",
            ));
        }
    }

    let outcome = st
        .team_bundles
        .store
        .yank_team_bundle_version(
            member.team_id,
            bundle_id,
            version,
            member.user_id,
            member.grant_id,
            is_admin,
            reason.as_deref(),
            st.team_bundles.clock.now(),
        )
        .await?;

    match outcome {
        YankVersionOutcome::Yanked {
            bundle_id,
            version,
            revision,
        } => {
            let mut resp = Json(serde_json::json!({
                "bundleId": bundle_id,
                "version": version,
                "yanked": true,
                "revision": revision,
            }))
            .into_response();
            resp.headers_mut().insert(header::ETAG, etag_header(revision));
            Ok(resp)
        }
        YankVersionOutcome::NotFound => Err(ApiError::new(ErrorCode::NotFound)),
        YankVersionOutcome::Forbidden => Err(ApiError::new(ErrorCode::Forbidden)),
    }
}

/// 7. `DELETE /v1/orgs/{slug}/team-bundles/{bundle_id}`
pub async fn delete_bundle(
    State(st): State<AppState>,
    Path((slug, bundle_id)): Path<(String, Uuid)>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "DELETE", &uri, &headers, &body).await?;
    check_rate(
        &st,
        &format!("tb:write:{}", member.user_id),
        RATE_WRITE_PER_HOUR,
        3600,
    )
    .await?;
    let reason = parse_optional_reason(&body)?;

    let is_admin = member.is_admin();
    if is_admin && reason.is_none() {
        let Some(detail) = st
            .team_bundles
            .store
            .get_team_bundle_detail(member.team_id, bundle_id)
            .await?
        else {
            return Err(ApiError::new(ErrorCode::NotFound));
        };
        let acting_as_owner = detail.summary.status == BundleStatus::Active
            && detail.summary.owner_user_id == member.user_id
            && detail.owner_grant_id == member.grant_id;
        if !acting_as_owner {
            return Err(ApiError::with_message(
                ErrorCode::InvalidRequest,
                "reason is required for organization admin delete",
            ));
        }
    }

    let outcome = st
        .team_bundles
        .store
        .delete_team_bundle(
            member.team_id,
            bundle_id,
            member.user_id,
            member.grant_id,
            is_admin,
            reason.as_deref(),
            st.team_bundles.clock.now(),
        )
        .await?;

    match outcome {
        DeleteBundleOutcome::Deleted {
            bundle_id,
            revision,
        } => Ok(Json(serde_json::json!({
            "bundleId": bundle_id,
            "status": "deleted",
            "revision": revision,
        }))
        .into_response()),
        DeleteBundleOutcome::NotFound => Err(ApiError::new(ErrorCode::NotFound)),
        DeleteBundleOutcome::Forbidden => Err(ApiError::new(ErrorCode::Forbidden)),
    }
}

/// 8. `POST /v1/orgs/{slug}/team-bundles/{bundle_id}/claim`
pub async fn claim_bundle(
    State(st): State<AppState>,
    Path((slug, bundle_id)): Path<(String, Uuid)>,
    uri: OriginalUri,
    Authed(ctx): Authed,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let member = authorize_member(&st, &ctx, &slug, "POST", &uri, &headers, &body).await?;
    check_rate(
        &st,
        &format!("tb:write:{}", member.user_id),
        RATE_WRITE_PER_HOUR,
        3600,
    )
    .await?;
    if !member.is_admin() {
        return Err(ApiError::with_message(
            ErrorCode::Forbidden,
            "only organization owner or admin may claim a frozen bundle",
        ));
    }
    let reason = parse_optional_reason(&body)?;

    let outcome = st
        .team_bundles
        .store
        .claim_team_bundle(
            member.team_id,
            bundle_id,
            member.user_id,
            member.grant_id,
            reason.as_deref(),
            st.team_bundles.clock.now(),
        )
        .await?;

    match outcome {
        ClaimBundleOutcome::Claimed {
            bundle_id,
            owner_user_id,
            revision,
        } => {
            let mut resp = Json(serde_json::json!({
                "bundleId": bundle_id,
                "ownerUserId": owner_user_id,
                "status": "active",
                "revision": revision,
            }))
            .into_response();
            resp.headers_mut().insert(header::ETAG, etag_header(revision));
            Ok(resp)
        }
        ClaimBundleOutcome::NotFound => Err(ApiError::new(ErrorCode::NotFound)),
        ClaimBundleOutcome::NotFrozen => Err(ApiError::with_message(
            ErrorCode::Conflict,
            "only frozen bundles can be claimed",
        )),
    }
}
