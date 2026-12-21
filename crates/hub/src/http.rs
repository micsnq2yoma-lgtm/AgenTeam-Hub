//! axum router for the auth, teams, speech and Skills APIs.
//!
//! * No CORS layer: Hub's clients are desktop apps calling from Rust, and without
//!   CORS headers browsers refuse cross-origin reads of every response.
//! * Bodies are limited to 16 KiB (256 KiB for avatar uploads, 16 MiB for CI Skill
//!   publishing and for organization LLM prompts); oversize requests get
//!   `payload_too_large`.
//! * Request tracing logs a standard method, registered route template, status and
//!   latency — never raw URIs, dynamic path values, headers or bodies.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, JsonRejection};
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, FromRequest, FromRequestParts, MatchedPath, Path, Request, State,
};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use uuid::Uuid;

use crate::api::{
    ChallengeRequest, DeleteAccountRequest, DeleteCodeRequest, DeviceList, EmailSendRequest,
    EmailVerifyRequest, ProfileUpdate, RefreshRequest, SmsSendRequest, SmsVerifyRequest,
};
use crate::desktop_updates::DesktopUpdatesService;
use crate::error::{ApiError, ErrorCode};
use crate::service::{AuthContext, AuthService, MAX_AVATAR_BYTES};
use crate::skills::{
    InstalledReport, PolicyRequest, PublishRequest, PublisherToken, SkillsService, YankRequest,
    MAX_PUBLISH_BODY_BYTES,
};
use crate::store::quota::Limits;
use crate::team_bundles::TeamBundleService;
use crate::teams::{CreateTeamCodeRequest, CreateTeamRequest, JoinTeamRequest, TeamService};

pub const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub svc: Arc<AuthService>,
    pub skills: Arc<SkillsService>,
    pub teams: Arc<TeamService>,
    pub team_bundles: Arc<TeamBundleService>,
    pub desktop_updates: Arc<DesktopUpdatesService>,
    /// Organization LLM gateway; `None` when no `HUB_LLM_MASTER_KEY` is set.
    pub llm: Option<Arc<crate::llm::LlmGateway>>,
    pub speech: Option<Arc<crate::speech::owner::Owner>>,
    pub speech_limits: Limits,
    pub speech_global_limits: Option<Limits>,
    pub speech_max_active_jobs: Option<u32>,
    /// Use `X-Forwarded-For` (rightmost entry) as the client IP. Enable only behind a
    /// reverse proxy that overwrites/appends it (the bundled Caddy does).
    pub trust_proxy_headers: bool,
}

pub fn router(state: AppState) -> Router {
    let upload_timeout = state
        .speech
        .as_ref()
        .map_or(Duration::from_secs(30), |owner| {
            owner.media.upload_timeout()
        });
    // LLM requests are multi-megabyte prompts with long, incremental replies, so
    // this route opts out of both the global body limit and the 30s timeout below.
    let llm_body_limit = state
        .llm
        .as_ref()
        .map_or(MAX_BODY_BYTES, |gateway| gateway.settings().max_body_bytes);
    Router::new()
        .route("/v1/auth/challenge", post(issue_challenge))
        .route("/v1/auth/sms/send", post(sms_send))
        .route("/v1/auth/sms/verify", post(sms_verify))
        .route("/v1/auth/email/send", post(email_send))
        .route("/v1/auth/email/verify", post(email_verify))
        .route("/v1/auth/refresh", post(refresh))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/me", get(me).patch(update_profile).delete(delete_me))
        .route("/v1/teams/{team_id}/icon", get(crate::icons::member))
        .route("/v1/me/llm-catalog", get(crate::llm::catalog))
        .route("/v1/me/delete-code", post(send_delete_code))
        .route("/v1/me/teams/{team_id}", delete(leave_team))
        .route("/v1/teams/join", post(join_team))
        .route(
            "/v1/me/avatar",
            get(get_avatar)
                .put(set_avatar)
                .delete(clear_avatar)
                .layer(DefaultBodyLimit::max(MAX_AVATAR_BYTES)),
        )
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        .route("/v1/devices/current/skills", put(report_installed))
        .route("/v1/skills", get(list_skills))
        .route("/v1/skills/{name}/versions", get(list_versions))
        .route(
            "/v1/skills/{name}/versions/{version}/bundle",
            get(download_bundle),
        )
        .route("/v1/admin/skills", get(admin_list_skills))
        .route("/v1/admin/skills/{name}/policy", put(admin_set_policy))
        .route(
            "/v1/admin/skills/{name}/versions/{version}/yank",
            post(admin_yank).delete(admin_unyank),
        )
        .route(
            "/v1/admin/teams",
            post(admin_create_team).get(admin_list_teams),
        )
        .route(
            "/v1/admin/teams/{team_id}/codes",
            post(admin_create_team_code).get(admin_list_team_codes),
        )
        .route(
            "/v1/admin/teams/{team_id}/codes/rotate",
            post(admin_rotate_team_codes),
        )
        .route(
            "/v1/admin/teams/{team_id}/codes/{code_id}",
            delete(admin_revoke_team_code),
        )
        .route(
            "/v1/admin/teams/{team_id}/members",
            get(admin_list_team_members),
        )
        .route(
            "/v1/admin/teams/{team_id}/members/{user_id}",
            delete(admin_remove_team_member),
        )
        // The only large body: CI publishes a base64 bundle. The route-level limit
        // overrides the 16 KiB default below.
        .route(
            "/v1/publish/skills",
            post(publish_skill).layer(DefaultBodyLimit::max(MAX_PUBLISH_BODY_BYTES)),
        )
        .route(
            "/v1/speech/jobs/{id}",
            get(read_speech_job)
                .delete(crate::speech::routes::delete_job)
                .head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route(
            "/v1/speech/blobs/{token}",
            get(crate::speech::routes::blob).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route("/v1/speech/usage", get(member_usage))
        .route("/v1/admin/speech/usage/{member}", get(admin_usage))
        .route(
            "/v1/orgs/{slug}/team-bundles/{bundle_id}",
            get(crate::team_bundles::routes::get_bundle_detail)
                .delete(crate::team_bundles::routes::delete_bundle),
        )
        .route(
            "/v1/orgs/{slug}/team-bundles/{bundle_id}/versions/{version}/archive",
            get(crate::team_bundles::routes::download_archive),
        )
        .route(
            "/v1/orgs/{slug}/team-bundles/{bundle_id}/versions/{version}/yank",
            post(crate::team_bundles::routes::yank_version),
        )
        .route(
            "/v1/orgs/{slug}/team-bundles/{bundle_id}/claim",
            post(crate::team_bundles::routes::claim_bundle),
        )
        .route(
            "/v1/desktop-updates/eligibility",
            get(crate::desktop_updates::routes::eligibility),
        )
        .route(
            "/v1/desktop-updates/beta/latest/{target}",
            get(crate::desktop_updates::routes::beta_latest),
        )
        .route(
            "/v1/desktop-updates/beta/authorize-install",
            post(crate::desktop_updates::routes::authorize_install),
        )
        .route(
            "/v1/desktop-updates/admin/candidates",
            post(crate::desktop_updates::routes::admin_create_candidate),
        )
        .route(
            "/v1/desktop-updates/admin/candidates/{release_id}/activate",
            post(crate::desktop_updates::routes::admin_activate_candidate),
        )
        .route(
            "/v1/desktop-updates/admin/candidates/{release_id}/revoke",
            post(crate::desktop_updates::routes::admin_revoke_candidate),
        )
        .route(
            "/v1/desktop-updates/admin/candidates/{release_id}/promote",
            post(crate::desktop_updates::routes::admin_promote_candidate),
        )
        .route("/healthz", get(|| async { "ok" }))
        .fallback(|| async { ApiError::new(ErrorCode::NotFound) })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .route(
            "/v1/speech/jobs",
            post(crate::speech::routes::upload).layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                upload_timeout,
            )),
        )
        // Mounted after the global layers on purpose: long streaming generations
        // must not be cut off at 16 KiB or 30 seconds. Upstream timeouts
        // (connect 10s / idle 90s / total 600s) are enforced by the gateway.
        .route(
            "/v1/orgs/{slug}/llm/anthropic/v1/messages",
            post(crate::llm::messages).layer(DefaultBodyLimit::max(llm_body_limit)),
        )
        // Team bundle upload routes opt out of the global 16 KiB / 30s limits and
        // enforce their own 8 MiB / 60s bounds.
        .merge(
            Router::new()
                .route(
                    "/v1/orgs/{slug}/team-bundles",
                    get(crate::team_bundles::routes::list_bundles)
                        .post(crate::team_bundles::routes::create_bundle),
                )
                .route(
                    "/v1/orgs/{slug}/team-bundles/{bundle_id}/versions",
                    post(crate::team_bundles::routes::publish_version),
                )
                .layer(DefaultBodyLimit::max(
                    crate::team_bundles::routes::MAX_UPLOAD_BODY_BYTES,
                ))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_secs(60),
                )),
        )
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(request_span)
                .on_response(DefaultOnResponse::new().include_headers(false)),
        )
        .with_state(state)
}

fn request_span(request: &Request) -> tracing::Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unknown");
    let method = match request.method().as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "OTHER",
    };
    tracing::debug_span!("request", method, route)
}

// ------------------------------------------------------------------ extractors

/// JSON body whose rejections become structured `ApiError`s.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => Ok(ApiJson(v)),
            Err(rej) => Err(map_json_rejection(rej)),
        }
    }
}

/// Optional JSON body: accepts an empty body (`None`) or a valid JSON payload.
pub struct OptionalApiJson<T>(pub Option<T>);

impl<S, T> FromRequest<S> for OptionalApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|rej| {
            if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::new(ErrorCode::PayloadTooLarge)
            } else {
                ApiError::new(ErrorCode::InvalidRequest)
            }
        })?;
        if bytes.is_empty() {
            return Ok(OptionalApiJson(None));
        }
        serde_json::from_slice(&bytes)
            .map(|v| OptionalApiJson(Some(v)))
            .map_err(|_| ApiError::new(ErrorCode::InvalidRequest))
    }
}

fn map_json_rejection(rej: JsonRejection) -> ApiError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::new(ErrorCode::PayloadTooLarge)
    } else {
        ApiError::new(ErrorCode::InvalidRequest)
    }
}

pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        if state.trust_proxy_headers {
            let forwarded = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok());
            if let Some(ip) = forwarded {
                return Ok(ClientIp(ip));
            }
        }
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        Ok(ClientIp(peer))
    }
}

pub struct Authed(pub AuthContext);

impl FromRequestParts<AppState> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| ApiError::new(ErrorCode::InvalidToken))?;
        state
            .svc
            .authenticate_with_version(
                token.trim(),
                crate::device_version::from_headers(&parts.headers),
            )
            .await
            .map(Authed)
    }
}

fn bearer(parts: &Parts) -> Result<&str, ApiError> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidToken))
}

/// A member whose account has the `admin` role.
pub struct Admin(pub AuthContext);

impl FromRequestParts<AppState> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let ctx = state
            .svc
            .authenticate_with_version(
                bearer(parts)?,
                crate::device_version::from_headers(&parts.headers),
            )
            .await?;
        state.skills.require_admin(&ctx).await?;
        Ok(Admin(ctx))
    }
}

/// AgenTeam-Skills CI, authenticated by a publisher token (not a user token).
pub struct Publisher(pub PublisherToken);

impl FromRequestParts<AppState> for Publisher {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        state
            .skills
            .authenticate_publisher(bearer(parts)?)
            .await
            .map(Publisher)
    }
}

async fn read_speech_job(
    State(st): State<AppState>,
    Authed(member): Authed,
    Path(job): Path<String>,
) -> Result<Response, ApiError> {
    let job = Uuid::parse_str(&job).map_err(|_| ApiError::new(ErrorCode::JobNotFound))?;
    let result =
        crate::speech::jobs::read(st.svc.store().as_ref(), member.user_id, job, st.svc.now())
            .await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)).into_response())
}

async fn member_usage(
    State(st): State<AppState>,
    Authed(member): Authed,
) -> Result<Response, ApiError> {
    usage(&st, member.user_id).await
}

async fn admin_usage(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path(member): Path<Uuid>,
) -> Result<Response, ApiError> {
    usage(&st, member).await
}

async fn usage(st: &AppState, member: Uuid) -> Result<Response, ApiError> {
    use chrono::{Datelike, Months};
    use serde_json::json;
    let day = st.svc.now().date_naive();
    let used = st
        .svc
        .store()
        .confirmed_usage(member, day)
        .await
        .map_err(|_| ApiError::new(ErrorCode::Internal))?;
    let limits = crate::speech::routes::effective_user_limits(st, member).await?;
    let next_day = day.succ_opt();
    let next_month = day
        .with_day(1)
        .and_then(|first| first.checked_add_months(Months::new(1)));
    let window = |amount: i64, limit: i64, reset: Option<chrono::NaiveDate>| {
        let reset = reset
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .ok_or_else(|| ApiError::new(ErrorCode::Internal))?;
        Ok::<_, ApiError>(
            json!({"used_minutes":amount as f64 / 60_000.0, "limit_minutes":limit as f64 / 60_000.0, "resets_at":reset.and_utc()}),
        )
    };
    Ok(Json(json!({
        "day": window(used.daily_ms, limits.daily_ms, next_day)?,
        "month": window(used.monthly_ms, limits.monthly_ms, next_month)?
    }))
    .into_response())
}

// -------------------------------------------------------------------- handlers

async fn issue_challenge(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<ChallengeRequest>,
) -> Result<Response, ApiError> {
    let r = st.svc.issue_challenge(&req, ip).await?;
    Ok(Json(r).into_response())
}

async fn sms_send(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<SmsSendRequest>,
) -> Result<Response, ApiError> {
    let proof = req.challenge_proof()?;
    let r = st
        .svc
        .sms_send_with_proof(&req.phone, proof.as_ref(), ip)
        .await?;
    Ok((StatusCode::ACCEPTED, Json(r)).into_response())
}

async fn sms_verify(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SmsVerifyRequest>,
) -> Result<Response, ApiError> {
    let r = st
        .svc
        .sms_verify(&req.phone, &req.code, &req.device, ip)
        .await?;
    if let Some(version) = crate::device_version::from_headers(&headers) {
        st.svc
            .observe_version(r.device.id, version, st.svc.now())
            .await;
    }
    Ok(Json(r).into_response())
}

async fn email_send(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<EmailSendRequest>,
) -> Result<Response, ApiError> {
    let proof = req.challenge_proof()?;
    let r = st
        .svc
        .email_send_with_proof(&req.email, proof.as_ref(), ip)
        .await?;
    Ok((StatusCode::ACCEPTED, Json(r)).into_response())
}

async fn email_verify(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ApiJson(req): ApiJson<EmailVerifyRequest>,
) -> Result<Response, ApiError> {
    let r = st
        .svc
        .email_verify(&req.email, &req.code, &req.device, ip)
        .await?;
    if let Some(version) = crate::device_version::from_headers(&headers) {
        st.svc
            .observe_version(r.device.id, version, st.svc.now())
            .await;
    }
    Ok(Json(r).into_response())
}

async fn refresh(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let body = body.map_err(|e| map_json_rejection(e.into()))?;
    let Json(req) = Json::<RefreshRequest>::from_bytes(&body).map_err(map_json_rejection)?;
    Ok(Json(
        st.svc
            .refresh_with_version(
                &req.refresh_token,
                crate::device_version::from_headers(&headers),
                &headers,
                &body,
            )
            .await?,
    )
    .into_response())
}

async fn logout(State(st): State<AppState>, Authed(ctx): Authed) -> Result<StatusCode, ApiError> {
    st.svc.logout(&ctx).await?;
    if let Some(g) = &st.llm {
        g.runtime().cancel_device(ctx.device_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn me(State(st): State<AppState>, Authed(ctx): Authed) -> Result<Response, ApiError> {
    Ok(Json(st.svc.me(&ctx).await?).into_response())
}

async fn send_delete_code(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Authed(ctx): Authed,
    OptionalApiJson(body): OptionalApiJson<DeleteCodeRequest>,
) -> Result<Response, ApiError> {
    let channel = body.and_then(|r| r.identity_kind());
    let r = st.svc.send_delete_code(&ctx, channel, ip).await?;
    Ok((StatusCode::ACCEPTED, Json(r)).into_response())
}

async fn delete_me(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Authed(ctx): Authed,
    ApiJson(req): ApiJson<DeleteAccountRequest>,
) -> Result<StatusCode, ApiError> {
    let job_ids = st
        .svc
        .delete_me(&ctx, &req.code, req.identity_kind(), ip)
        .await?;
    if let Some(g) = &st.llm {
        g.runtime().cancel_user(ctx.user_id);
    }
    if let Some(owner) = &st.speech {
        owner.stop_user_jobs(ctx.user_id, &job_ids).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn update_profile(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    ApiJson(req): ApiJson<ProfileUpdate>,
) -> Result<Response, ApiError> {
    let Some(display_name) = req.display_name else {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    };
    Ok(Json(st.svc.update_profile(&ctx, display_name.as_deref()).await?).into_response())
}

async fn get_avatar(State(st): State<AppState>, Authed(ctx): Authed) -> Result<Response, ApiError> {
    let (mime, bytes) = st.svc.avatar(&ctx).await?;
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&mime).map_err(ApiError::internal)?,
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn set_avatar(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let body = body.map_err(|rej| {
        if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::new(ErrorCode::PayloadTooLarge)
        } else {
            ApiError::new(ErrorCode::InvalidRequest)
        }
    })?;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    Ok(Json(st.svc.set_avatar(&ctx, content_type, &body).await?).into_response())
}

async fn clear_avatar(
    State(st): State<AppState>,
    Authed(ctx): Authed,
) -> Result<Response, ApiError> {
    Ok(Json(st.svc.clear_avatar(&ctx).await?).into_response())
}

async fn list_devices(
    State(st): State<AppState>,
    Authed(ctx): Authed,
) -> Result<Response, ApiError> {
    let devices = st.svc.devices(&ctx).await?;
    Ok(Json(DeviceList { devices }).into_response())
}

async fn revoke_device(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    st.svc.revoke_device(&ctx, id).await?;
    if let Some(g) = &st.llm {
        g.runtime().cancel_device(id);
    }
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------- teams

async fn join_team(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Authed(ctx): Authed,
    ApiJson(req): ApiJson<JoinTeamRequest>,
) -> Result<Response, ApiError> {
    let r = st.teams.join_team(&ctx, ip, &req.code).await?;
    Ok(Json(r).into_response())
}

async fn leave_team(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    Path(team_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    st.teams.leave_team(&ctx, team_id).await?;
    if let Some(g) = &st.llm {
        g.runtime().cancel_member(team_id, ctx.user_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_create_team(
    State(st): State<AppState>,
    Admin(_): Admin,
    ApiJson(req): ApiJson<CreateTeamRequest>,
) -> Result<Response, ApiError> {
    let team = st.teams.create_team(req).await?;
    Ok((StatusCode::CREATED, Json(team)).into_response())
}

async fn admin_list_teams(
    State(st): State<AppState>,
    Admin(_): Admin,
) -> Result<Response, ApiError> {
    let teams = st.teams.list_teams().await?;
    Ok(Json(serde_json::json!({ "teams": teams })).into_response())
}

async fn admin_create_team_code(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path(team_id): Path<String>,
    OptionalApiJson(body): OptionalApiJson<CreateTeamCodeRequest>,
) -> Result<Response, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let req = body.unwrap_or(CreateTeamCodeRequest {
        max_uses: None,
        expires_in_hours: None,
        note: None,
    });
    let r = st.teams.create_code(team_id, req).await?;
    Ok((StatusCode::CREATED, Json(r)).into_response())
}

async fn admin_list_team_codes(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path(team_id): Path<String>,
) -> Result<Response, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let codes = st.teams.list_codes(team_id).await?;
    Ok(Json(serde_json::json!({ "codes": codes })).into_response())
}

async fn admin_revoke_team_code(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path((team_id, code_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let code_id = Uuid::parse_str(&code_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    st.teams.revoke_code(team_id, code_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_rotate_team_codes(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path(team_id): Path<String>,
    OptionalApiJson(body): OptionalApiJson<CreateTeamCodeRequest>,
) -> Result<Response, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let req = body.unwrap_or(CreateTeamCodeRequest {
        max_uses: None,
        expires_in_hours: None,
        note: None,
    });
    let r = st.teams.rotate_codes(team_id, req).await?;
    Ok((StatusCode::CREATED, Json(r)).into_response())
}

async fn admin_list_team_members(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path(team_id): Path<String>,
) -> Result<Response, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let members = st.teams.list_members(team_id).await?;
    Ok(Json(serde_json::json!({ "members": members })).into_response())
}

async fn admin_remove_team_member(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path((team_id, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let team_id = Uuid::parse_str(&team_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    let user_id = Uuid::parse_str(&user_id).map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    st.teams.remove_member(team_id, user_id).await?;
    if let Some(g) = &st.llm {
        g.runtime().cancel_member(team_id, user_id);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------- skills

async fn list_skills(
    State(st): State<AppState>,
    Authed(ctx): Authed,
) -> Result<Response, ApiError> {
    Ok(Json(st.skills.catalog_for_user(ctx.user_id).await?).into_response())
}

async fn list_versions(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    Ok(Json(st.skills.versions_for_user(ctx.user_id, &name).await?).into_response())
}

async fn download_bundle(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    Path((name, version)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (sha256, bytes) = st
        .skills
        .bundle_for_user(ctx.user_id, &name, &version)
        .await?;
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    if let Ok(v) = HeaderValue::from_str(&sha256) {
        h.insert("x-skill-sha256", v);
    }
    Ok(resp)
}

async fn report_installed(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    ApiJson(req): ApiJson<InstalledReport>,
) -> Result<StatusCode, ApiError> {
    st.skills.report_installed(&ctx, &req).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_list_skills(
    State(st): State<AppState>,
    Admin(_): Admin,
) -> Result<Response, ApiError> {
    Ok(Json(st.skills.admin_list().await?).into_response())
}

async fn admin_set_policy(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path(name): Path<String>,
    ApiJson(req): ApiJson<PolicyRequest>,
) -> Result<StatusCode, ApiError> {
    st.skills.set_policy(&name, req.policy).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_yank(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path((name, version)): Path<(String, String)>,
    ApiJson(req): ApiJson<YankRequest>,
) -> Result<StatusCode, ApiError> {
    st.skills
        .set_yanked(&name, &version, Some(&req.reason))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_unyank(
    State(st): State<AppState>,
    Admin(_): Admin,
    Path((name, version)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    st.skills.set_yanked(&name, &version, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn publish_skill(
    State(st): State<AppState>,
    Publisher(token): Publisher,
    ApiJson(req): ApiJson<PublishRequest>,
) -> Result<Response, ApiError> {
    let r = st.skills.publish(&token, req).await?;
    let status = if r.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(r)).into_response())
}
