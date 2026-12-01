//! axum router for the auth API.
//!
//! * No CORS layer: Hub's clients are desktop apps calling from Rust, and without
//!   CORS headers browsers refuse cross-origin reads of every response.
//! * Bodies are limited to 16 KiB; oversize requests get `payload_too_large`.
//! * Request tracing logs method, path and status only — never headers or bodies.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, FromRequest, FromRequestParts, Path, Request, State,
};
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{DefaultMakeSpan, TraceLayer};
use uuid::Uuid;

use crate::api::{
    DeviceList, EmailSendRequest, EmailVerifyRequest, RefreshRequest, SmsSendRequest,
    SmsVerifyRequest,
};
use crate::error::{ApiError, ErrorCode};
use crate::service::{AuthContext, AuthService};

pub const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub svc: Arc<AuthService>,
    /// Use `X-Forwarded-For` (rightmost entry) as the client IP. Enable only behind a
    /// reverse proxy that overwrites/appends it (the bundled Caddy does).
    pub trust_proxy_headers: bool,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/auth/sms/send", post(sms_send))
        .route("/v1/auth/sms/verify", post(sms_verify))
        .route("/v1/auth/email/send", post(email_send))
        .route("/v1/auth/email/verify", post(email_verify))
        .route("/v1/auth/refresh", post(refresh))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/me", get(me))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        .route("/healthz", get(|| async { "ok" }))
        .fallback(|| async { ApiError::new(ErrorCode::NotFound) })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(DefaultMakeSpan::new().include_headers(false)),
        )
        .with_state(state)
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

fn map_json_rejection(rej: JsonRejection) -> ApiError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::new(ErrorCode::PayloadTooLarge)
    } else {
        // serde messages can quote input values; keep them out of the response.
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
        state.svc.authenticate(token.trim()).await.map(Authed)
    }
}

// -------------------------------------------------------------------- handlers

async fn sms_send(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<SmsSendRequest>,
) -> Result<Response, ApiError> {
    let r = st.svc.sms_send(&req.phone, ip).await?;
    Ok((StatusCode::ACCEPTED, Json(r)).into_response())
}

async fn sms_verify(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<SmsVerifyRequest>,
) -> Result<Response, ApiError> {
    let r = st
        .svc
        .sms_verify(&req.phone, &req.code, &req.device, ip)
        .await?;
    Ok(Json(r).into_response())
}

async fn email_send(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<EmailSendRequest>,
) -> Result<Response, ApiError> {
    let r = st.svc.email_send(&req.email, ip).await?;
    Ok((StatusCode::ACCEPTED, Json(r)).into_response())
}

async fn email_verify(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(req): ApiJson<EmailVerifyRequest>,
) -> Result<Response, ApiError> {
    let r = st
        .svc
        .email_verify(&req.email, &req.code, &req.device, ip)
        .await?;
    Ok(Json(r).into_response())
}

async fn refresh(
    State(st): State<AppState>,
    ApiJson(req): ApiJson<RefreshRequest>,
) -> Result<Response, ApiError> {
    Ok(Json(st.svc.refresh(&req.refresh_token).await?).into_response())
}

async fn logout(State(st): State<AppState>, Authed(ctx): Authed) -> Result<StatusCode, ApiError> {
    st.svc.logout(&ctx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn me(State(st): State<AppState>, Authed(ctx): Authed) -> Result<Response, ApiError> {
    Ok(Json(st.svc.me(&ctx).await?).into_response())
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
    Ok(StatusCode::NO_CONTENT)
}
