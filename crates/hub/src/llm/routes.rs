//! HTTP entry points for the organization LLM gateway.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::http::{AppState, Authed};

use super::error::LlmError;
use super::proxy;

/// `GET /v1/me/llm-catalog`.
///
/// Unavailable is distinct from an authoritative empty catalog.
pub async fn catalog(
    State(st): State<AppState>,
    Authed(ctx): Authed,
) -> Result<Response, LlmError> {
    let Some(gateway) = st.llm.as_ref() else {
        return Err(LlmError::unavailable());
    };
    let catalog = gateway
        .catalog(ctx.user_id)
        .await
        .map_err(|_| LlmError::unavailable())?;
    Ok(Json(catalog).into_response())
}

/// `POST /v1/orgs/{slug}/llm/anthropic/v1/messages`.
pub async fn messages(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    Authed(ctx): Authed,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, LlmError> {
    let Some(gateway) = st.llm.as_ref() else {
        return Err(LlmError::upstream_unavailable());
    };
    let limit = gateway.settings().max_body_bytes;
    use axum::body::HttpBody;
    let wire = body
        .size_hint()
        .upper()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(limit)
        .min(limit);
    let decoded = if headers.contains_key("content-encoding") {
        limit
    } else {
        0
    };
    let _reservation = proxy::reserve_body(wire.saturating_add(decoded))?;
    let body = axum::body::to_bytes(body, wire)
        .await
        .map_err(|_| LlmError::payload_too_large())?;
    proxy::forward(gateway, &ctx, &slug, &headers, body).await
}
