//! HTTP entry points for the organization LLM gateway.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::http::{AppState, Authed};

use super::error::LlmError;
use super::proxy;

/// `GET /v1/me/llm-catalog`.
///
/// When the gateway has no master key it is disabled and every user simply sees
/// an empty catalog, so the client falls back to its personal providers.
pub async fn catalog(
    State(st): State<AppState>,
    Authed(ctx): Authed,
) -> Result<Response, LlmError> {
    let Some(gateway) = st.llm.as_ref() else {
        return Ok(Json(serde_json::json!({ "orgs": [] })).into_response());
    };
    let catalog = gateway
        .catalog(ctx.user_id)
        .await
        .map_err(LlmError::internal)?;
    Ok(Json(catalog).into_response())
}

/// `POST /v1/orgs/{slug}/llm/anthropic/v1/messages`.
pub async fn messages(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    Authed(ctx): Authed,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, LlmError> {
    let Some(gateway) = st.llm.as_ref() else {
        return Err(LlmError::upstream_unavailable());
    };
    proxy::forward(gateway, &ctx, &slug, &headers, body).await
}
