//! Anthropic-compatible error responses for the LLM proxy.
//!
//! The body mirrors the upstream protocol so the Claude SDK renders a friendly
//! message instead of a parse failure:
//!
//! ```json
//! {"type":"error","error":{"type":"rate_limit_error","code":"org_quota_exceeded","message":"..."}}
//! ```
//!
//! No message ever contains request or response content.

use std::borrow::Cow;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct LlmError {
    pub status: StatusCode,
    pub code: &'static str,
    message: Cow<'static, str>,
    retry_after: Option<u64>,
    scope: Option<&'static str>,
}

impl LlmError {
    pub fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        LlmError {
            status,
            code,
            message: message.into(),
            retry_after: None,
            scope: None,
        }
    }

    pub fn invalid_request(message: impl Into<Cow<'static, str>>) -> Self {
        LlmError::new(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    pub fn payload_too_large() -> Self {
        LlmError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds the 16 MiB limit",
        )
    }

    pub fn unsupported_media_type() -> Self {
        LlmError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Unsupported Content-Encoding; only gzip and identity are supported",
        )
    }

    pub fn not_a_member() -> Self {
        LlmError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "You are not a member of this organization",
        )
    }

    pub fn model_not_allowed() -> Self {
        LlmError::new(
            StatusCode::FORBIDDEN,
            "model_not_allowed",
            "This model is not enabled for your organization",
        )
    }

    pub fn device_pop_invalid() -> Self {
        LlmError::new(
            StatusCode::FORBIDDEN,
            "device_pop_invalid",
            "Request signature is missing or invalid",
        )
    }

    pub fn concurrency_exceeded() -> Self {
        LlmError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "concurrency_limit_exceeded",
            "Too many concurrent requests for this account",
        )
    }

    pub fn rate_limited(retry_after_seconds: u64) -> Self {
        LlmError {
            retry_after: Some(retry_after_seconds.max(1)),
            ..LlmError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                "Request rate limit exceeded; try again shortly",
            )
        }
    }

    pub fn quota_exceeded(scope: &'static str) -> Self {
        let message = match scope {
            "org" | "team_daily" | "team_monthly" => "Organization quota exceeded",
            "group" => "Model group quota exceeded",
            "model" => "Model quota exceeded",
            _ => "Member quota exceeded",
        };
        Self {
            scope: Some(scope),
            ..Self::new(StatusCode::TOO_MANY_REQUESTS, "org_quota_exceeded", message)
        }
    }
    pub fn unavailable() -> Self {
        Self {
            retry_after: Some(2),
            ..Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "gateway_unavailable",
                "Gateway unavailable; try again later",
            )
        }
    }

    pub fn upstream_unavailable() -> Self {
        LlmError::new(
            StatusCode::BAD_GATEWAY,
            "upstream_unavailable",
            "The model provider is unavailable; try again later",
        )
    }

    pub fn upstream_rate_limited() -> Self {
        LlmError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "upstream_unavailable",
            "The model provider is rate limiting requests; try again later",
        )
    }

    /// Log the cause (never a request body) and return an opaque 500.
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "llm gateway internal error");
        LlmError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "The gateway encountered an internal error",
        )
    }

    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    error: ErrorInner<'a>,
}

#[derive(Serialize)]
struct ErrorInner<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    code: &'static str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
}

fn anthropic_type(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 | 413 | 415 | 422 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        500..=599 => "api_error",
        _ => "api_error",
    }
}

impl IntoResponse for LlmError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            kind: "error",
            error: ErrorInner {
                kind: anthropic_type(self.status),
                code: self.code,
                message: &self.message,
                scope: self.scope,
            },
        };
        let mut response = (self.status, axum::Json(body)).into_response();
        if self.scope.is_some() {
            response
                .headers_mut()
                .insert("x-should-retry", HeaderValue::from_static("false"));
        }
        if let Some(seconds) = self.retry_after {
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}
