//! Structured API errors matching `ErrorCode` in AgenTeam-Protocol
//! `hub-api/{auth,skills,speech}.openapi.yaml`.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::identity::IdentifierError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    InvalidPhone,
    UnsupportedPhoneRegion,
    InvalidEmail,
    UnsupportedEmailDomain,
    InvalidDevice,
    InvalidCode,
    ChallengeRequired,
    InvalidChallenge,
    UpgradeRequired,
    NotInvited,
    AccountDisabled,
    InvalidToken,
    RefreshVersionConflict,
    NotFound,
    SkillNotFound,
    JobNotFound,
    InvalidProfile,
    InvalidAvatar,
    PayloadTooLarge,
    RateLimited,
    TooManyAttempts,
    UpstreamUnavailable,
    Internal,
    Forbidden,
    InvalidTeamCode,
    AlreadyTeamMember,
    SoleTeamOwner,
    SpeechNotEnabled,
    VersionYanked,
    InvalidBundle,
    InvalidSignature,
    VersionExists,
    Conflict,
    PreconditionFailed,
    UnprocessableEntity,
}

impl ErrorCode {
    pub fn status(self) -> StatusCode {
        use ErrorCode::*;
        match self {
            InvalidRequest
            | InvalidPhone
            | UnsupportedPhoneRegion
            | InvalidEmail
            | UnsupportedEmailDomain
            | InvalidDevice
            | InvalidCode
            | ChallengeRequired
            | InvalidChallenge
            | InvalidProfile
            | InvalidAvatar
            | InvalidBundle
            | InvalidSignature => StatusCode::BAD_REQUEST,
            UpgradeRequired => StatusCode::UPGRADE_REQUIRED,
            NotInvited | AccountDisabled | Forbidden | InvalidTeamCode | SpeechNotEnabled => {
                StatusCode::FORBIDDEN
            }
            VersionYanked => StatusCode::GONE,
            VersionExists | AlreadyTeamMember | SoleTeamOwner | Conflict => StatusCode::CONFLICT,
            PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            UnprocessableEntity => StatusCode::UNPROCESSABLE_ENTITY,
            RefreshVersionConflict => StatusCode::CONFLICT,
            InvalidToken => StatusCode::UNAUTHORIZED,
            JobNotFound | SkillNotFound | NotFound => StatusCode::NOT_FOUND,
            PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            RateLimited | TooManyAttempts => StatusCode::TOO_MANY_REQUESTS,
            UpstreamUnavailable => StatusCode::BAD_GATEWAY,
            Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn default_message(self) -> &'static str {
        use ErrorCode::*;
        match self {
            InvalidRequest => "malformed request",
            InvalidPhone => "not a valid mobile number",
            UnsupportedPhoneRegion => "only mainland China (+86) mobile numbers are supported",
            InvalidEmail => "not a valid email address",
            UnsupportedEmailDomain => "this email domain is not supported",
            InvalidDevice => "invalid device name or platform",
            InvalidCode => "the code is wrong or has expired",
            ChallengeRequired => "an auth challenge is required before sending a code",
            InvalidChallenge => "the auth challenge is invalid, expired, or already used",
            UpgradeRequired => "请更新至最新版 AgenTeam 后注册",
            NotInvited => "this phone number or email has not been invited",
            AccountDisabled => "this account has been disabled",
            InvalidToken => "token is invalid, expired or revoked",
            RefreshVersionConflict => "refresh successor consumed; reload shared credentials",
            NotFound => "not found",
            SkillNotFound => "skill not found",
            JobNotFound => "job not found",
            InvalidProfile => "display name must be 1-32 characters without control characters",
            InvalidAvatar => "avatar must be a WebP, PNG or JPEG image matching its content type",
            PayloadTooLarge => "request body too large",
            RateLimited => "too many requests; try again later",
            TooManyAttempts => "too many failed attempts; try again later",
            UpstreamUnavailable => "message provider unavailable; try again later",
            Internal => "internal error",
            Forbidden => "this action is forbidden",
            InvalidTeamCode => "team code is invalid, expired, or revoked",
            AlreadyTeamMember => "already a member of this team",
            SoleTeamOwner => "transfer or disband owned teams with other members first",
            SpeechNotEnabled => "cloud transcription is not enabled for this account",
            VersionYanked => "this version has been withdrawn",
            InvalidBundle => "bundle is not valid base64, too large, or does not match sha256",
            InvalidSignature => "unknown signing key or the signature does not verify",
            VersionExists => "this version was already published with different contents",
            Conflict => "request conflicts with existing resource state",
            PreconditionFailed => "precondition failed; refresh and retry with latest etag",
            UnprocessableEntity => "bundle failed validation or security policy checks",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(code: ErrorCode) -> Self {
        ApiError {
            code,
            message: code.default_message().to_string(),
            retry_after: None,
        }
    }

    pub fn with_message(code: ErrorCode, message: impl Into<String>) -> Self {
        ApiError {
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn retry_after(code: ErrorCode, seconds: u64) -> Self {
        ApiError {
            retry_after: Some(seconds.max(1)),
            ..ApiError::new(code)
        }
    }

    /// Log the cause server-side and return an opaque 500.
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "internal error");
        ApiError::new(ErrorCode::Internal)
    }
}

impl From<IdentifierError> for ApiError {
    fn from(e: IdentifierError) -> Self {
        ApiError::new(match e {
            IdentifierError::InvalidPhone => ErrorCode::InvalidPhone,
            IdentifierError::UnsupportedPhoneRegion => ErrorCode::UnsupportedPhoneRegion,
            IdentifierError::InvalidEmail => ErrorCode::InvalidEmail,
        })
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::internal(format!("{e:#}"))
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: ErrorInner<'a>,
}

#[derive(Serialize)]
struct ErrorInner<'a> {
    code: ErrorCode,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u64>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            error: ErrorInner {
                code: self.code,
                message: &self.message,
                retry_after_seconds: self.retry_after,
            },
        };
        let mut resp = (self.code.status(), axum::Json(body)).into_response();
        if let Some(secs) = self.retry_after {
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}
