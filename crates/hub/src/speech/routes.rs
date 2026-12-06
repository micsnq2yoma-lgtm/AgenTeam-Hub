use super::{
    jobs::{SavedJob, State as JobState, Status},
    media::{MediaError, MediaType},
    vendor::Options,
};
use crate::{
    error::{ApiError, ErrorCode},
    http::{AppState, Authed},
    store::quota::{Admission, Limits, QuotaEvent, Reservation},
};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::TryStreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_util::{io::StreamReader, sync::CancellationToken};
use uuid::Uuid;

fn fail(code: &str, status: StatusCode, message: &str, delay: Option<u64>) -> Response {
    let mut error = serde_json::json!({"code":code,"message":message});
    if let Some(d) = delay {
        error["retry_after_seconds"] = d.into();
    }
    let mut resp = (status, Json(serde_json::json!({"error":error}))).into_response();
    if let Some(d) = delay {
        resp.headers_mut().insert(header::RETRY_AFTER, d.into());
    }
    resp
}
fn busy() -> Response {
    fail(
        "upstream_unavailable",
        StatusCode::SERVICE_UNAVAILABLE,
        "speech service unavailable",
        Some(30),
    )
}
fn internal() -> Response {
    ApiError::new(ErrorCode::Internal).into_response()
}
fn invalid() -> Response {
    ApiError::new(ErrorCode::InvalidRequest).into_response()
}
fn quota_exceeded(now: chrono::DateTime<chrono::Utc>, monthly: bool) -> Response {
    use chrono::{Datelike, Months};
    let day = now.date_naive();
    let reset = if monthly {
        day.with_day(1)
            .and_then(|d| d.checked_add_months(Months::new(1)))
    } else {
        day.succ_opt()
    };
    let delay = reset
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|d| (d.and_utc() - now).num_seconds().max(1) as u64);
    fail(
        "quota_exceeded",
        StatusCode::TOO_MANY_REQUESTS,
        "transcription quota exceeded",
        delay,
    )
}
fn media_error(e: MediaError) -> Response {
    match e {
        MediaError::Busy | MediaError::Timeout | MediaError::Storage => busy(),
        MediaError::InputLimit => ApiError::new(ErrorCode::PayloadTooLarge).into_response(),
        _ => fail(
            "unsupported_media_type",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported audio",
            None,
        ),
    }
}

/// Resolve a user's effective per-user speech limits: team/override quota
/// capped by the server-level per-user ceiling if non-zero. Public accounts
/// without any team speech quota resolve to `(0, 0)` (not enabled).
pub(crate) async fn effective_user_limits(
    st: &AppState,
    user_id: Uuid,
) -> Result<Limits, ApiError> {
    let team = st.svc.store().effective_speech_limits(user_id).await?;
    if team.is_zero() {
        return Ok(Limits {
            daily_ms: 0,
            monthly_ms: 0,
        });
    }
    if st.speech_limits.is_zero() {
        Ok(team)
    } else {
        Ok(Limits {
            daily_ms: team.daily_ms.min(st.speech_limits.daily_ms),
            monthly_ms: team.monthly_ms.min(st.speech_limits.monthly_ms),
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Params {
    language: Option<String>,
    diarization: Option<bool>,
    speaker_count_hint: Option<u8>,
}

pub(crate) async fn upload(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    headers: HeaderMap,
    params: Result<Query<Params>, axum::extract::rejection::QueryRejection>,
    body: Body,
) -> Response {
    let user_limits = match effective_user_limits(&st, ctx.user_id).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    if user_limits.is_zero() {
        return ApiError::new(ErrorCode::SpeechNotEnabled).into_response();
    }
    let Some(owner) = st.speech else {
        return busy();
    };
    let Ok(Query(p)) = params else {
        return invalid();
    };
    let Some(key) = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return invalid();
    };
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let kind = match MediaType::from_content_type(&mime) {
        Ok(k) => k,
        Err(e) => return media_error(e),
    };
    let diarization = p.diarization.unwrap_or(true);
    let lang = p.language.map(|s| s.to_ascii_lowercase());
    let Ok(options) = Options::new(diarization, p.speaker_count_hint, lang.as_deref()) else {
        return invalid();
    };
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|n| n.parse::<u64>().ok())
        .is_some_and(|n| n > owner.media.max_upload_bytes())
    {
        return media_error(MediaError::InputLimit);
    }
    let now = owner.clock.now();
    let day = now.date_naive();
    let usage = match owner.store.admission_usage(ctx.user_id, day).await {
        Ok(u) => u,
        Err(_) => return internal(),
    };
    let monthly_full = usage.monthly_ms >= user_limits.monthly_ms;
    let global_full = match st.speech_global_limits {
        Some(gl) => match owner.store.global_admission_usage(day).await {
            Ok(gu) => {
                if gu.monthly_ms >= gl.monthly_ms {
                    Some(true)
                } else if gu.daily_ms >= gl.daily_ms {
                    Some(false)
                } else {
                    None
                }
            }
            Err(_) => return internal(),
        },
        None => None,
    };
    if monthly_full || usage.daily_ms >= user_limits.daily_ms || global_full.is_some() {
        match owner.store.has_upload_intent(ctx.user_id, key).await {
            Ok(false) => return quota_exceeded(now, monthly_full || global_full == Some(true)),
            Ok(true) => {}
            Err(_) => return internal(),
        }
    }
    let job = Uuid::new_v4();
    let attempt = Uuid::new_v4();
    let cancel = CancellationToken::new();
    let reader = StreamReader::new(
        body.into_data_stream()
            .map_err(|_| std::io::Error::other("upload interrupted")),
    );
    let mut media = match owner.media.ingest(attempt, kind, reader, &cancel).await {
        Ok(m) => m,
        Err(e) => return media_error(e),
    };
    let estimate = match media.declared_duration_ms(&cancel).await {
        Ok(Some(ms)) if ms > 0 => ms,
        Ok(_) => match media.chunk(0, &cancel).await {
            Ok(Some(_)) => media.decoded_duration_ms().unwrap_or(0),
            Ok(None) => return media_error(MediaError::EmptyAudio),
            Err(e) => return media_error(e),
        },
        Err(e) => return media_error(e),
    };
    let mut hash = Sha256::new();
    hash.update(media.input_digest());
    hash.update(mime.as_bytes());
    hash.update([0]);
    hash.update(serde_json::to_vec(&options).expect("serialize validated options"));
    let now = owner.clock.now();
    let Ok(estimated_ms) = estimate.try_into() else {
        return invalid();
    };
    let request = Reservation {
        user: ctx.user_id,
        key,
        job,
        day: now.date_naive(),
        estimated_ms,
        fingerprint: hash.finalize().into(),
    };
    let saved = SavedJob {
        public: Status {
            job_id: job,
            state: JobState::Queued,
            created_at: now,
            updated_at: now,
            expires_at: None,
            segments: None,
            error: None,
        },
        attempt,
        content_type: mime,
        language: lang,
        diarization,
        speakers: p.speaker_count_hint,
        offset_ms: 0,
        decode: media.checkpoint(),
        task: None,
        submitting: false,
        partial: vec![],
        billed_ms: 0,
        collected: false,
        deleted: false,
    };
    let payload = match serde_json::to_vec(&saved) {
        Ok(bytes) => bytes,
        Err(_) => return internal(),
    };
    let id = match owner
        .store
        .admit_job_guarded(
            &request,
            user_limits,
            st.speech_global_limits,
            st.speech_max_active_jobs,
            Some(&payload),
        )
        .await
    {
        Ok(Admission::Created(id)) => {
            owner.launch(ctx.user_id, 0, saved, media);
            id
        }
        Ok(Admission::Existing(id)) => id,
        Ok(Admission::Conflict) => {
            return fail(
                "idempotency_conflict",
                StatusCode::CONFLICT,
                "upload intent already bound",
                None,
            )
        }
        Ok(Admission::TooManyActiveJobs) => {
            return ApiError::retry_after(ErrorCode::RateLimited, 10).into_response();
        }
        Ok(Admission::Exceeded) => {
            let day = now.date_naive();
            let used = match owner.store.admission_usage(ctx.user_id, day).await {
                Ok(u) => u,
                Err(_) => return internal(),
            };
            return quota_exceeded(
                now,
                used.monthly_ms.saturating_add(estimated_ms) > user_limits.monthly_ms,
            );
        }
        Ok(Admission::GlobalExceeded) => {
            let day = now.date_naive();
            let monthly = match (
                st.speech_global_limits,
                owner.store.global_admission_usage(day).await,
            ) {
                (Some(gl), Ok(gu)) => gu.monthly_ms.saturating_add(estimated_ms) > gl.monthly_ms,
                _ => false,
            };
            return quota_exceeded(now, monthly);
        }
        Err(_) => return internal(),
    };
    (StatusCode::ACCEPTED, Json(serde_json::json!({"job_id":id}))).into_response()
}

pub(crate) async fn blob(State(st): State<AppState>, Path(token): Path<String>) -> Response {
    if let Some(o) = st.speech {
        if let Some(r) = o.blob(&token).await {
            return r;
        }
    }
    ApiError::new(ErrorCode::JobNotFound).into_response()
}

pub(crate) async fn delete_job(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    Path(id): Path<String>,
) -> Response {
    let missing = || ApiError::new(ErrorCode::JobNotFound).into_response();
    let Ok(job) = Uuid::parse_str(&id) else {
        return missing();
    };
    let store = st.svc.store();
    loop {
        let row = match store.job_checkpoint(ctx.user_id, job).await {
            Ok(Some(r)) => r,
            Ok(None) => return missing(),
            Err(_) => return internal(),
        };
        let Ok(mut s) = serde_json::from_slice::<SavedJob>(&row.payload) else {
            return internal();
        };
        let now = st.svc.now();
        if s.public.expires_at.is_some_and(|t| t <= now) {
            return missing();
        }
        if !s.deleted && s.public.state != JobState::Cancelled {
            let ev = if matches!(s.public.state, JobState::Running | JobState::Queued) {
                s.public.state = JobState::Cancelled;
                s.public.updated_at = now;
                s.public.expires_at = Some(now + chrono::Duration::hours(24));
                Some(QuotaEvent::Cancelled)
            } else {
                s.deleted = true;
                None
            };
            s.public.segments = None;
            s.partial.clear();
            s.task = None;
            s.decode = None;
            let Ok(bytes) = serde_json::to_vec(&s) else {
                return internal();
            };
            match store
                .change_job(ctx.user_id, job, row.revision, Some(&bytes), ev)
                .await
            {
                Ok(true) => {}
                Ok(false) => continue,
                Err(_) => return internal(),
            }
        }
        if let Some(owner) = &st.speech {
            if tokio::time::timeout(std::time::Duration::from_secs(10), owner.stop(job))
                .await
                .is_err()
            {
                return busy();
            }
        }
        if store.revoke_blobs(job).await.is_err() {
            return internal();
        }
        return StatusCode::NO_CONTENT.into_response();
    }
}
