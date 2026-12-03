//! Durable owner checkpoint and its public status projection.
use super::media::DecodeCheckpoint;
use crate::{
    error::{ApiError, ErrorCode},
    store::{quota::QuotaEvent, Store},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Serialize, Deserialize)]
pub struct ResultSegment {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speaker: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct JobError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct Status {
    pub job_id: Uuid,
    pub state: State,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segments: Option<Vec<ResultSegment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JobError>,
}

#[derive(Serialize, Deserialize)]
pub struct SavedJob {
    pub public: Status,
    pub attempt: Uuid,
    pub content_type: String,
    pub language: Option<String>,
    pub diarization: bool,
    pub speakers: Option<u8>,
    pub offset_ms: u64,
    pub decode: Option<DecodeCheckpoint>,
    pub task: Option<Uuid>,
    /// If submission was interrupted before the vendor returned its task ID,
    /// recovery must fail safely instead of submitting a second billable task.
    pub submitting: bool,
    pub partial: Vec<ResultSegment>,
    pub billed_ms: i64,
    pub collected: bool,
    pub deleted: bool,
}

fn internal<T>(_: T) -> ApiError {
    ApiError::new(ErrorCode::Internal)
}

pub async fn read(
    store: &dyn Store,
    user: Uuid,
    job: Uuid,
    now: DateTime<Utc>,
) -> Result<Status, ApiError> {
    loop {
        let row = store
            .job_checkpoint(user, job)
            .await
            .map_err(internal)?
            .ok_or_else(|| ApiError::new(ErrorCode::JobNotFound))?;
        let mut saved: SavedJob = serde_json::from_slice(&row.payload).map_err(internal)?;
        if saved.public.expires_at.is_some_and(|t| now >= t) {
            if !store
                .change_job(
                    user,
                    job,
                    row.revision,
                    None,
                    Some(QuotaEvent::ExpiredUncollected),
                )
                .await
                .map_err(internal)?
            {
                continue;
            }
            return Err(ApiError::new(ErrorCode::JobNotFound));
        }
        if saved.deleted {
            return Err(ApiError::new(ErrorCode::JobNotFound));
        }
        if saved.public.state == State::Succeeded && !saved.collected {
            saved.collected = true;
            let bytes = serde_json::to_vec(&saved).map_err(internal)?;
            if !store
                .change_job(
                    user,
                    job,
                    row.revision,
                    Some(&bytes),
                    Some(QuotaEvent::ResultCollected),
                )
                .await
                .map_err(internal)?
            {
                continue;
            }
        }
        return Ok(saved.public);
    }
}

/// Scrub private results even when the desktop never polls again.
pub async fn expire(store: &dyn Store, now: DateTime<Utc>) -> crate::store::StoreResult<()> {
    for (user, job) in store.job_keys().await? {
        let Some(row) = store.job_checkpoint(user, job).await? else {
            continue;
        };
        let saved: SavedJob = serde_json::from_slice(&row.payload)?;
        if saved.public.expires_at.is_some_and(|t| t <= now) {
            store
                .change_job(
                    user,
                    job,
                    row.revision,
                    None,
                    Some(QuotaEvent::ExpiredUncollected),
                )
                .await?;
            store.revoke_blobs(job).await?;
        }
    }
    Ok(())
}
