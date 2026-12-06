//! One bounded job owner coordinates media, vendor submissions, cancellation and recovery.
use super::{
    jobs::{JobError, ResultSegment, SavedJob, State},
    media::{MediaError, MediaExecutor, MediaJob, MediaType, PreparedChunk},
    vendor::{Options, SpeechProvider, Status, VendorError},
};
use crate::{
    clock::Clock,
    store::{blobs::BlobBinding, quota::QuotaEvent, Store},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

struct Active {
    user: Uuid,
    attempt: Uuid,
    cancel: CancellationToken,
    done: CancellationToken,
    chunk: Option<PreparedChunk>,
}

pub struct Owner {
    pub media: MediaExecutor,
    pub store: Arc<dyn Store>,
    pub clock: Arc<dyn Clock>,
    provider: Arc<dyn SpeechProvider>,
    origin: Url,
    limits: crate::store::quota::Limits,
    slots: Semaphore,
    active: Mutex<HashMap<Uuid, Active>>,
}

impl Owner {
    pub fn new(
        media: MediaExecutor,
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        provider: Arc<dyn SpeechProvider>,
        origin: Url,
        concurrency: usize,
        limits: crate::store::quota::Limits,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            concurrency > 0
                && concurrency <= Semaphore::MAX_PERMITS
                && origin.scheme() == "https"
                && origin.host_str().is_some()
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none()
                && origin.username().is_empty()
                && origin.password().is_none(),
            "invalid speech configuration"
        );
        Ok(Self {
            media,
            store,
            clock,
            provider,
            origin,
            limits,
            slots: Semaphore::new(concurrency),
            active: Mutex::default(),
        })
    }

    pub async fn blob(&self, token: &str) -> Option<axum::response::Response> {
        let binding = self
            .store
            .claim_blob(token, self.clock.now())
            .await
            .ok()??;
        let user = self.active.lock().ok()?.get(&binding.job)?.user;
        let row = self.store.job_checkpoint(user, binding.job).await.ok()??;
        let saved: SavedJob = serde_json::from_slice(&row.payload).ok()?;
        if saved.public.state != State::Running
            || saved.attempt != binding.attempt
            || i64::try_from(saved.offset_ms).ok()? != binding.start_ms
        {
            return None;
        }
        let active = self.active.lock().ok()?;
        let running = active.get(&binding.job)?;
        let chunk = running.chunk.as_ref()?;
        if running.attempt != binding.attempt
            || chunk.start_ms != u64::try_from(binding.start_ms).ok()?
            || running.cancel.is_cancelled()
        {
            return None;
        }
        let mut response = super::blob::chunk_response(chunk.open().ok()?, running.cancel.clone());
        response
            .headers_mut()
            .insert(axum::http::header::CONTENT_LENGTH, chunk.wav_bytes().into());
        Some(response)
    }

    pub async fn stop(&self, job: Uuid) {
        let done = self
            .active
            .lock()
            .expect("speech owner lock")
            .get(&job)
            .map(|a| {
                a.cancel.cancel();
                a.done.clone()
            });
        if let Some(done) = done {
            done.cancelled().await
        }
    }

    /// Stop every in-flight job belonging to `user_id` (used on account deletion).
    pub async fn stop_user_jobs(&self, user_id: Uuid, extra_job_ids: &[Uuid]) {
        let mut jobs: Vec<Uuid> = {
            let guard = self.active.lock().expect("speech owner lock");
            guard
                .iter()
                .filter(|(_, a)| a.user == user_id)
                .map(|(job, _)| *job)
                .collect()
        };
        for &id in extra_job_ids {
            if !jobs.contains(&id) {
                jobs.push(id);
            }
        }
        for job in jobs {
            let _ = tokio::time::timeout(Duration::from_secs(5), self.stop(job)).await;
        }
    }

    /// Must be called before returning 202 or opening the HTTP listener on recovery.
    pub fn launch(self: &Arc<Self>, user: Uuid, revision: i64, saved: SavedJob, media: MediaJob) {
        media.retain_for_recovery();
        let job = saved.public.job_id;
        let cancel = CancellationToken::new();
        let done = CancellationToken::new();
        self.active.lock().expect("speech owner lock").insert(
            job,
            Active {
                user,
                attempt: saved.attempt,
                cancel: cancel.clone(),
                done: done.clone(),
                chunk: None,
            },
        );
        let owner = self.clone();
        tokio::spawn(async move {
            owner.drive(user, revision, saved, media, &cancel).await;
            cancel.cancel();
            let _ = owner.store.revoke_blobs(job).await;
            owner.active.lock().expect("speech owner lock").remove(&job);
            done.cancel();
        });
    }

    async fn save(
        &self,
        user: Uuid,
        rev: &mut i64,
        s: &SavedJob,
        event: Option<QuotaEvent>,
    ) -> Result<(), Failure> {
        let bytes = serde_json::to_vec(s).map_err(|_| Failure::Internal)?;
        let ok = self
            .store
            .change_job(user, s.public.job_id, *rev, Some(&bytes), event)
            .await
            .map_err(|_| Failure::Internal)?;
        if !ok {
            return Err(Failure::Stale);
        }
        *rev += 1;
        Ok(())
    }

    async fn drive(
        &self,
        user: Uuid,
        mut rev: i64,
        mut s: SavedJob,
        mut media: MediaJob,
        cancel: &CancellationToken,
    ) {
        let remaining = (s.public.created_at + chrono::Duration::hours(6) - self.clock.now())
            .to_std()
            .unwrap_or_default();
        let result = if remaining.is_zero() {
            Err(Failure::Unavailable)
        } else {
            tokio::select! {
                biased;
                _=cancel.cancelled()=>Err(Failure::Stale),
                run=tokio::time::timeout(remaining,self.process(user,&mut rev,&mut s,&mut media,cancel))=>run.unwrap_or(Err(Failure::Unavailable)),
            }
        };
        cancel.cancel();
        if media.cleanup_wait().await.is_err() {
            tracing::error!(
                reason = "cleanup_pending",
                "speech cleanup requires reconciliation"
            );
            return;
        }
        let event = match result {
            Err(Failure::Stale) => return,
            Ok(()) => {
                s.public.state = State::Succeeded;
                s.public.segments = Some(std::mem::take(&mut s.partial));
                QuotaEvent::ProviderSucceeded(s.billed_ms)
            }
            Err(e) => {
                s.public.state = State::Failed;
                s.public.error = Some(e.job_error());
                s.partial.clear();
                QuotaEvent::Failed
            }
        };
        s.task = None;
        s.submitting = false;
        s.decode = None;
        s.public.updated_at = self.clock.now();
        s.public.expires_at = Some(s.public.updated_at + chrono::Duration::hours(24));
        loop {
            match self.save(user, &mut rev, &s, Some(event)).await {
                Ok(()) | Err(Failure::Stale) => break,
                Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
    }

    async fn process(
        &self,
        user: Uuid,
        rev: &mut i64,
        s: &mut SavedJob,
        media: &mut MediaJob,
        cancel: &CancellationToken,
    ) -> Result<(), Failure> {
        let _permit = self.slots.acquire().await.map_err(|_| Failure::Internal)?;
        if s.submitting && s.task.is_none() {
            return Err(Failure::Unavailable);
        }
        let options = Options::new(s.diarization, s.speakers, s.language.as_deref())
            .map_err(|_| Failure::Internal)?;
        s.public.state = State::Running;
        s.public.updated_at = self.clock.now();
        self.save(user, rev, s, None).await?;
        let job = s.public.job_id;
        while let Some(chunk) = media
            .chunk(s.offset_ms, cancel)
            .await
            .map_err(Failure::media)?
        {
            if s.offset_ms == 0 && s.task.is_none() {
                let ceiling = media.billable_ceiling_ms().ok_or(Failure::Invalid)?;
                let team_limits = self
                    .store
                    .effective_speech_limits(user)
                    .await
                    .map_err(|_| Failure::Internal)?;
                let eff_limits = if team_limits.is_zero() || self.limits.is_zero() {
                    team_limits
                } else {
                    crate::store::quota::Limits {
                        daily_ms: team_limits.daily_ms.min(self.limits.daily_ms),
                        monthly_ms: team_limits.monthly_ms.min(self.limits.monthly_ms),
                    }
                };
                if !self
                    .store
                    .resize_hold(user, job, ceiling, eff_limits)
                    .await
                    .map_err(|_| Failure::Internal)?
                {
                    return Err(Failure::Quota);
                }
            }
            let samples = chunk.samples;
            let single =
                s.offset_ms == 0 && media.decoded_duration_ms() == Some(samples.div_ceil(16));
            self.active
                .lock()
                .expect("speech owner lock")
                .get_mut(&job)
                .ok_or(Failure::Stale)?
                .chunk = Some(chunk);
            let task = if let Some(task) = s.task {
                task
            } else {
                s.decode = media.checkpoint();
                s.submitting = true;
                self.save(user, rev, s, None).await?;
                let token = self
                    .store
                    .issue_blob(
                        BlobBinding {
                            job,
                            attempt: s.attempt,
                            start_ms: s.offset_ms.try_into().map_err(|_| Failure::Internal)?,
                        },
                        self.clock.now(),
                    )
                    .await
                    .map_err(|_| Failure::Internal)?;
                let url = self
                    .origin
                    .join(&format!("v1/speech/blobs/{token}"))
                    .map_err(|_| Failure::Internal)?;
                let task = self
                    .provider
                    .submit(&url, &options)
                    .await
                    .map_err(Failure::vendor)?;
                s.task = Some(task);
                s.submitting = false;
                self.save(user, rev, s, None).await?;
                task
            };
            let mut retry_seconds = 2;
            let (segments, seconds) = loop {
                match self.provider.poll(task).await {
                    Err(VendorError::Unavailable) => {
                        tokio::time::sleep(Duration::from_secs(retry_seconds)).await;
                        retry_seconds = (retry_seconds * 2).min(60);
                    }
                    Err(error) => return Err(Failure::vendor(error)),
                    Ok(Status::Pending) => {
                        retry_seconds = 2;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    Ok(Status::Completed {
                        segments,
                        usage_seconds,
                    }) => break (segments, usage_seconds),
                }
            };
            if seconds > samples.div_ceil(16_000) {
                return Err(Failure::Invalid);
            }
            for seg in segments {
                s.partial.push(ResultSegment {
                    start_ms: s
                        .offset_ms
                        .checked_add(seg.start_ms)
                        .ok_or(Failure::Invalid)?,
                    end_ms: s
                        .offset_ms
                        .checked_add(seg.end_ms)
                        .ok_or(Failure::Invalid)?,
                    text: seg.text,
                    speaker: if single {
                        seg.speaker
                    } else {
                        seg.speaker.map(|id| format!("{}-{id}", s.offset_ms))
                    },
                });
            }
            s.offset_ms += samples.div_ceil(16);
            s.billed_ms = s
                .billed_ms
                .checked_add(
                    i64::try_from(seconds)
                        .ok()
                        .and_then(|n| n.checked_mul(1000))
                        .ok_or(Failure::Invalid)?,
                )
                .ok_or(Failure::Invalid)?;
            s.task = None;
            self.save(user, rev, s, None).await?;
            self.store
                .revoke_blobs(job)
                .await
                .map_err(|_| Failure::Internal)?;
        }
        s.partial = super::segments::validate(std::mem::take(&mut s.partial))
            .map_err(|_| Failure::Invalid)?;
        Ok(())
    }

    pub async fn recover(self: &mut Arc<Self>) -> anyhow::Result<()> {
        let mut spools: std::collections::HashSet<_> = self.media.attempts()?.into_iter().collect();
        let present = spools.clone();
        let mut waiting = Vec::new();
        for (user, job) in self.store.job_keys().await? {
            let Some(cp) = self.store.job_checkpoint(user, job).await? else {
                continue;
            };
            let saved: SavedJob = serde_json::from_slice(&cp.payload)?;
            if !matches!(saved.public.state, State::Queued | State::Running) {
                continue;
            }
            spools.remove(&saved.attempt);
            waiting.push((user, cp.revision, saved));
        }
        for id in spools {
            Arc::get_mut(self)
                .ok_or_else(|| anyhow::anyhow!("speech recovery requires exclusive startup"))?
                .media
                .discard_orphan(id)?;
        }
        let mut media = self.media.clone();
        for (user, mut revision, mut saved) in waiting {
            let restored = media.restore(
                saved.attempt,
                MediaType::from_content_type(&saved.content_type)?,
                saved.decode.clone(),
            );
            match restored {
                Ok(m) => {
                    saved.decode = m.restored_checkpoint();
                    self.launch(user, revision, saved, m);
                }
                Err(_) => {
                    if present.contains(&saved.attempt) {
                        media.discard_orphan(saved.attempt)?;
                    }
                    saved.public.state = State::Failed;
                    saved.public.updated_at = self.clock.now();
                    saved.public.expires_at = Some(self.clock.now() + chrono::Duration::hours(24));
                    saved.public.error = Some(Failure::Unavailable.job_error());
                    saved.partial.clear();
                    self.save(user, &mut revision, &saved, Some(QuotaEvent::Failed))
                        .await
                        .map_err(|_| anyhow::anyhow!("speech recovery failed"))?;
                }
            }
        }

        Ok(())
    }
}

enum Failure {
    Quota,
    Stale,
    Internal,
    Invalid,
    Unavailable,
    Media,
}
impl Failure {
    fn media(e: MediaError) -> Self {
        match e {
            MediaError::Busy | MediaError::Timeout => Self::Unavailable,
            MediaError::Cancelled => Self::Stale,
            _ => Self::Media,
        }
    }
    fn vendor(e: VendorError) -> Self {
        match e {
            VendorError::Unavailable => Self::Unavailable,
            _ => Self::Invalid,
        }
    }
    fn job_error(&self) -> JobError {
        let (code, message, retry) = match self {
            Self::Quota => ("quota_exceeded", "transcription quota exceeded", None),
            Self::Media => ("unsupported_media_type", "unsupported audio", None),
            Self::Unavailable | Self::Internal => (
                "upstream_unavailable",
                "speech service unavailable",
                Some(30),
            ),
            _ => ("transcription_failed", "transcription failed", None),
        };
        JobError {
            code: code.into(),
            message: message.into(),
            retry_after_seconds: retry,
        }
    }
}
