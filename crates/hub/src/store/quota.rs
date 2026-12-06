//! Owner-scoped admission and charging. Durations use integer milliseconds to
//! preserve fractional minutes. UTC budgets follow the job's admission date.
use async_trait::async_trait;
use chrono::{Datelike, NaiveDate};
use uuid::Uuid;

use super::StoreResult;

#[derive(Clone)]
pub struct Reservation {
    pub user: Uuid,
    pub key: Uuid,
    pub job: Uuid,
    /// SHA256 of the validated upload and normalized options.
    pub fingerprint: [u8; 32],
    pub day: NaiveDate,
    pub estimated_ms: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub daily_ms: i64,
    pub monthly_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Created(Uuid),
    Existing(Uuid),
    Conflict,
    Exceeded,
    /// Global daily/monthly circuit breaker exceeded.
    GlobalExceeded,
    /// User already has the maximum number of concurrent active jobs.
    TooManyActiveJobs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaEvent {
    ProviderSucceeded(i64),
    ResultCollected,
    Failed,
    Cancelled,
    TimedOut,
    ExpiredUncollected,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub daily_ms: i64,
    pub monthly_ms: i64,
}

/// A job payload is private, transient recovery data; it is deliberately not Debug.
#[derive(Clone)]
pub struct Checkpoint {
    pub revision: i64,
    pub payload: Vec<u8>,
}

#[async_trait]
pub trait QuotaStore: Send + Sync {
    async fn reserve(&self, request: &Reservation, limits: Limits) -> StoreResult<Admission> {
        self.admit_job(request, limits, None).await
    }
    async fn admit_job(
        &self,
        request: &Reservation,
        limits: Limits,
        payload: Option<&[u8]>,
    ) -> StoreResult<Admission> {
        self.admit_job_guarded(request, limits, None, None, payload)
            .await
    }
    /// Atomically admit a job while enforcing per-user limits, optional global
    /// circuit-breaker limits, and optional per-user max active jobs cap.
    async fn admit_job_guarded(
        &self,
        request: &Reservation,
        limits: Limits,
        global_limits: Option<Limits>,
        max_active_jobs: Option<u32>,
        payload: Option<&[u8]>,
    ) -> StoreResult<Admission>;
    async fn has_upload_intent(&self, user: Uuid, key: Uuid) -> StoreResult<bool>;
    async fn job_checkpoint(&self, user: Uuid, job: Uuid) -> StoreResult<Option<Checkpoint>>;
    async fn resize_hold(
        &self,
        user: Uuid,
        job: Uuid,
        amount: i64,
        limits: Limits,
    ) -> StoreResult<bool>;
    async fn job_keys(&self) -> StoreResult<Vec<(Uuid, Uuid)>>;
    /// Replace (or purge) the payload and apply accounting in the same transaction.
    async fn change_job(
        &self,
        user: Uuid,
        job: Uuid,
        revision: i64,
        payload: Option<&[u8]>,
        event: Option<QuotaEvent>,
    ) -> StoreResult<bool>;
    async fn quota_event(&self, user: Uuid, job: Uuid, event: QuotaEvent) -> StoreResult<()>;
    async fn admission_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage>;
    async fn confirmed_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage>;
    async fn global_admission_usage(&self, day: NaiveDate) -> StoreResult<Usage>;
    async fn active_job_count(&self, user: Uuid) -> StoreResult<u32>;
}

pub(super) fn month(day: NaiveDate) -> NaiveDate {
    day.with_day(1).expect("every month has a first day")
}

impl Limits {
    pub fn is_zero(self) -> bool {
        self.daily_ms <= 0 || self.monthly_ms <= 0
    }

    pub(super) fn permits(self, usage: Usage, estimate: i64) -> StoreResult<bool> {
        anyhow::ensure!(
            estimate > 0 && self.daily_ms >= 0 && self.monthly_ms >= 0,
            "invalid quota limits"
        );
        Ok(usage
            .daily_ms
            .checked_add(estimate)
            .is_some_and(|n| n <= self.daily_ms)
            && usage
                .monthly_ms
                .checked_add(estimate)
                .is_some_and(|n| n <= self.monthly_ms))
    }
}

// Shared state transition used inside either backend's critical section.
pub(super) fn transition(state: &str, amount: i64, event: QuotaEvent) -> StoreResult<(&str, i64)> {
    use QuotaEvent::*;
    if let ProviderSucceeded(actual) = event {
        anyhow::ensure!(actual >= 0, "invalid provider duration");
    }
    Ok(match (state, event) {
        ("reserved", ProviderSucceeded(actual)) => ("confirmed", actual),
        ("confirmed", ResultCollected) => ("collected", amount),
        ("reserved", Failed | Cancelled | TimedOut | ExpiredUncollected)
        | ("confirmed", ExpiredUncollected) => ("released", 0),
        _ => (state, amount),
    })
}
