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

#[derive(Clone, Copy)]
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

#[async_trait]
pub trait QuotaStore: Send + Sync {
    async fn reserve(&self, request: &Reservation, limits: Limits) -> StoreResult<Admission>;
    async fn quota_event(&self, user: Uuid, job: Uuid, event: QuotaEvent) -> StoreResult<()>;
    async fn confirmed_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage>;
}

pub(super) fn month(day: NaiveDate) -> NaiveDate {
    day.with_day(1).expect("every month has a first day")
}

impl Limits {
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
