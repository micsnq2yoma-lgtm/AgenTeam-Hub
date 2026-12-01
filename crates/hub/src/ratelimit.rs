//! Sliding-window counters for abuse limits.
//!
//! In-process by design: Hub runs as a single instance for ≤50 users, and limits
//! resetting on restart only loosens them briefly (Aliyun additionally enforces its
//! own per-number interval). Keys may contain raw identifiers; they live only in
//! memory and are never logged.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};

/// Above this many keys, a full sweep drops keys with no live events.
const SWEEP_THRESHOLD: usize = 10_000;

#[derive(Default)]
pub struct RateLimiter {
    events: Mutex<HashMap<String, VecDeque<DateTime<Utc>>>>,
}

#[derive(Clone, Copy)]
pub struct Limit {
    pub max: u32,
    pub window: Duration,
}

impl Limit {
    pub fn new(max: u32, window: Duration) -> Self {
        Limit { max, window }
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Err(retry_after_seconds)` if `key` already has `limit.max` events within the
    /// window. Does not record anything.
    pub fn check(&self, key: &str, limit: Limit, now: DateTime<Utc>) -> Result<(), u64> {
        let mut map = self.events.lock().expect("rate limiter poisoned");
        let Some(q) = map.get_mut(key) else {
            return Ok(());
        };
        prune(q, now - limit.window);
        if q.len() as u64 >= u64::from(limit.max) {
            // The oldest event inside the window determines when a slot frees up.
            let oldest = q.iter().rev().nth(limit.max as usize - 1).copied();
            let free_at = oldest.map(|t| t + limit.window).unwrap_or(now);
            Err((free_at - now).num_seconds().max(1) as u64)
        } else {
            Ok(())
        }
    }

    pub fn record(&self, key: &str, now: DateTime<Utc>) {
        let mut map = self.events.lock().expect("rate limiter poisoned");
        if map.len() > SWEEP_THRESHOLD {
            // Windows are at most a day long.
            let cutoff = now - Duration::days(1);
            map.retain(|_, q| {
                prune(q, cutoff);
                !q.is_empty()
            });
        }
        let q = map.entry(key.to_string()).or_default();
        q.push_back(now);
        // Bound memory per key; no limit in use needs more than this.
        while q.len() > 1_000 {
            q.pop_front();
        }
    }

    /// `check` then `record` on success.
    pub fn hit(&self, key: &str, limit: Limit, now: DateTime<Utc>) -> Result<(), u64> {
        self.check(key, limit, now)?;
        self.record(key, now);
        Ok(())
    }

    pub fn clear(&self, key: &str) {
        self.events
            .lock()
            .expect("rate limiter poisoned")
            .remove(key);
    }
}

fn prune(q: &mut VecDeque<DateTime<Utc>>, cutoff: DateTime<Utc>) {
    while q.front().is_some_and(|t| *t <= cutoff) {
        q.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_and_retry_after() {
        let rl = RateLimiter::new();
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let lim = Limit::new(2, Duration::seconds(60));
        assert!(rl.hit("k", lim, t0).is_ok());
        assert!(rl.hit("k", lim, t0 + Duration::seconds(10)).is_ok());
        assert_eq!(rl.hit("k", lim, t0 + Duration::seconds(20)), Err(40));
        // First event leaves the window at t0+60.
        assert!(rl.hit("k", lim, t0 + Duration::seconds(61)).is_ok());
        assert!(rl.hit("other", lim, t0).is_ok());
        rl.clear("k");
        assert!(rl.check("k", lim, t0 + Duration::seconds(62)).is_ok());
    }
}
