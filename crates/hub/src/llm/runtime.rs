//! Per-process admission state for the LLM proxy: member concurrency slots, a
//! sliding-window RPM limiter, a nonce cache and the cancellation tokens that let
//! an administrator cut a member's live streams the moment they leave a team.
//!
//! All of this is intentionally in memory. It protects cost and abuse, not
//! durable state, so it does not need to survive a restart.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::pop::NONCE_TTL_SECONDS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// The member already has the maximum number of live requests.
    ConcurrencyExceeded,
    /// The member exceeded the sliding-window request rate.
    RateLimited { retry_after_seconds: u64 },
}

struct StreamGroup {
    next_id: u64,
    live: Vec<(u64, CancellationToken, Option<Uuid>)>,
}

#[derive(Default)]
struct Inner {
    streams: HashMap<(Uuid, Uuid), StreamGroup>,
    rpm: HashMap<(Uuid, Uuid), VecDeque<Instant>>,
    nonces: HashMap<String, Instant>,
    last_nonce_sweep: Option<Instant>,
}

/// Shared admission state. Cheap to clone behind an `Arc`.
#[derive(Default)]
pub struct LlmRuntime {
    inner: Mutex<Inner>,
}

impl LlmRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve one concurrency slot for `(team, member)` and record an RPM hit.
    pub fn admit(
        self: &Arc<Self>,
        team_id: Uuid,
        user_id: Uuid,
        max_concurrent: i16,
        rpm_limit: i16,
        now: Instant,
    ) -> Result<StreamPermit, AdmissionError> {
        let mut inner = self.inner.lock().expect("llm runtime lock");
        let token = CancellationToken::new();
        let stream_id = {
            let window = inner.rpm.entry((team_id, user_id)).or_default();
            while window
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60))
            {
                window.pop_front();
            }
            let limit = rpm_limit.max(1) as usize;
            if window.len() >= limit {
                let oldest = window.front().copied().unwrap_or(now);
                let retry = 60u64.saturating_sub(now.saturating_duration_since(oldest).as_secs());
                return Err(AdmissionError::RateLimited {
                    retry_after_seconds: retry.max(1),
                });
            }
            let group = inner
                .streams
                .entry((team_id, user_id))
                .or_insert(StreamGroup {
                    next_id: 0,
                    live: Vec::new(),
                });
            if group.live.len() >= max_concurrent.max(1) as usize {
                return Err(AdmissionError::ConcurrencyExceeded);
            }
            let id = group.next_id;
            group.next_id = id.wrapping_add(1);
            group.live.push((id, token.clone(), None));
            id
        };
        inner
            .rpm
            .entry((team_id, user_id))
            .or_default()
            .push_back(now);
        drop(inner);
        Ok(StreamPermit {
            runtime: Arc::clone(self),
            stream_id,
            key: (team_id, user_id),
            token,
        })
    }

    /// Remember a nonce for `NONCE_TTL_SECONDS`. Returns `false` when the nonce
    /// was already seen (a replay).
    pub fn remember_nonce(&self, key: String, now: Instant) -> bool {
        let mut inner = self.inner.lock().expect("llm runtime lock");
        let sweep_due = inner
            .last_nonce_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(10));
        if sweep_due {
            inner.nonces.retain(|_, expires| *expires > now);
            inner.last_nonce_sweep = Some(now);
        }
        if inner.nonces.contains_key(&key) {
            return false;
        }
        inner
            .nonces
            .insert(key, now + Duration::from_secs(NONCE_TTL_SECONDS));
        true
    }

    /// Cancel every live stream of one member (used when they leave a team).
    pub fn cancel_member(&self, team_id: Uuid, user_id: Uuid) {
        let inner = self.inner.lock().expect("llm runtime lock");
        if let Some(group) = inner.streams.get(&(team_id, user_id)) {
            for (_, token, _) in &group.live {
                token.cancel();
            }
        }
    }

    pub(crate) fn cancel_user(&self, user: Uuid) {
        self.cancel_matching(|id, _| id == user);
    }

    pub(crate) fn cancel_device(&self, device: Uuid) {
        self.cancel_matching(|_, bound| bound == Some(device));
    }

    fn cancel_matching(&self, matches: impl Fn(Uuid, Option<Uuid>) -> bool) {
        let inner = self.inner.lock().expect("llm runtime lock");
        for ((_, user), group) in &inner.streams {
            for (_, token, device) in &group.live {
                if matches(*user, *device) {
                    token.cancel();
                }
            }
        }
    }

    /// Receive committed account and team changes from other Hub/admin processes.
    pub(crate) async fn listen_revocations(self: &Arc<Self>, url: &str) -> anyhow::Result<()> {
        let mut listener = sqlx::postgres::PgListener::connect(url).await?;
        listener.listen("hub_llm_revoke").await?;
        // Tombstones are durable revocation records. Recheck only live teams,
        // independently of LISTEN delivery, including after a reconnect.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy(url)?;
        let runtime = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            loop {
                let event = tokio::select! {
                    result=listener.try_recv()=>result,
                    _=tick.tick()=>{
                        let members:Vec<_>=runtime.inner.lock().expect("llm runtime lock").streams.keys().copied().collect();
                        if members.is_empty(){continue}
                        let teams:Vec<_>=members.iter().map(|k|k.0).collect();
                        match sqlx::query_scalar::<_,Uuid>("SELECT id FROM teams WHERE id=ANY($1) AND deleted_at IS NOT NULL").bind(teams).fetch_all(&pool).await{
                          Ok(deleted)=>for (team,user) in members{if deleted.contains(&team){runtime.cancel_member(team,user)}},
                          Err(_)=>runtime.cancel_matching(|_,_|true),
                        }
                        continue
                    }
                };
                match event {
                    Ok(Some(event)) => {
                        let Some((kind, id)) = event.payload().split_once(':') else {
                            continue;
                        };
                        let Ok(id) = Uuid::parse_str(id) else {
                            continue;
                        };
                        match kind {
                            "user" => runtime.cancel_user(id),
                            "device" => runtime.cancel_device(id),
                            team => {
                                if let Ok(team) = Uuid::parse_str(team) {
                                    runtime.cancel_member(team, id);
                                }
                            }
                        }
                    }
                    other => {
                        // Notifications may have been lost during reconnect.
                        runtime.cancel_matching(|_, _| true);
                        if other.is_err() {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            }
        });
        Ok(())
    }

    /// Number of live streams, for tests and operator diagnostics.
    pub fn live_streams(&self, team_id: Uuid, user_id: Uuid) -> usize {
        self.inner
            .lock()
            .expect("llm runtime lock")
            .streams
            .get(&(team_id, user_id))
            .map_or(0, |g| g.live.len())
    }
}

/// One reserved concurrency slot. Dropping it (including when a client
/// disconnects) releases the slot immediately.
pub struct StreamPermit {
    runtime: Arc<LlmRuntime>,
    stream_id: u64,
    key: (Uuid, Uuid),
    token: CancellationToken,
}

impl StreamPermit {
    pub(crate) fn bind_device(&self, device: Uuid) {
        let mut inner = self.runtime.inner.lock().expect("llm runtime lock");
        if let Some(group) = inner.streams.get_mut(&self.key) {
            if let Some((_, _, bound)) = group
                .live
                .iter_mut()
                .find(|(id, _, _)| *id == self.stream_id)
            {
                *bound = Some(device);
            }
        }
    }

    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut inner = self.runtime.inner.lock().expect("llm runtime lock");
        if let Some(group) = inner.streams.get_mut(&self.key) {
            group.live.retain(|(id, _, _)| *id != self.stream_id);
            if group.live.is_empty() {
                inner.streams.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_concurrency_then_releases() {
        let runtime = Arc::new(LlmRuntime::new());
        let now = Instant::now();
        let team = Uuid::from_u128(1);
        let user = Uuid::from_u128(2);
        let a = runtime.admit(team, user, 2, 100, now).unwrap();
        let b = runtime.admit(team, user, 2, 100, now).unwrap();
        assert_eq!(
            runtime.admit(team, user, 2, 100, now).err(),
            Some(AdmissionError::ConcurrencyExceeded)
        );
        drop(a);
        assert_eq!(runtime.live_streams(team, user), 1);
        drop(b);
        assert_eq!(runtime.live_streams(team, user), 0);
    }

    #[test]
    fn enforces_sliding_window_rpm() {
        let runtime = Arc::new(LlmRuntime::new());
        let now = Instant::now();
        let team = Uuid::from_u128(1);
        let user = Uuid::from_u128(3);
        let _first = runtime.admit(team, user, 8, 2, now).unwrap();
        let _second = runtime.admit(team, user, 8, 2, now).unwrap();
        match runtime.admit(team, user, 8, 2, now) {
            Err(AdmissionError::RateLimited {
                retry_after_seconds,
            }) => assert!(retry_after_seconds >= 1),
            Err(other) => panic!("expected rate limit, got {other:?}"),
            Ok(_) => panic!("expected a rate limit, got a permit"),
        }
    }

    #[test]
    fn nonce_replay_is_rejected_and_expires() {
        let runtime = Arc::new(LlmRuntime::new());
        let now = Instant::now();
        assert!(runtime.remember_nonce("d:abc".into(), now));
        assert!(!runtime.remember_nonce("d:abc".into(), now));
        assert!(runtime.remember_nonce(
            "d:abc".into(),
            now + Duration::from_secs(NONCE_TTL_SECONDS + 1)
        ));
    }

    #[test]
    fn cancelling_a_member_cancels_their_streams() {
        let runtime = Arc::new(LlmRuntime::new());
        let now = Instant::now();
        let team = Uuid::from_u128(4);
        let user = Uuid::from_u128(5);
        let permit = runtime.admit(team, user, 3, 20, now).unwrap();
        assert!(!permit.token().is_cancelled());
        runtime.cancel_member(team, user);
        assert!(permit.token().is_cancelled());
    }
}

#[cfg(test)]
mod postgres_tests {
    use super::*;
    use crate::store::PgStore;

    #[tokio::test]
    async fn migration_preserves_usage_and_admin_disable_cancels_live_stream() -> anyhow::Result<()>
    {
        let Ok(url) = std::env::var("HUB_TEST_DATABASE_URL") else {
            return Ok(());
        };
        let db = PgStore::connect(&url, 3).await?;
        db.migrate().await?;
        let pool = db.pool();
        let team = Uuid::new_v4();
        let user = Uuid::new_v4();
        let runtime = Arc::new(LlmRuntime::new());
        runtime.listen_revocations(&url).await?;
        sqlx::query("INSERT INTO users(id,created_at) VALUES($1,now())")
            .bind(user)
            .execute(pool)
            .await?;
        sqlx::query("INSERT INTO teams(id,slug,name) VALUES($1,$2,'test')")
            .bind(team)
            .bind(format!("t{}", &team.simple().to_string()[..16]))
            .execute(pool)
            .await?;
        sqlx::query(
            "INSERT INTO llm_usage_daily(team_id,user_id,usage_day,model_id,cost_micro_cny)
        VALUES($1,$2,CURRENT_DATE,'test',123)",
        )
        .bind(team)
        .bind(user)
        .execute(pool)
        .await?;
        let stream = runtime.admit(team, user, 2, 20, Instant::now()).unwrap();
        sqlx::query("UPDATE users SET disabled_at=now() WHERE id=$1")
            .bind(user)
            .execute(pool)
            .await?;
        tokio::time::timeout(Duration::from_secs(5), stream.token().cancelled()).await?;
        use crate::store::Store;
        db.delete_account(user, &[], chrono::Utc::now()).await?;
        assert!(db.get_user(user).await?.is_none());
        let cost: i64 = sqlx::query_scalar(
            "SELECT cost_micro_cny FROM llm_usage_daily WHERE team_id=$1 AND user_id=$2",
        )
        .bind(team)
        .bind(user)
        .fetch_one(pool)
        .await?;
        assert_eq!(cost, 123);
        assert!(sqlx::query("DELETE FROM teams WHERE id=$1")
            .bind(team)
            .execute(pool)
            .await
            .is_err());
        Ok(())
    }
}
