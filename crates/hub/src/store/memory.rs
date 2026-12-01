//! In-memory store for deterministic tests and local development. Every method runs
//! under one mutex, which gives the same atomicity the Postgres transactions provide.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    Device, EmailCode, IdentityRecord, Invite, LoginOutcome, NewTokens, Platform, RotateOutcome,
    SessionRecord, Store, StoreResult, User,
};
use crate::identity::Identifier;

#[derive(Default)]
struct Inner {
    users: HashMap<Uuid, User>,
    identities: HashMap<Identifier, IdentityRecord>,
    invites: HashMap<Identifier, Invite>,
    devices: HashMap<Uuid, Device>,
    sessions: HashMap<Uuid, SessionRecord>,
    email_codes: HashMap<String, EmailCode>,
}

impl Inner {
    fn revoke_device_sessions(&mut self, device_id: Uuid, now: DateTime<Utc>) {
        for s in self.sessions.values_mut() {
            if s.device_id == device_id && s.revoked_at.is_none() {
                s.revoked_at = Some(now);
            }
        }
    }
}

#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().expect("memory store poisoned")
    }

    /// Test helper: snapshot of all sessions.
    pub fn sessions_snapshot(&self) -> Vec<SessionRecord> {
        self.lock().sessions.values().cloned().collect()
    }

    /// Test helper: snapshot of a pending email code record.
    pub fn email_code_snapshot(&self, email: &str) -> Option<EmailCode> {
        self.lock().email_codes.get(email).cloned()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn add_invite(
        &self,
        id: &Identifier,
        note: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite> {
        let mut g = self.lock();
        let inv = g.invites.entry(id.clone()).or_insert_with(|| Invite {
            identifier: id.clone(),
            note: None,
            created_at: now,
            revoked_at: None,
            used_at: None,
            used_by: None,
        });
        if inv.revoked_at.is_some() {
            inv.revoked_at = None;
            inv.created_at = now;
        }
        if let Some(n) = note {
            inv.note = Some(n.to_string());
        }
        Ok(inv.clone())
    }

    async fn list_invites(&self) -> StoreResult<Vec<Invite>> {
        let mut v: Vec<Invite> = self.lock().invites.values().cloned().collect();
        v.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.identifier.value().cmp(b.identifier.value()))
        });
        Ok(v)
    }

    async fn revoke_invite(&self, id: &Identifier, now: DateTime<Utc>) -> StoreResult<bool> {
        let mut g = self.lock();
        match g.invites.get_mut(id) {
            Some(inv) if inv.is_active() => {
                inv.revoked_at = Some(now);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn is_login_eligible(&self, id: &Identifier) -> StoreResult<bool> {
        let g = self.lock();
        Ok(g.identities.contains_key(id) || g.invites.get(id).is_some_and(Invite::is_active))
    }

    async fn login_identity(
        &self,
        id: &Identifier,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome> {
        let mut g = self.lock();
        if let Some(rec) = g.identities.get(id) {
            let user = g
                .users
                .get(&rec.user_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("identity without user"))?;
            return Ok(LoginOutcome::Existing(user));
        }
        let active = g.invites.get(id).is_some_and(Invite::is_active);
        if !active {
            return Ok(LoginOutcome::NotInvited);
        }
        let user = User {
            id: Uuid::new_v4(),
            created_at: now,
        };
        g.users.insert(user.id, user.clone());
        g.identities.insert(
            id.clone(),
            IdentityRecord {
                user_id: user.id,
                identifier: id.clone(),
                verified: true,
                created_at: now,
            },
        );
        if let Some(inv) = g.invites.get_mut(id) {
            inv.used_at = Some(now);
            inv.used_by = Some(user.id);
        }
        Ok(LoginOutcome::Created(user))
    }

    async fn get_user(&self, user_id: Uuid) -> StoreResult<Option<User>> {
        Ok(self.lock().users.get(&user_id).cloned())
    }

    async fn list_identities(&self, user_id: Uuid) -> StoreResult<Vec<IdentityRecord>> {
        let mut v: Vec<IdentityRecord> = self
            .lock()
            .identities
            .values()
            .filter(|r| r.user_id == user_id)
            .cloned()
            .collect();
        v.sort_by_key(|r| r.created_at);
        Ok(v)
    }

    async fn find_identity(&self, id: &Identifier) -> StoreResult<Option<IdentityRecord>> {
        Ok(self.lock().identities.get(id).cloned())
    }

    async fn create_device(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        now: DateTime<Utc>,
    ) -> StoreResult<Device> {
        let d = Device {
            id: Uuid::new_v4(),
            user_id,
            name: name.to_string(),
            platform,
            created_at: now,
            last_seen_at: now,
            revoked_at: None,
        };
        self.lock().devices.insert(d.id, d.clone());
        Ok(d)
    }

    async fn get_device(&self, device_id: Uuid) -> StoreResult<Option<Device>> {
        Ok(self.lock().devices.get(&device_id).cloned())
    }

    async fn list_devices(&self, user_id: Uuid) -> StoreResult<Vec<Device>> {
        let mut v: Vec<Device> = self
            .lock()
            .devices
            .values()
            .filter(|d| d.user_id == user_id)
            .cloned()
            .collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        Ok(v)
    }

    async fn touch_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()> {
        if let Some(d) = self.lock().devices.get_mut(&device_id) {
            d.last_seen_at = now;
        }
        Ok(())
    }

    async fn revoke_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()> {
        let mut g = self.lock();
        if let Some(d) = g.devices.get_mut(&device_id) {
            if d.revoked_at.is_none() {
                d.revoked_at = Some(now);
            }
        }
        g.revoke_device_sessions(device_id, now);
        Ok(())
    }

    async fn insert_session(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        t: NewTokens,
    ) -> StoreResult<()> {
        let s = SessionRecord {
            id: t.session_id,
            user_id,
            device_id,
            access_hash: t.access_hash,
            access_expires_at: t.access_expires_at,
            refresh_hash: t.refresh_hash,
            refresh_expires_at: t.refresh_expires_at,
            created_at: t.created_at,
            rotated_at: None,
            revoked_at: None,
        };
        self.lock().sessions.insert(s.id, s);
        Ok(())
    }

    async fn find_session_by_access(
        &self,
        access_hash: &[u8],
    ) -> StoreResult<Option<SessionRecord>> {
        Ok(self
            .lock()
            .sessions
            .values()
            .find(|s| s.access_hash == access_hash)
            .cloned())
    }

    async fn rotate_refresh(
        &self,
        refresh_hash: &[u8],
        t: NewTokens,
        now: DateTime<Utc>,
    ) -> StoreResult<RotateOutcome> {
        let mut g = self.lock();
        let Some(old) = g
            .sessions
            .values()
            .find(|s| s.refresh_hash == refresh_hash)
            .cloned()
        else {
            return Ok(RotateOutcome::Invalid);
        };
        if old.rotated_at.is_some() {
            g.revoke_device_sessions(old.device_id, now);
            return Ok(RotateOutcome::Reused {
                device_id: old.device_id,
            });
        }
        if old.revoked_at.is_some() || old.refresh_expires_at <= now {
            return Ok(RotateOutcome::Invalid);
        }
        if let Some(s) = g.sessions.get_mut(&old.id) {
            s.rotated_at = Some(now);
        }
        let new = SessionRecord {
            id: t.session_id,
            user_id: old.user_id,
            device_id: old.device_id,
            access_hash: t.access_hash,
            access_expires_at: t.access_expires_at,
            refresh_hash: t.refresh_hash,
            refresh_expires_at: t.refresh_expires_at,
            created_at: t.created_at,
            rotated_at: None,
            revoked_at: None,
        };
        g.sessions.insert(new.id, new.clone());
        Ok(RotateOutcome::Rotated(new))
    }

    async fn put_email_code(&self, code: EmailCode) -> StoreResult<()> {
        self.lock().email_codes.insert(code.email.clone(), code);
        Ok(())
    }

    async fn bump_email_code_attempts(&self, email: &str) -> StoreResult<Option<EmailCode>> {
        let mut g = self.lock();
        Ok(g.email_codes.get_mut(email).map(|c| {
            c.attempts += 1;
            c.clone()
        }))
    }

    async fn consume_email_code(&self, email: &str, code_hash: &[u8]) -> StoreResult<bool> {
        let mut g = self.lock();
        let matches = g
            .email_codes
            .get(email)
            .is_some_and(|c| c.code_hash == code_hash);
        if matches {
            g.email_codes.remove(email);
        }
        Ok(matches)
    }

    async fn delete_email_code(&self, email: &str) -> StoreResult<()> {
        self.lock().email_codes.remove(email);
        Ok(())
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        let mut g = self.lock();
        let before = g.email_codes.len() + g.sessions.len();
        g.email_codes.retain(|_, c| c.expires_at >= now);
        let cutoff = now - chrono::Duration::days(7);
        g.sessions.retain(|_, s| s.refresh_expires_at >= cutoff);
        Ok((before - g.email_codes.len() - g.sessions.len()) as u64)
    }
}
