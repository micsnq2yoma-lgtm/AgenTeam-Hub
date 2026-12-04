//! In-memory store for deterministic tests and local development. Every method runs
//! under one mutex, which gives the same atomicity the Postgres transactions provide.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    AvatarMeta, Device, EmailCode, IdentityRecord, Invite, LoginOutcome, NewAvatar, NewTokens,
    Platform, Profile, RotateOutcome, SessionRecord, Store, StoreResult, User,
};
use crate::identity::Identifier;
use crate::skills::{
    NewVersion, Policy, PublishOutcome, PublisherToken, Role, SkillRecord, SkillStore,
    VersionRecord,
};

#[derive(Default)]
struct Inner {
    users: HashMap<Uuid, User>,
    jobs: HashMap<(Uuid, Uuid), super::quota::Checkpoint>,
    speech_usage: HashMap<(Uuid, Uuid), UsageEntry>,
    identities: HashMap<Identifier, IdentityRecord>,
    invites: HashMap<Identifier, Invite>,
    devices: HashMap<Uuid, Device>,
    display_names: HashMap<Uuid, String>,
    /// user -> (mime, bytes, meta)
    avatars: HashMap<Uuid, (String, Vec<u8>, AvatarMeta)>,
    sessions: HashMap<Uuid, SessionRecord>,
    email_codes: HashMap<String, EmailCode>,
    // Skills center
    roles: HashMap<Uuid, Role>,
    publisher_tokens: Vec<(Vec<u8>, PublisherToken)>,
    skills: BTreeMap<String, SkillRecord>,
    /// Per Skill, oldest first (append order = publish order).
    versions: HashMap<String, Vec<(VersionRecord, Vec<u8>)>>,
    device_skills: HashMap<Uuid, BTreeMap<String, String>>,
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

type BlobGrants = HashMap<Vec<u8>, (super::blobs::BlobBinding, DateTime<Utc>)>;

#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
    pub(super) blob_grants: Mutex<BlobGrants>,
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

    async fn get_profile(&self, user_id: Uuid) -> StoreResult<Profile> {
        let g = self.lock();
        Ok(Profile {
            display_name: g.display_names.get(&user_id).cloned(),
            avatar: g.avatars.get(&user_id).map(|(_, _, meta)| meta.clone()),
        })
    }

    async fn set_display_name(&self, user_id: Uuid, name: Option<&str>) -> StoreResult<()> {
        let mut g = self.lock();
        anyhow::ensure!(g.users.contains_key(&user_id), "unknown user");
        match name {
            Some(n) => g.display_names.insert(user_id, n.to_string()),
            None => g.display_names.remove(&user_id),
        };
        Ok(())
    }

    async fn put_avatar(
        &self,
        user_id: Uuid,
        avatar: &NewAvatar,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut g = self.lock();
        anyhow::ensure!(g.users.contains_key(&user_id), "unknown user");
        g.avatars.insert(
            user_id,
            (
                avatar.mime.to_string(),
                avatar.bytes.clone(),
                AvatarMeta {
                    sha256: avatar.sha256.clone(),
                    updated_at: now,
                },
            ),
        );
        Ok(())
    }

    async fn get_avatar(&self, user_id: Uuid) -> StoreResult<Option<(String, Vec<u8>)>> {
        Ok(self
            .lock()
            .avatars
            .get(&user_id)
            .map(|(mime, bytes, _)| (mime.clone(), bytes.clone())))
    }

    async fn delete_avatar(&self, user_id: Uuid) -> StoreResult<()> {
        self.lock().avatars.remove(&user_id);
        Ok(())
    }

    async fn create_device(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Device> {
        let mut g = self.lock();
        if let Some(client) = client_id {
            let superseded: Vec<Uuid> = g
                .devices
                .values()
                .filter(|d| {
                    d.user_id == user_id && d.client_id == Some(client) && d.revoked_at.is_none()
                })
                .map(|d| d.id)
                .collect();
            for id in superseded {
                if let Some(d) = g.devices.get_mut(&id) {
                    d.revoked_at = Some(now);
                }
                g.revoke_device_sessions(id, now);
            }
        }
        let d = Device {
            id: Uuid::new_v4(),
            user_id,
            name: name.to_string(),
            platform,
            client_id,
            created_at: now,
            last_seen_at: now,
            revoked_at: None,
        };
        g.devices.insert(d.id, d.clone());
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

#[async_trait]
impl SkillStore for MemoryStore {
    async fn user_role(&self, user_id: Uuid) -> StoreResult<Role> {
        Ok(self
            .lock()
            .roles
            .get(&user_id)
            .copied()
            .unwrap_or(Role::Member))
    }

    async fn set_role(&self, id: &Identifier, role: Role) -> StoreResult<bool> {
        let mut g = self.lock();
        let Some(user_id) = g.identities.get(id).map(|r| r.user_id) else {
            return Ok(false);
        };
        g.roles.insert(user_id, role);
        Ok(true)
    }

    async fn create_publisher_token(
        &self,
        token_hash: &[u8],
        note: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<PublisherToken> {
        let t = PublisherToken {
            id: Uuid::new_v4(),
            note: note.to_string(),
            created_at: now,
            revoked_at: None,
        };
        self.lock()
            .publisher_tokens
            .push((token_hash.to_vec(), t.clone()));
        Ok(t)
    }

    async fn publisher_token_active(&self, token_hash: &[u8]) -> StoreResult<bool> {
        Ok(self
            .lock()
            .publisher_tokens
            .iter()
            .any(|(h, t)| h == token_hash && t.revoked_at.is_none()))
    }

    async fn list_publisher_tokens(&self) -> StoreResult<Vec<PublisherToken>> {
        Ok(self
            .lock()
            .publisher_tokens
            .iter()
            .map(|(_, t)| t.clone())
            .collect())
    }

    async fn revoke_publisher_token(&self, id: Uuid, now: DateTime<Utc>) -> StoreResult<bool> {
        let mut g = self.lock();
        match g
            .publisher_tokens
            .iter_mut()
            .find(|(_, t)| t.id == id && t.revoked_at.is_none())
        {
            Some((_, t)) => {
                t.revoked_at = Some(now);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn publish_version(
        &self,
        v: NewVersion,
        now: DateTime<Utc>,
    ) -> StoreResult<PublishOutcome> {
        let mut g = self.lock();
        let list = g.versions.entry(v.name.clone()).or_default();
        if let Some((existing, _)) = list.iter().find(|(r, _)| r.version == v.version.version) {
            return Ok(if existing.sha256 == v.version.sha256 {
                PublishOutcome::Unchanged
            } else {
                PublishOutcome::Conflict
            });
        }
        let current_sha = list
            .iter()
            .rev()
            .find(|(r, _)| !r.is_yanked())
            .map(|(r, _)| r.sha256.clone());
        if current_sha.as_deref() == Some(v.version.sha256.as_str()) {
            return Ok(PublishOutcome::Unchanged);
        }
        list.push((v.version, v.bundle));
        let skill = g
            .skills
            .entry(v.name.clone())
            .or_insert_with(|| SkillRecord {
                name: v.name.clone(),
                description: String::new(),
                policy: Policy::Optional,
                created_at: now,
            });
        skill.description = v.description;
        Ok(PublishOutcome::Created)
    }

    async fn list_skills(&self) -> StoreResult<Vec<SkillRecord>> {
        Ok(self.lock().skills.values().cloned().collect())
    }

    async fn get_skill(&self, name: &str) -> StoreResult<Option<SkillRecord>> {
        Ok(self.lock().skills.get(name).cloned())
    }

    async fn list_versions(&self, name: &str) -> StoreResult<Vec<VersionRecord>> {
        Ok(self
            .lock()
            .versions
            .get(name)
            .map(|l| l.iter().rev().map(|(r, _)| r.clone()).collect())
            .unwrap_or_default())
    }

    async fn get_bundle(
        &self,
        name: &str,
        version: &str,
    ) -> StoreResult<Option<(VersionRecord, Vec<u8>)>> {
        Ok(self
            .lock()
            .versions
            .get(name)
            .and_then(|l| l.iter().find(|(r, _)| r.version == version).cloned()))
    }

    async fn set_policy(&self, name: &str, policy: Policy) -> StoreResult<bool> {
        match self.lock().skills.get_mut(name) {
            Some(s) => {
                s.policy = policy;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn set_yanked(
        &self,
        name: &str,
        version: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let mut g = self.lock();
        let Some((r, _)) = g
            .versions
            .get_mut(name)
            .and_then(|l| l.iter_mut().find(|(r, _)| r.version == version))
        else {
            return Ok(false);
        };
        match reason {
            Some(reason) => {
                if r.yanked_at.is_none() {
                    r.yanked_at = Some(now);
                }
                r.yank_reason = Some(reason.to_string());
            }
            None => {
                r.yanked_at = None;
                r.yank_reason = None;
            }
        }
        Ok(true)
    }

    async fn replace_device_skills(
        &self,
        device_id: Uuid,
        installed: &[(String, String)],
        _now: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut g = self.lock();
        let known: BTreeMap<String, String> = installed
            .iter()
            .filter(|(n, _)| g.skills.contains_key(n))
            .cloned()
            .collect();
        g.device_skills.insert(device_id, known);
        Ok(())
    }

    async fn install_counts(&self, name: &str) -> StoreResult<Vec<(String, i64)>> {
        let g = self.lock();
        let mut counts: BTreeMap<String, i64> = BTreeMap::new();
        for (device_id, skills) in &g.device_skills {
            let active = g
                .devices
                .get(device_id)
                .is_some_and(|d| d.revoked_at.is_none());
            if let (true, Some(v)) = (active, skills.get(name)) {
                *counts.entry(v.clone()).or_default() += 1;
            }
        }
        Ok(counts.into_iter().collect())
    }
}

use super::quota::{
    month, transition, Admission, Limits, QuotaEvent, QuotaStore, Reservation, Usage,
};
use chrono::NaiveDate;

struct UsageEntry {
    request: Reservation,
    state: String,
    amount: i64,
}

impl Inner {
    fn usage(&self, user: Uuid, day: NaiveDate, include_reserved: bool) -> StoreResult<Usage> {
        let mut result = Usage::default();
        for entry in self.speech_usage.values().filter(|e| {
            e.request.user == user
                && month(e.request.day) == month(day)
                && (matches!(e.state.as_str(), "confirmed" | "collected")
                    || include_reserved && e.state == "reserved")
        }) {
            result.monthly_ms = result
                .monthly_ms
                .checked_add(entry.amount)
                .ok_or_else(|| anyhow::anyhow!("quota overflow"))?;
            if entry.request.day == day {
                result.daily_ms = result
                    .daily_ms
                    .checked_add(entry.amount)
                    .ok_or_else(|| anyhow::anyhow!("quota overflow"))?;
            }
        }
        Ok(result)
    }
}

#[async_trait]
impl QuotaStore for MemoryStore {
    async fn has_upload_intent(&self, user: Uuid, key: Uuid) -> StoreResult<bool> {
        Ok(self.lock().speech_usage.contains_key(&(user, key)))
    }

    async fn admit_job(
        &self,
        r: &Reservation,
        limits: Limits,
        payload: Option<&[u8]>,
    ) -> StoreResult<Admission> {
        let mut db = self.lock();
        anyhow::ensure!(db.users.contains_key(&r.user), "unknown member");
        if let Some(entry) = db.speech_usage.get(&(r.user, r.key)) {
            return Ok(if entry.request.fingerprint == r.fingerprint {
                Admission::Existing(entry.request.job)
            } else {
                Admission::Conflict
            });
        }
        if !limits.permits(db.usage(r.user, r.day, true)?, r.estimated_ms)? {
            return Ok(Admission::Exceeded);
        }
        anyhow::ensure!(
            !db.speech_usage
                .values()
                .any(|e| e.request.user == r.user && e.request.job == r.job),
            "duplicate job"
        );
        if let Some(bytes) = payload {
            db.jobs.insert(
                (r.user, r.job),
                super::quota::Checkpoint {
                    revision: 0,
                    payload: bytes.to_owned(),
                },
            );
        }
        db.speech_usage.insert(
            (r.user, r.key),
            UsageEntry {
                request: r.clone(),
                state: "reserved".into(),
                amount: r.estimated_ms,
            },
        );
        Ok(Admission::Created(r.job))
    }

    async fn job_checkpoint(
        &self,
        user: Uuid,
        job: Uuid,
    ) -> StoreResult<Option<super::quota::Checkpoint>> {
        Ok(self.lock().jobs.get(&(user, job)).cloned())
    }
    async fn resize_hold(
        &self,
        user: Uuid,
        job: Uuid,
        amount: i64,
        limits: Limits,
    ) -> StoreResult<bool> {
        let mut db = self.lock();
        let entry = db
            .speech_usage
            .values()
            .find(|r| r.request.user == user && r.request.job == job && r.state == "reserved");
        let Some(entry) = entry else { return Ok(false) };
        let day = entry.request.day;
        let key = entry.request.key;
        let old = entry.amount;
        let mut available = db.usage(user, day, true)?;
        available.daily_ms -= old;
        available.monthly_ms -= old;
        if !limits.permits(available, amount)? {
            return Ok(false);
        }
        db.speech_usage
            .get_mut(&(user, key))
            .expect("locked reservation")
            .amount = amount;
        Ok(true)
    }
    async fn job_keys(&self) -> StoreResult<Vec<(Uuid, Uuid)>> {
        Ok(self.lock().jobs.keys().copied().collect())
    }
    async fn change_job(
        &self,
        user: Uuid,
        job: Uuid,
        revision: i64,
        payload: Option<&[u8]>,
        event: Option<QuotaEvent>,
    ) -> StoreResult<bool> {
        let mut db = self.lock();
        let key = (user, job);
        if db.jobs.get(&key).is_none_or(|c| c.revision != revision) {
            return Ok(false);
        }
        let next_revision = revision
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("revision overflow"))?;
        if let Some(event) = event {
            let entry = db
                .speech_usage
                .values_mut()
                .find(|e| e.request.user == user && e.request.job == job)
                .ok_or_else(|| anyhow::anyhow!("unknown reservation"))?;
            let (state, amount) = transition(&entry.state, entry.amount, event)?;
            entry.state = state.to_owned();
            entry.amount = amount;
        }
        match payload {
            Some(bytes) => {
                db.jobs.insert(
                    key,
                    super::quota::Checkpoint {
                        revision: next_revision,
                        payload: bytes.to_vec(),
                    },
                );
            }
            None => {
                db.jobs.remove(&key);
                // Keep settled accounting while detaching the expired client intent.
                let old_key = db
                    .speech_usage
                    .iter()
                    .find(|(_, v)| v.request.user == user && v.request.job == job)
                    .map(|(k, _)| *k);
                if let Some(mut entry) = old_key.and_then(|k| db.speech_usage.remove(&k)) {
                    entry.request.key = Uuid::new_v4();
                    entry.request.fingerprint = [0; 32];
                    db.speech_usage.insert((user, entry.request.key), entry);
                }
            }
        }
        Ok(true)
    }

    async fn quota_event(&self, user: Uuid, job: Uuid, event: QuotaEvent) -> StoreResult<()> {
        let mut db = self.lock();
        let entry = db
            .speech_usage
            .values_mut()
            .find(|e| e.request.user == user && e.request.job == job)
            .ok_or_else(|| anyhow::anyhow!("unknown reservation"))?;
        let (state, amount) = transition(&entry.state, entry.amount, event)?;
        entry.state = state.to_owned();
        entry.amount = amount;
        Ok(())
    }

    async fn admission_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage> {
        self.lock().usage(user, day, true)
    }
    async fn confirmed_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage> {
        self.lock().usage(user, day, false)
    }
}
