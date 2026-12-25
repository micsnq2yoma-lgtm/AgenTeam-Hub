//! In-memory store for deterministic tests and local development. Every method runs
//! under one mutex, which gives the same atomicity the Postgres transactions provide.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, Months, NaiveDate, Utc};
use uuid::Uuid;

use super::desktop_updates::{
    ActivateReleaseOutcome, BetaChannelHead, BetaRelease, BetaReleaseStatus, DesktopUpdateStore,
    InsertBetaReleaseOutcome, PromoteReleaseOutcome, RevokeReleaseOutcome,
};
use super::llm::{
    LlmModelRow, LlmOrgCatalog, LlmOrgRef, LlmPolicy, LlmStore, LlmUpstreamRow,
    LlmUsageBreakdownRow, LlmUsageRecord, LlmUsageTotals, NewLlmModel, NewLlmUpstream,
};
use super::quota::{
    month, transition, Admission, Checkpoint, Limits, QuotaEvent, QuotaStore, Reservation, Usage,
};
use super::team_bundles::{
    BundleEventAction, BundleStatus, ClaimBundleOutcome, CreateBundleOutcome, CreatedTeamBundle,
    CreatedTeamBundleVersion, DeleteBundleOutcome, NewTeamBundle, NewTeamBundleVersion,
    PublishVersionOutcome, TeamBundleArchive, TeamBundleDetail, TeamBundleEventRecord,
    TeamBundleStore, TeamBundleSummary, TeamMemberContext, YankVersionOutcome,
};
use super::{
    AvatarMeta, DeleteAccountOutcome, Device, EmailCode, IdentityRecord, Invite, JoinTeamOutcome,
    LeaveTeamOutcome, LoginOutcome, NewAvatar, NewTokens, Platform, Profile, RateHit,
    RegistrationMode, RotateOutcome, SessionRecord, Store, StoreResult, User,
};
use crate::challenge::AuthChallenge;
use crate::desktop_updates::semver::parse_strict_version;
use crate::identity::Identifier;
use crate::skills::{
    NewVersion, Policy, PublishOutcome, PublisherToken, Role, SkillRecord, SkillStore,
    VersionRecord, Visibility,
};
use crate::teams::{
    Team, TeamJoinCode, TeamMemberRecord, TeamMembershipSummary, TeamRef, TeamRole,
    FOUNDERS_SPEECH_DAILY_MINUTES, FOUNDERS_SPEECH_MONTHLY_MINUTES, FOUNDERS_TEAM_ID,
    FOUNDERS_TEAM_NAME, FOUNDERS_TEAM_SLUG,
};

struct RateBucket {
    hits: u32,
    expires_at: DateTime<Utc>,
}

struct IpBan {
    #[allow(dead_code)]
    reason: String,
    banned_until: DateTime<Utc>,
}

struct Tombstone {
    speech_month: String,
    speech_used_ms: i64,
    expires_at: DateTime<Utc>,
}

struct UsageEntry {
    request: Reservation,
    state: String,
    amount: i64,
}

#[derive(Clone)]
struct TeamBundleRow {
    id: Uuid,
    team_id: Uuid,
    slug: String,
    title: String,
    description: String,
    icon_key: String,
    owner_user_id: Uuid,
    owner_grant_id: Uuid,
    status: BundleStatus,
    current_version: i32,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Clone)]
struct TeamBundleVersionRow {
    version: i32,
    manifest_json: serde_json::Value,
    manifest_sha256: String,
    archive_sha256: String,
    archive_bytes: Vec<u8>,
    unpacked_size: i64,
    file_count: i32,
    yanked_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
struct TeamBundleIdempotencyRow {
    request_sha256: String,
    status_code: i32,
    response_json: serde_json::Value,
    expires_at: DateTime<Utc>,
}

struct Inner {
    users: HashMap<Uuid, User>,
    user_speech_override: HashMap<Uuid, (Option<i32>, Option<i32>)>,
    jobs: HashMap<(Uuid, Uuid), Checkpoint>,
    speech_usage: HashMap<(Uuid, Uuid), UsageEntry>,
    identities: HashMap<Identifier, IdentityRecord>,
    invites: HashMap<Identifier, Invite>,
    devices: HashMap<Uuid, Device>,
    display_names: HashMap<Uuid, String>,
    /// user -> (mime, bytes, meta)
    avatars: HashMap<Uuid, (String, Vec<u8>, AvatarMeta)>,
    sessions: HashMap<Uuid, SessionRecord>,
    rotations: HashMap<Uuid, (Vec<u8>, Uuid)>,
    proofs: HashMap<(Uuid, Vec<u8>), DateTime<Utc>>,
    email_codes: HashMap<String, EmailCode>,
    // Anti-abuse & tombstones
    auth_challenges: HashMap<Uuid, AuthChallenge>,
    rate_buckets: HashMap<String, RateBucket>,
    ip_bans: HashMap<IpAddr, IpBan>,
    blocked_email_domains: HashSet<String>,
    tombstones: HashMap<Vec<u8>, Tombstone>,
    // Teams
    teams: HashMap<Uuid, Team>,
    team_join_codes: Vec<(Vec<u8>, TeamJoinCode)>,
    team_memberships: HashMap<(Uuid, Uuid), TeamMemberRecord>,
    team_membership_grants: HashMap<(Uuid, Uuid), Uuid>,
    // Organization team bundles
    team_bundles: HashMap<Uuid, TeamBundleRow>,
    team_bundle_versions: HashMap<(Uuid, i32), TeamBundleVersionRow>,
    team_bundle_events: Vec<TeamBundleEventRecord>,
    team_bundle_pop_nonces: HashMap<(Uuid, String), DateTime<Utc>>,
    team_bundle_idempotency: HashMap<(Uuid, Uuid, String, String), TeamBundleIdempotencyRow>,
    // Desktop beta update channel
    desktop_update_pop_nonces: HashMap<(Uuid, String), DateTime<Utc>>,
    beta_releases: HashMap<String, BetaRelease>,
    beta_channel_heads: HashMap<String, BetaChannelHead>,
    // Skills center
    roles: HashMap<Uuid, Role>,
    publisher_tokens: Vec<(Vec<u8>, PublisherToken)>,
    skills: BTreeMap<String, SkillRecord>,
    /// Per Skill, oldest first (append order = publish order).
    versions: HashMap<String, Vec<(VersionRecord, Vec<u8>)>>,
    device_skills: HashMap<Uuid, BTreeMap<String, String>>,

    llm_upstreams: Vec<LlmUpstreamRow>,
    llm_models: Vec<LlmModelRow>,
    llm_policies: HashMap<Uuid, LlmPolicy>,
    holds: HashMap<Uuid, (Uuid, Uuid, NaiveDate, i64)>,
    llm_usage: HashMap<(Uuid, Uuid, NaiveDate, String), LlmUsageTotals>,
    llm_events: Vec<LlmUsageRecord>,
}

impl Inner {
    fn new() -> Self {
        let mut teams = HashMap::new();
        teams.insert(
            FOUNDERS_TEAM_ID,
            Team {
                id: FOUNDERS_TEAM_ID,
                slug: FOUNDERS_TEAM_SLUG.to_string(),
                name: FOUNDERS_TEAM_NAME.to_string(),
                speech_daily_minutes: FOUNDERS_SPEECH_DAILY_MINUTES,
                speech_monthly_minutes: FOUNDERS_SPEECH_MONTHLY_MINUTES,
                created_at: DateTime::from_timestamp(0, 0).expect("unix epoch"),
                archived_at: None,
            },
        );
        Inner {
            users: HashMap::new(),
            user_speech_override: HashMap::new(),
            jobs: HashMap::new(),
            speech_usage: HashMap::new(),
            identities: HashMap::new(),
            invites: HashMap::new(),
            devices: HashMap::new(),
            display_names: HashMap::new(),
            avatars: HashMap::new(),
            sessions: HashMap::new(),
            rotations: HashMap::new(),
            proofs: HashMap::new(),
            email_codes: HashMap::new(),
            auth_challenges: HashMap::new(),
            rate_buckets: HashMap::new(),
            ip_bans: HashMap::new(),
            blocked_email_domains: HashSet::new(),
            tombstones: HashMap::new(),
            teams,
            team_join_codes: Vec::new(),
            team_memberships: HashMap::new(),
            team_membership_grants: HashMap::new(),
            team_bundles: HashMap::new(),
            team_bundle_versions: HashMap::new(),
            team_bundle_events: Vec::new(),
            team_bundle_pop_nonces: HashMap::new(),
            team_bundle_idempotency: HashMap::new(),
            desktop_update_pop_nonces: HashMap::new(),
            beta_releases: HashMap::new(),
            beta_channel_heads: HashMap::new(),
            roles: HashMap::new(),
            publisher_tokens: Vec::new(),
            skills: BTreeMap::new(),
            versions: HashMap::new(),
            device_skills: HashMap::new(),
            llm_upstreams: Vec::new(),
            llm_models: Vec::new(),
            llm_policies: HashMap::new(),
            holds: HashMap::new(),
            llm_usage: HashMap::new(),
            llm_events: Vec::new(),
        }
    }

    fn revoke_device_sessions(&mut self, device_id: Uuid, now: DateTime<Utc>) {
        for s in self.sessions.values_mut() {
            if s.device_id == device_id && s.revoked_at.is_none() {
                s.revoked_at = Some(now);
            }
        }
    }

    fn freeze_bundles_for_grant(
        &mut self,
        grant_id: Uuid,
        actor_user_id: Option<Uuid>,
        reason: &str,
        now: DateTime<Utc>,
    ) {
        let mut frozen: Vec<(Uuid, Uuid, i32)> = Vec::new();
        for bundle in self.team_bundles.values_mut() {
            if bundle.owner_grant_id == grant_id && bundle.status == BundleStatus::Active {
                bundle.status = BundleStatus::Frozen;
                bundle.revision += 1;
                bundle.updated_at = now;
                frozen.push((bundle.team_id, bundle.id, bundle.current_version));
            }
        }
        for (team_id, bundle_id, version) in frozen {
            self.team_bundle_events.push(TeamBundleEventRecord {
                team_id,
                bundle_id,
                actor_user_id,
                actor_grant_id: Some(grant_id),
                action: BundleEventAction::Freeze,
                version: Some(version),
                reason: Some(reason.to_string()),
                created_at: now,
            });
        }
    }

    fn user_visible_skill(&self, user_id: Uuid, skill: &SkillRecord) -> bool {
        match skill.visibility {
            Visibility::Public => true,
            Visibility::Team => skill.team_id.is_some_and(|tid| {
                self.teams
                    .get(&tid)
                    .is_some_and(|t| t.archived_at.is_none())
                    && self.team_memberships.contains_key(&(tid, user_id))
            }),
        }
    }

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

    fn global_usage(&self, day: NaiveDate, include_reserved: bool) -> StoreResult<Usage> {
        let mut result = Usage::default();
        for entry in self.speech_usage.values().filter(|e| {
            month(e.request.day) == month(day)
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

    fn active_jobs_for(&self, user: Uuid) -> u32 {
        self.speech_usage
            .values()
            .filter(|e| e.request.user == user && e.state == "reserved")
            .count() as u32
    }
}

fn speech_month_key(day: NaiveDate) -> String {
    format!("{:04}-{:02}", day.year(), day.month())
}

fn next_month_start_utc(day: NaiveDate) -> DateTime<Utc> {
    let first = month(day);
    let next = first
        .checked_add_months(Months::new(1))
        .expect("valid next month");
    next.and_hms_opt(0, 0, 0).expect("midnight").and_utc()
}

type BlobGrants = HashMap<Vec<u8>, (super::blobs::BlobBinding, DateTime<Utc>)>;

pub struct MemoryStore {
    inner: Mutex<Inner>,
    pub(super) blob_grants: Mutex<BlobGrants>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        MemoryStore {
            inner: Mutex::new(Inner::new()),
            blob_grants: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().expect("memory store poisoned")
    }

    /// Test helper: snapshot of all sessions.
    pub fn sessions_snapshot(&self) -> Vec<SessionRecord> {
        self.lock().sessions.values().cloned().collect()
    }

    /// Test helper: snapshot of settled LLM usage events, in order.
    pub fn llm_usage_events_snapshot(&self) -> Vec<LlmUsageRecord> {
        self.lock().llm_events.clone()
    }

    /// Test helper: snapshot of a pending email code record.
    pub fn email_code_snapshot(&self, email: &str) -> Option<EmailCode> {
        self.lock().email_codes.get(email).cloned()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn add_invite_for_team(
        &self,
        id: &Identifier,
        note: Option<&str>,
        team_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite> {
        let mut g = self.lock();
        let default_team = team_id.or_else(|| {
            g.teams
                .contains_key(&FOUNDERS_TEAM_ID)
                .then_some(FOUNDERS_TEAM_ID)
        });
        let inv = g.invites.entry(id.clone()).or_insert_with(|| Invite {
            identifier: id.clone(),
            note: None,
            team_id: default_team,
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
        if team_id.is_some() {
            inv.team_id = team_id;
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

    async fn is_registered(&self, id: &Identifier) -> StoreResult<bool> {
        Ok(self.lock().identities.contains_key(id))
    }

    async fn has_active_device_pubkey(&self, pubkey: &[u8]) -> StoreResult<bool> {
        Ok(self
            .lock()
            .devices
            .values()
            .any(|d| d.revoked_at.is_none() && d.device_pubkey.as_deref() == Some(pubkey)))
    }

    async fn login_identity_with_mode(
        &self,
        id: &Identifier,
        mode: RegistrationMode,
        tombstone_hmac: Option<&[u8]>,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome> {
        let mut g = self.lock();
        if let Some(rec) = g.identities.get(id) {
            let user = g
                .users
                .get(&rec.user_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("identity without user"))?;
            if user.disabled_at.is_some() {
                return Ok(LoginOutcome::Disabled);
            }
            return Ok(LoginOutcome::Existing(user));
        }

        let active_invite_team = g
            .invites
            .get(id)
            .filter(|inv| inv.is_active())
            .map(|inv| inv.team_id.unwrap_or(FOUNDERS_TEAM_ID));
        let has_active_invite = active_invite_team.is_some();

        if !has_active_invite && !mode.allows_open_for(id.kind()) {
            return Ok(LoginOutcome::NotInvited);
        }

        let user = User {
            id: Uuid::new_v4(),
            created_at: now,
            disabled_at: None,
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
        if has_active_invite {
            if let Some(inv) = g.invites.get_mut(id) {
                inv.used_at = Some(now);
                inv.used_by = Some(user.id);
            }
            if let Some(tid) = active_invite_team {
                if g.teams.get(&tid).is_some_and(|t| t.archived_at.is_none()) {
                    g.team_memberships.insert(
                        (tid, user.id),
                        TeamMemberRecord {
                            team_id: tid,
                            user_id: user.id,
                            role: TeamRole::Member,
                            joined_via_code_id: None,
                            joined_at: now,
                        },
                    );
                    g.team_membership_grants
                        .entry((tid, user.id))
                        .or_insert_with(Uuid::new_v4);
                }
            }
        }

        // Inherit monthly speech quota tombstone if the same identity deleted
        // and re-registered within the same UTC calendar month.
        if let Some(hmac) = tombstone_hmac {
            let ym = speech_month_key(now.date_naive());
            let inherited = g
                .tombstones
                .get(hmac)
                .filter(|t| t.speech_month == ym && t.expires_at > now && t.speech_used_ms > 0)
                .map(|t| t.speech_used_ms);
            if let Some(used_ms) = inherited {
                let key = Uuid::new_v4();
                let job = Uuid::new_v4();
                g.speech_usage.insert(
                    (user.id, key),
                    UsageEntry {
                        request: Reservation {
                            user: user.id,
                            key,
                            job,
                            fingerprint: [0u8; 32],
                            day: now.date_naive(),
                            estimated_ms: used_ms,
                        },
                        state: "confirmed".to_string(),
                        amount: used_ms,
                    },
                );
                g.tombstones.remove(hmac);
            }
        }

        Ok(LoginOutcome::Created(user))
    }

    async fn get_user(&self, user_id: Uuid) -> StoreResult<Option<User>> {
        Ok(self.lock().users.get(&user_id).cloned())
    }

    async fn set_user_disabled(
        &self,
        user_id: Uuid,
        disabled_at: Option<DateTime<Utc>>,
    ) -> StoreResult<bool> {
        let mut g = self.lock();
        let Some(u) = g.users.get_mut(&user_id) else {
            return Ok(false);
        };
        u.disabled_at = disabled_at;
        Ok(true)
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

    async fn delete_account(
        &self,
        user_id: Uuid,
        tombstone_hmacs: &[Vec<u8>],
        now: DateTime<Utc>,
    ) -> StoreResult<DeleteAccountOutcome> {
        let mut g = self.lock();
        if !g.users.contains_key(&user_id) {
            return Ok(DeleteAccountOutcome::NotFound);
        }

        // Refuse deletion if user is the sole owner of any team.
        let owned_teams: Vec<Uuid> = g
            .team_memberships
            .values()
            .filter(|m| m.user_id == user_id && m.role == TeamRole::Owner)
            .map(|m| m.team_id)
            .collect();
        for tid in owned_teams {
            let other_owners = g
                .team_memberships
                .values()
                .filter(|m| m.team_id == tid && m.user_id != user_id && m.role == TeamRole::Owner)
                .count();
            if other_owners == 0 {
                return Ok(DeleteAccountOutcome::SoleTeamOwner);
            }
        }

        // Persist anonymous monthly speech quota tombstones before erasing usage.
        let day = now.date_naive();
        let ym = speech_month_key(day);
        let used = g.usage(user_id, day, true)?;
        let expires_at = next_month_start_utc(day);
        if used.monthly_ms > 0 {
            for h in tombstone_hmacs {
                let prev = g
                    .tombstones
                    .get(h)
                    .filter(|t| t.speech_month == ym && t.expires_at > now)
                    .map(|t| t.speech_used_ms)
                    .unwrap_or(0);
                g.tombstones.insert(
                    h.clone(),
                    Tombstone {
                        speech_month: ym.clone(),
                        speech_used_ms: prev.saturating_add(used.monthly_ms),
                        expires_at,
                    },
                );
            }
        }

        let speech_job_ids: Vec<Uuid> = g
            .jobs
            .keys()
            .filter(|(u, _)| *u == user_id)
            .map(|(_, j)| *j)
            .collect();
        let user_device_ids: HashSet<Uuid> = g
            .devices
            .values()
            .filter(|d| d.user_id == user_id)
            .map(|d| d.id)
            .collect();

        let revoked_grants: Vec<Uuid> = g
            .team_membership_grants
            .iter()
            .filter(|((_, u), _)| *u == user_id)
            .map(|(_, grant_id)| *grant_id)
            .collect();
        for grant_id in revoked_grants {
            g.freeze_bundles_for_grant(grant_id, Some(user_id), "account_deleted", now);
        }

        g.users.remove(&user_id);
        g.user_speech_override.remove(&user_id);
        g.identities.retain(|_, r| r.user_id != user_id);
        g.devices.retain(|_, d| d.user_id != user_id);
        g.sessions.retain(|_, s| s.user_id != user_id);
        g.display_names.remove(&user_id);
        g.avatars.remove(&user_id);
        g.roles.remove(&user_id);
        g.team_memberships.retain(|(_, u), _| *u != user_id);
        g.team_membership_grants.retain(|(_, u), _| *u != user_id);
        g.device_skills.retain(|d, _| !user_device_ids.contains(d));
        g.jobs.retain(|(u, _), _| *u != user_id);
        g.speech_usage.retain(|(u, _), _| *u != user_id);
        for inv in g.invites.values_mut() {
            if inv.used_by == Some(user_id) {
                inv.used_by = None;
            }
        }
        drop(g);

        if !speech_job_ids.is_empty() {
            let job_set: HashSet<Uuid> = speech_job_ids.iter().copied().collect();
            self.blob_grants
                .lock()
                .expect("blob lock")
                .retain(|_, (b, _)| !job_set.contains(&b.job));
        }

        Ok(DeleteAccountOutcome::Deleted { speech_job_ids })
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

    async fn create_device_with_pubkey(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        device_pubkey: Option<&[u8]>,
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
            device_pubkey: device_pubkey.map(|b| b.to_vec()),
            created_at: now,
            last_seen_at: now,
            app_version: None,
            app_version_updated_at: None,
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

    async fn record_device_version(
        &self,
        device_id: Uuid,
        version: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        if let Some(d) = self.lock().devices.get_mut(&device_id) {
            if d.version_due(version, now) {
                d.app_version = Some(version.to_owned());
                d.app_version_updated_at = Some(now);
            }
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
        proof: crate::store::RefreshProof,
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
        if old.revoked_at.is_some()
            || old.refresh_expires_at <= now
            || g.users
                .get(&old.user_id)
                .is_none_or(|u| u.disabled_at.is_some())
            || !g.devices.get(&old.device_id).is_some_and(|d| {
                d.revoked_at.is_none()
                    && d.user_id == old.user_id
                    && d.device_pubkey
                        .as_deref()
                        .is_some_and(|pk| proof.verified(pk))
            })
        {
            return Ok(RotateOutcome::Invalid);
        }
        g.proofs.retain(|_, expiry| *expiry >= now);
        if g.proofs
            .insert(
                (old.device_id, proof.nonce_hash.clone()),
                now + chrono::Duration::seconds(121),
            )
            .is_some()
        {
            return Ok(RotateOutcome::Invalid);
        }
        if let Some(start) = old.rotated_at {
            let Some((key, id)) = g.rotations.get(&old.id) else {
                return Ok(RotateOutcome::Invalid);
            };
            if !proof.recoverable(start, now, key) {
                return Ok(RotateOutcome::Invalid);
            }
            let id = *id;
            let Some(child) = g.sessions.get_mut(&id) else {
                return Ok(RotateOutcome::Invalid);
            };
            if child.rotated_at.is_some() {
                return Ok(RotateOutcome::Conflict);
            }
            if child.revoked_at.is_some() {
                return Ok(RotateOutcome::Invalid);
            }
            child.revoked_at = Some(now);
        } else if let Some(s) = g.sessions.get_mut(&old.id) {
            s.rotated_at = Some(now);
        }
        g.rotations.insert(old.id, (proof.key_hash, t.session_id));
        let mut t = t;
        t.refresh_expires_at = old.refresh_expires_at;
        t.access_expires_at = t.access_expires_at.min(old.refresh_expires_at);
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

    // --- challenges & persistent anti-abuse ---

    async fn put_auth_challenge(&self, challenge: AuthChallenge) -> StoreResult<()> {
        self.lock().auth_challenges.insert(challenge.id, challenge);
        Ok(())
    }

    async fn consume_auth_challenge(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<AuthChallenge>> {
        let mut g = self.lock();
        let Some(c) = g.auth_challenges.get_mut(&id) else {
            return Ok(None);
        };
        if c.consumed_at.is_some() || c.expires_at <= now {
            return Ok(None);
        }
        c.consumed_at = Some(now);
        Ok(Some(c.clone()))
    }

    async fn rate_bucket_check(
        &self,
        bucket_key: &str,
        max: u32,
        now: DateTime<Utc>,
    ) -> StoreResult<Result<(), u64>> {
        let g = self.lock();
        let Some(b) = g.rate_buckets.get(bucket_key) else {
            return Ok(Ok(()));
        };
        if b.expires_at <= now || b.hits < max {
            Ok(Ok(()))
        } else {
            Ok(Err((b.expires_at - now).num_seconds().max(1) as u64))
        }
    }

    async fn rate_bucket_current(&self, bucket_key: &str, now: DateTime<Utc>) -> StoreResult<u32> {
        let g = self.lock();
        Ok(g.rate_buckets
            .get(bucket_key)
            .filter(|b| b.expires_at > now)
            .map(|b| b.hits)
            .unwrap_or(0))
    }

    async fn rate_bucket_hit(
        &self,
        bucket_key: &str,
        max: u32,
        window: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<Result<RateHit, u64>> {
        let mut g = self.lock();
        let entry = g
            .rate_buckets
            .entry(bucket_key.to_string())
            .or_insert(RateBucket {
                hits: 0,
                expires_at: now + window,
            });
        if entry.expires_at <= now {
            entry.hits = 0;
            entry.expires_at = now + window;
        }
        let retry = (entry.expires_at - now).num_seconds().max(1) as u64;
        if entry.hits >= max {
            return Ok(Err(retry));
        }
        entry.hits += 1;
        Ok(Ok(RateHit {
            hits: entry.hits,
            retry_after_seconds: retry,
        }))
    }

    async fn rate_bucket_record(
        &self,
        bucket_key: &str,
        window: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<u32> {
        let mut g = self.lock();
        let entry = g
            .rate_buckets
            .entry(bucket_key.to_string())
            .or_insert(RateBucket {
                hits: 0,
                expires_at: now + window,
            });
        if entry.expires_at <= now {
            entry.hits = 0;
            entry.expires_at = now + window;
        }
        entry.hits += 1;
        Ok(entry.hits)
    }

    async fn rate_bucket_clear(&self, bucket_key: &str) -> StoreResult<()> {
        self.lock().rate_buckets.remove(bucket_key);
        Ok(())
    }

    async fn ip_ban_remaining(&self, ip: IpAddr, now: DateTime<Utc>) -> StoreResult<Option<u64>> {
        let g = self.lock();
        Ok(g.ip_bans
            .get(&ip)
            .filter(|b| b.banned_until > now)
            .map(|b| (b.banned_until - now).num_seconds().max(1) as u64))
    }

    async fn ban_ip(
        &self,
        ip: IpAddr,
        reason: &str,
        expires_at: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> StoreResult<()> {
        self.lock().ip_bans.insert(
            ip,
            IpBan {
                reason: reason.to_string(),
                banned_until: expires_at,
            },
        );
        Ok(())
    }

    async fn is_email_domain_blocked(&self, domain: &str) -> StoreResult<bool> {
        Ok(self
            .lock()
            .blocked_email_domains
            .contains(&domain.to_ascii_lowercase()))
    }

    async fn add_blocked_email_domain(&self, domain: &str, _now: DateTime<Utc>) -> StoreResult<()> {
        self.lock()
            .blocked_email_domains
            .insert(domain.to_ascii_lowercase());
        Ok(())
    }

    // --- teams & speech quota ---

    async fn create_team(
        &self,
        slug: &str,
        name: &str,
        speech_daily_minutes: i32,
        speech_monthly_minutes: i32,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<Team>> {
        let mut g = self.lock();
        if g.teams.values().any(|t| t.slug == slug) {
            return Ok(None);
        }
        let team = Team {
            id: Uuid::new_v4(),
            slug: slug.to_string(),
            name: name.to_string(),
            speech_daily_minutes,
            speech_monthly_minutes,
            created_at: now,
            archived_at: None,
        };
        g.teams.insert(team.id, team.clone());
        Ok(Some(team))
    }

    async fn get_team(&self, team_id: Uuid) -> StoreResult<Option<Team>> {
        Ok(self.lock().teams.get(&team_id).cloned())
    }

    async fn get_team_by_slug(&self, slug: &str) -> StoreResult<Option<Team>> {
        Ok(self.lock().teams.values().find(|t| t.slug == slug).cloned())
    }

    async fn list_teams(&self) -> StoreResult<Vec<Team>> {
        let mut v: Vec<Team> = self.lock().teams.values().cloned().collect();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.slug.cmp(&b.slug)));
        Ok(v)
    }

    async fn create_team_join_code(
        &self,
        team_id: Uuid,
        code_prefix: &str,
        code_hash: &[u8],
        max_uses: Option<i32>,
        note: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> StoreResult<TeamJoinCode> {
        let rec = TeamJoinCode {
            id: Uuid::new_v4(),
            team_id,
            code_prefix: code_prefix.to_string(),
            max_uses,
            uses_count: 0,
            note: note.map(|s| s.to_string()),
            expires_at,
            revoked_at: None,
            created_at: now,
        };
        self.lock()
            .team_join_codes
            .push((code_hash.to_vec(), rec.clone()));
        Ok(rec)
    }

    async fn list_team_join_codes(&self, team_id: Uuid) -> StoreResult<Vec<TeamJoinCode>> {
        let mut v: Vec<TeamJoinCode> = self
            .lock()
            .team_join_codes
            .iter()
            .filter(|(_, c)| c.team_id == team_id)
            .map(|(_, c)| c.clone())
            .collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(v)
    }

    async fn revoke_team_join_code(
        &self,
        team_id: Uuid,
        code_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let mut g = self.lock();
        match g
            .team_join_codes
            .iter_mut()
            .find(|(_, c)| c.team_id == team_id && c.id == code_id && c.revoked_at.is_none())
        {
            Some((_, c)) => {
                c.revoked_at = Some(now);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn revoke_all_team_join_codes(
        &self,
        team_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<u64> {
        let mut g = self.lock();
        let mut n = 0u64;
        for (_, c) in &mut g.team_join_codes {
            if c.team_id == team_id && c.revoked_at.is_none() {
                c.revoked_at = Some(now);
                n += 1;
            }
        }
        Ok(n)
    }

    async fn join_team_by_code(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        now: DateTime<Utc>,
    ) -> StoreResult<JoinTeamOutcome> {
        let mut g = self.lock();
        let idx = g
            .team_join_codes
            .iter()
            .position(|(h, _)| crate::crypto::ct_eq(h, code_hash));
        let Some(idx) = idx else {
            return Ok(JoinTeamOutcome::InvalidCode);
        };
        let (code_id, team_id, active) = {
            let (_, c) = &g.team_join_codes[idx];
            (c.id, c.team_id, c.is_active(now))
        };
        let Some(team) = g
            .teams
            .get(&team_id)
            .filter(|t| t.archived_at.is_none())
            .cloned()
        else {
            return Ok(JoinTeamOutcome::InvalidCode);
        };
        if !active {
            return Ok(JoinTeamOutcome::InvalidCode);
        }
        if g.team_memberships.contains_key(&(team_id, user_id)) {
            return Ok(JoinTeamOutcome::AlreadyMember);
        }
        g.team_join_codes[idx].1.uses_count += 1;
        g.team_memberships.insert(
            (team_id, user_id),
            TeamMemberRecord {
                team_id,
                user_id,
                role: TeamRole::Member,
                joined_via_code_id: Some(code_id),
                joined_at: now,
            },
        );
        g.team_membership_grants
            .insert((team_id, user_id), Uuid::new_v4());
        Ok(JoinTeamOutcome::Joined(TeamMembershipSummary {
            icon: Default::default(),
            id: team.id,
            slug: team.slug,
            name: team.name,
            role: TeamRole::Member,
            joined_at: now,
        }))
    }

    async fn leave_team(&self, user_id: Uuid, team_id: Uuid) -> StoreResult<LeaveTeamOutcome> {
        let mut g = self.lock();
        let Some(rec) = g.team_memberships.get(&(team_id, user_id)).cloned() else {
            return Ok(LeaveTeamOutcome::NotMember);
        };
        if rec.role == TeamRole::Owner {
            let other_owners = g
                .team_memberships
                .values()
                .filter(|m| {
                    m.team_id == team_id && m.user_id != user_id && m.role == TeamRole::Owner
                })
                .count();
            if other_owners == 0 {
                return Ok(LeaveTeamOutcome::SoleOwner);
            }
        }
        g.team_memberships.remove(&(team_id, user_id));
        if let Some(grant_id) = g.team_membership_grants.remove(&(team_id, user_id)) {
            g.freeze_bundles_for_grant(grant_id, Some(user_id), "member_left", Utc::now());
        }
        Ok(LeaveTeamOutcome::Left)
    }

    async fn list_user_teams(&self, user_id: Uuid) -> StoreResult<Vec<TeamMembershipSummary>> {
        let g = self.lock();
        let mut out: Vec<TeamMembershipSummary> = g
            .team_memberships
            .values()
            .filter(|m| m.user_id == user_id)
            .filter_map(|m| {
                let team = g.teams.get(&m.team_id)?;
                if team.archived_at.is_some() {
                    return None;
                }
                Some(TeamMembershipSummary {
                    icon: Default::default(),
                    id: team.id,
                    slug: team.slug.clone(),
                    name: team.name.clone(),
                    role: m.role,
                    joined_at: m.joined_at,
                })
            })
            .collect();
        out.sort_by(|a, b| a.joined_at.cmp(&b.joined_at).then(a.slug.cmp(&b.slug)));
        Ok(out)
    }

    async fn list_team_members(&self, team_id: Uuid) -> StoreResult<Vec<TeamMemberRecord>> {
        let mut out: Vec<TeamMemberRecord> = self
            .lock()
            .team_memberships
            .values()
            .filter(|m| m.team_id == team_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.joined_at
                .cmp(&b.joined_at)
                .then(a.user_id.cmp(&b.user_id))
        });
        Ok(out)
    }

    async fn add_team_member(
        &self,
        team_id: Uuid,
        user_id: Uuid,
        role: TeamRole,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let mut g = self.lock();
        if !g.teams.contains_key(&team_id) || !g.users.contains_key(&user_id) {
            return Ok(false);
        }
        g.team_memberships
            .entry((team_id, user_id))
            .and_modify(|m| m.role = role)
            .or_insert(TeamMemberRecord {
                team_id,
                user_id,
                role,
                joined_via_code_id: None,
                joined_at: now,
            });
        g.team_membership_grants
            .entry((team_id, user_id))
            .or_insert_with(Uuid::new_v4);
        Ok(true)
    }

    async fn remove_team_member(&self, team_id: Uuid, user_id: Uuid) -> StoreResult<bool> {
        let mut g = self.lock();
        let removed = g.team_memberships.remove(&(team_id, user_id)).is_some();
        if let Some(grant_id) = g.team_membership_grants.remove(&(team_id, user_id)) {
            g.freeze_bundles_for_grant(grant_id, None, "member_removed", Utc::now());
        }
        Ok(removed)
    }

    async fn is_team_member(&self, user_id: Uuid, team_id: Uuid) -> StoreResult<bool> {
        let g = self.lock();
        Ok(g.teams
            .get(&team_id)
            .is_some_and(|t| t.archived_at.is_none())
            && g.team_memberships.contains_key(&(team_id, user_id)))
    }

    async fn effective_speech_limits(&self, user_id: Uuid) -> StoreResult<Limits> {
        let g = self.lock();
        let (ov_day, ov_month) = g
            .user_speech_override
            .get(&user_id)
            .copied()
            .unwrap_or((None, None));
        let mut team_day = 0i32;
        let mut team_month = 0i32;
        for m in g.team_memberships.values().filter(|m| m.user_id == user_id) {
            if let Some(t) = g.teams.get(&m.team_id).filter(|t| t.archived_at.is_none()) {
                team_day = team_day.max(t.speech_daily_minutes);
                team_month = team_month.max(t.speech_monthly_minutes);
            }
        }
        let daily_min = ov_day.unwrap_or(team_day).max(0);
        let monthly_min = ov_month.unwrap_or(team_month).max(0);
        Ok(Limits {
            daily_ms: i64::from(daily_min) * 60_000,
            monthly_ms: i64::from(monthly_min) * 60_000,
        })
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        let mut g = self.lock();
        let before = g.email_codes.len()
            + g.sessions.len()
            + g.auth_challenges.len()
            + g.rate_buckets.len()
            + g.ip_bans.len()
            + g.tombstones.len()
            + g.team_bundle_pop_nonces.len()
            + g.team_bundle_idempotency.len()
            + g.desktop_update_pop_nonces.len();
        g.email_codes.retain(|_, c| c.expires_at >= now);
        let cutoff = now - chrono::Duration::days(7);
        g.sessions.retain(|_, s| s.refresh_expires_at >= cutoff);
        g.auth_challenges.retain(|_, c| c.expires_at >= now);
        g.rate_buckets.retain(|_, b| b.expires_at >= now);
        g.ip_bans.retain(|_, b| b.banned_until >= now);
        g.tombstones.retain(|_, t| t.expires_at >= now);
        g.team_bundle_pop_nonces.retain(|_, exp| *exp >= now);
        g.team_bundle_idempotency
            .retain(|_, row| row.expires_at >= now);
        g.desktop_update_pop_nonces.retain(|_, exp| *exp >= now);
        let after = g.email_codes.len()
            + g.sessions.len()
            + g.auth_challenges.len()
            + g.rate_buckets.len()
            + g.ip_bans.len()
            + g.tombstones.len()
            + g.team_bundle_pop_nonces.len()
            + g.team_bundle_idempotency.len()
            + g.desktop_update_pop_nonces.len();
        Ok((before - after) as u64)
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

    async fn create_publisher_token_scoped(
        &self,
        token_hash: &[u8],
        note: &str,
        allowed_team_id: Option<Uuid>,
        allow_public: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<PublisherToken> {
        let t = PublisherToken {
            id: Uuid::new_v4(),
            note: note.to_string(),
            allowed_team_id,
            allow_public,
            created_at: now,
            revoked_at: None,
        };
        self.lock()
            .publisher_tokens
            .push((token_hash.to_vec(), t.clone()));
        Ok(t)
    }

    async fn find_active_publisher_token(
        &self,
        token_hash: &[u8],
    ) -> StoreResult<Option<PublisherToken>> {
        Ok(self
            .lock()
            .publisher_tokens
            .iter()
            .find(|(h, t)| h == token_hash && t.revoked_at.is_none())
            .map(|(_, t)| t.clone()))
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
        if let Some(existing_skill) = g.skills.get(&v.name) {
            if existing_skill.visibility != v.visibility || existing_skill.team_id != v.team_id {
                return Ok(PublishOutcome::OwnershipConflict);
            }
        }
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
                display_name: None,
                description: String::new(),
                icon_url: None,
                policy: Policy::Optional,
                visibility: v.visibility,
                team_id: v.team_id,
                created_at: now,
            });
        skill.description = v.description;
        if let Some(display_name) = v.display_name {
            skill.display_name = Some(display_name);
        }
        if let Some(icon_url) = v.icon_url {
            skill.icon_url = Some(icon_url);
        }
        Ok(PublishOutcome::Created)
    }

    async fn list_skills(&self) -> StoreResult<Vec<SkillRecord>> {
        Ok(self.lock().skills.values().cloned().collect())
    }

    async fn list_skills_for_user(&self, user_id: Uuid) -> StoreResult<Vec<SkillRecord>> {
        let g = self.lock();
        Ok(g.skills
            .values()
            .filter(|s| g.user_visible_skill(user_id, s))
            .cloned()
            .collect())
    }

    async fn get_skill(&self, name: &str) -> StoreResult<Option<SkillRecord>> {
        Ok(self.lock().skills.get(name).cloned())
    }

    async fn get_skill_for_user(
        &self,
        user_id: Uuid,
        name: &str,
    ) -> StoreResult<Option<SkillRecord>> {
        let g = self.lock();
        Ok(g.skills
            .get(name)
            .filter(|s| g.user_visible_skill(user_id, s))
            .cloned())
    }

    async fn resolve_team_id_by_slug(&self, slug: &str) -> StoreResult<Option<Uuid>> {
        Ok(self
            .lock()
            .teams
            .values()
            .find(|t| t.slug == slug && t.archived_at.is_none())
            .map(|t| t.id))
    }

    async fn resolve_team_ref(&self, team_id: Uuid) -> StoreResult<Option<TeamRef>> {
        Ok(self.lock().teams.get(&team_id).map(TeamRef::from))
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

    async fn set_skill_visibility(
        &self,
        name: &str,
        visibility: Visibility,
        team_id: Option<Uuid>,
    ) -> StoreResult<bool> {
        match self.lock().skills.get_mut(name) {
            Some(s) => {
                s.visibility = visibility;
                s.team_id = team_id;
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

#[async_trait]
impl QuotaStore for MemoryStore {
    async fn has_upload_intent(&self, user: Uuid, key: Uuid) -> StoreResult<bool> {
        Ok(self.lock().speech_usage.contains_key(&(user, key)))
    }

    async fn admit_job_guarded(
        &self,
        r: &Reservation,
        limits: Limits,
        global_limits: Option<Limits>,
        max_active_jobs: Option<u32>,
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
        if let Some(cap) = max_active_jobs {
            if db.active_jobs_for(r.user) >= cap {
                return Ok(Admission::TooManyActiveJobs);
            }
        }
        if !limits.permits(db.usage(r.user, r.day, true)?, r.estimated_ms)? {
            return Ok(Admission::Exceeded);
        }
        if let Some(gl) = global_limits {
            if !gl.permits(db.global_usage(r.day, true)?, r.estimated_ms)? {
                return Ok(Admission::GlobalExceeded);
            }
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
                Checkpoint {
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

    async fn job_checkpoint(&self, user: Uuid, job: Uuid) -> StoreResult<Option<Checkpoint>> {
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
                    Checkpoint {
                        revision: next_revision,
                        payload: bytes.to_vec(),
                    },
                );
            }
            None => {
                db.jobs.remove(&key);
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

    async fn global_admission_usage(&self, day: NaiveDate) -> StoreResult<Usage> {
        self.lock().global_usage(day, true)
    }

    async fn active_job_count(&self, user: Uuid) -> StoreResult<u32> {
        Ok(self.lock().active_jobs_for(user))
    }
}

#[async_trait]
impl LlmStore for MemoryStore {
    async fn llm_route(&self, team: Uuid, id: &str) -> StoreResult<Option<super::gateway::Route>> {
        let mut routes = self.llm_routes(team, id).await?;
        if routes.is_empty() {
            Ok(None)
        } else {
            Ok(Some(routes.remove(0)))
        }
    }
    async fn llm_routes(&self, team: Uuid, id: &str) -> StoreResult<Vec<super::gateway::Route>> {
        let g = self.lock();
        let Some(m) = g
            .llm_models
            .iter()
            .find(|m| m.enabled && m.team_id == team && m.model_id == id)
        else {
            return Ok(Vec::new());
        };
        let Some(u) = g.llm_upstreams.iter().find(|u| {
            u.enabled
                && u.team_id == team
                && u.id == m.upstream_id
                && u.vendor == m.vendor
                && u.vendor != "zenmux"
        }) else {
            return Ok(Vec::new());
        };
        Ok(vec![super::gateway::Route {
            model: m.clone(),
            upstream: u.clone(),
            target: m.model_id.clone(),
            group: "domestic_default".into(),
            cost: m.prices,
            currency: "CNY".into(),
            cost_version: 0,
            billing_version: 0,
        }])
    }
    async fn llm_reserve(
        &self,
        r: &super::gateway::Admission<'_>,
    ) -> StoreResult<Result<super::gateway::Hold, &'static str>> {
        let mut g = self.lock();
        let team = r.route.model.team_id;
        let mut tight = (i64::MAX, "org");
        for (s, from, cap) in r.limits() {
            let mut left = cap;
            for (t, u, d, a) in g
                .llm_usage
                .iter()
                .map(|((t, u, d, _), v)| (*t, *u, *d, v.cost_micro_cny))
                .chain(g.holds.values().copied())
            {
                if team == t && d >= from && d <= r.day && (s == "org" || u == r.user) {
                    left = left.saturating_sub(a);
                }
            }
            if left < tight.0 {
                tight = (left, s);
            }
        }
        let result = r.fit(tight.0, tight.1);
        if let Ok(h) = &result {
            g.holds.insert(h.id, (team, r.user, r.day, h.amount));
        }
        Ok(result)
    }

    async fn llm_put_upstream(&self, upstream: &NewLlmUpstream<'_>) -> StoreResult<Uuid> {
        let mut g = self.lock();
        let id = g
            .llm_upstreams
            .iter()
            .find(|u| {
                u.team_id == upstream.team_id
                    && u.vendor == upstream.vendor
                    && u.protocol == upstream.protocol
            })
            .map(|u| u.id)
            .unwrap_or_else(Uuid::new_v4);
        g.llm_upstreams.retain(|u| u.id != id);
        g.llm_upstreams.push(LlmUpstreamRow {
            id,
            team_id: upstream.team_id,
            vendor: upstream.vendor.to_string(),
            protocol: upstream.protocol.to_string(),
            base_url: upstream.base_url.to_string(),
            key_version: upstream.key_version,
            key_nonce: upstream.key_nonce.to_vec(),
            encrypted_api_key: upstream.encrypted_api_key.to_vec(),
            key_hint: upstream.key_hint.to_string(),
            enabled: true,
        });
        Ok(id)
    }

    async fn llm_get_upstream(
        &self,
        team_id: Uuid,
        vendor: &str,
        protocol: &str,
    ) -> StoreResult<Option<LlmUpstreamRow>> {
        Ok(self
            .lock()
            .llm_upstreams
            .iter()
            .find(|u| u.team_id == team_id && u.vendor == vendor && u.protocol == protocol)
            .cloned())
    }

    async fn llm_list_upstreams(&self, team_id: Uuid) -> StoreResult<Vec<LlmUpstreamRow>> {
        let mut rows: Vec<LlmUpstreamRow> = self
            .lock()
            .llm_upstreams
            .iter()
            .filter(|u| u.team_id == team_id)
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.vendor.cmp(&b.vendor).then(a.protocol.cmp(&b.protocol)));
        Ok(rows)
    }

    async fn llm_put_model(&self, model: &NewLlmModel<'_>) -> StoreResult<()> {
        let mut g = self.lock();
        let upstream = g
            .llm_upstreams
            .iter()
            .find(|u| u.id == model.upstream_id && u.team_id == model.team_id)
            .ok_or_else(|| anyhow::anyhow!("unknown upstream for team"))?;
        let row = LlmModelRow {
            team_id: model.team_id,
            model_id: model.model_id.to_string(),
            upstream_id: model.upstream_id,
            display_name: model.display_name.to_string(),
            vendor: model.vendor.to_string(),
            protocol: upstream.protocol.clone(),
            base_url: upstream.base_url.clone(),
            context_window: model.context_window,
            max_output_tokens: model.max_output_tokens,
            supports_vision: model.supports_vision,
            supports_thinking: model.supports_thinking,
            is_default: model.is_default,
            sort_order: model.sort_order,
            prices: model.prices,
            enabled: model.enabled,
            priority_rank: 0,
            hide_reasoning_effort: None,
            allowed_reasoning_efforts: None,
            default_reasoning_effort: None,
        };
        g.llm_models
            .retain(|m| !(m.team_id == model.team_id && m.model_id == model.model_id));
        if row.is_default && row.enabled {
            for m in g.llm_models.iter_mut().filter(|m| m.team_id == row.team_id) {
                m.is_default = false;
            }
        }
        g.llm_models.push(row);
        Ok(())
    }

    async fn llm_list_models(&self, team_id: Uuid) -> StoreResult<Vec<LlmModelRow>> {
        let mut rows: Vec<LlmModelRow> = self
            .lock()
            .llm_models
            .iter()
            .filter(|m| m.team_id == team_id)
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            a.sort_order
                .cmp(&b.sort_order)
                .then(a.model_id.cmp(&b.model_id))
        });
        Ok(rows)
    }

    async fn llm_get_model(
        &self,
        team_id: Uuid,
        model_id: &str,
    ) -> StoreResult<Option<LlmModelRow>> {
        let g = self.lock();
        Ok(g.llm_models
            .iter()
            .find(|m| m.team_id == team_id && m.model_id == model_id && m.enabled)
            .filter(|m| {
                g.llm_upstreams
                    .iter()
                    .any(|u| u.id == m.upstream_id && u.enabled)
            })
            .cloned())
    }

    async fn llm_put_policy(
        &self,
        team_id: Uuid,
        policy: &LlmPolicy,
        _now: DateTime<Utc>,
    ) -> StoreResult<()> {
        policy.validate()?;
        self.lock().llm_policies.insert(team_id, policy.clone());
        Ok(())
    }

    async fn llm_get_policy(&self, team_id: Uuid) -> StoreResult<LlmPolicy> {
        Ok(self
            .lock()
            .llm_policies
            .get(&team_id)
            .cloned()
            .unwrap_or_default())
    }

    async fn llm_member_org(&self, user_id: Uuid, slug: &str) -> StoreResult<Option<LlmOrgRef>> {
        let g = self.lock();
        let Some(team) = g
            .teams
            .values()
            .find(|t| t.slug == slug && t.archived_at.is_none())
        else {
            return Ok(None);
        };
        let Some(membership) = g.team_memberships.get(&(team.id, user_id)) else {
            return Ok(None);
        };
        Ok(Some(LlmOrgRef {
            icon: Default::default(),
            team_id: team.id,
            slug: team.slug.clone(),
            name: team.name.clone(),
            joined_at: membership.joined_at,
        }))
    }

    async fn llm_user_catalog(&self, user_id: Uuid) -> StoreResult<Vec<LlmOrgCatalog>> {
        let g = self.lock();
        let mut memberships: Vec<&TeamMemberRecord> = g
            .team_memberships
            .values()
            .filter(|m| m.user_id == user_id)
            .collect();
        memberships.sort_by(|a, b| a.joined_at.cmp(&b.joined_at));
        let mut out = Vec::new();
        for m in memberships {
            let Some(team) = g.teams.get(&m.team_id).filter(|t| t.archived_at.is_none()) else {
                continue;
            };
            let models: Vec<LlmModelRow> = g
                .llm_models
                .iter()
                .filter(|model| {
                    model.team_id == team.id
                        && model.enabled
                        && g.llm_upstreams.iter().any(|u| {
                            u.id == model.upstream_id
                                && u.enabled
                                && u.team_id == team.id
                                && u.vendor == model.vendor
                                && u.vendor != "zenmux"
                        })
                })
                .cloned()
                .collect();
            if models.is_empty() {
                continue;
            }
            out.push(LlmOrgCatalog {
                org: LlmOrgRef {
                    icon: Default::default(),
                    team_id: team.id,
                    slug: team.slug.clone(),
                    name: team.name.clone(),
                    joined_at: m.joined_at,
                },
                models,
            });
        }
        Ok(out)
    }

    async fn llm_usage_totals(
        &self,
        team_id: Uuid,
        user_id: Option<Uuid>,
        from: NaiveDate,
        to: NaiveDate,
    ) -> StoreResult<LlmUsageTotals> {
        let g = self.lock();
        let mut total = LlmUsageTotals::default();
        for ((t, u, day, _), usage) in &g.llm_usage {
            if *t != team_id || *day < from || *day > to {
                continue;
            }
            if user_id.is_some_and(|want| want != *u) {
                continue;
            }
            total.request_count += usage.request_count;
            total.input_tokens += usage.input_tokens;
            total.cache_read_tokens += usage.cache_read_tokens;
            total.cache_write_tokens += usage.cache_write_tokens;
            total.output_tokens += usage.output_tokens;
            total.cost_micro_cny += usage.cost_micro_cny;
        }
        Ok(total)
    }

    async fn llm_usage_breakdown(
        &self,
        team_id: Uuid,
        day: NaiveDate,
    ) -> StoreResult<Vec<LlmUsageBreakdownRow>> {
        let g = self.lock();
        let mut rows: Vec<LlmUsageBreakdownRow> = g
            .llm_usage
            .iter()
            .filter(|((t, _, d, _), _)| *t == team_id && *d == day)
            .map(|((_, user_id, _, model_id), usage)| LlmUsageBreakdownRow {
                user_id: *user_id,
                model_id: model_id.clone(),
                totals: *usage,
            })
            .collect();
        rows.sort_by(|a, b| {
            b.totals
                .cost_micro_cny
                .cmp(&a.totals.cost_micro_cny)
                .then(a.user_id.cmp(&b.user_id))
                .then(a.model_id.cmp(&b.model_id))
        });
        Ok(rows)
    }

    async fn llm_record_usage(&self, record: &LlmUsageRecord) -> StoreResult<()> {
        let mut g = self.lock();
        if let Some(id) = record.intent_id {
            g.holds.remove(&id);
        }
        let entry = g
            .llm_usage
            .entry((
                record.team_id,
                record.user_id,
                record.usage_day,
                record.model_id.clone(),
            ))
            .or_default();
        entry.request_count += 1;
        entry.input_tokens += record.totals.input_tokens;
        entry.cache_read_tokens += record.totals.cache_read_tokens;
        entry.cache_write_tokens += record.totals.cache_write_tokens;
        entry.output_tokens += record.totals.output_tokens;
        entry.cost_micro_cny += record.totals.cost_micro_cny;
        g.llm_events.push(record.clone());
        Ok(())
    }

    async fn llm_device_pubkey(
        &self,
        user_id: Uuid,
        device_id: Uuid,
    ) -> StoreResult<Option<Vec<u8>>> {
        Ok(self
            .lock()
            .devices
            .get(&device_id)
            .filter(|d| d.user_id == user_id && d.revoked_at.is_none())
            .and_then(|d| d.device_pubkey.clone()))
    }
}

#[async_trait]
impl TeamBundleStore for MemoryStore {
    async fn consume_team_bundle_pop_nonce(
        &self,
        device_id: Uuid,
        nonce: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let mut g = self.lock();
        let key = (device_id, nonce.to_string());
        if let Some(existing_exp) = g.team_bundle_pop_nonces.get(&key) {
            if *existing_exp > now {
                return Ok(false);
            }
        }
        g.team_bundle_pop_nonces.insert(key, expires_at);
        Ok(true)
    }

    async fn resolve_team_membership_by_slug(
        &self,
        slug: &str,
        user_id: Uuid,
    ) -> StoreResult<Option<TeamMemberContext>> {
        let g = self.lock();
        let Some(team) = g
            .teams
            .values()
            .find(|t| t.slug == slug && t.archived_at.is_none())
        else {
            return Ok(None);
        };
        let Some(member) = g.team_memberships.get(&(team.id, user_id)) else {
            return Ok(None);
        };
        let Some(grant_id) = g.team_membership_grants.get(&(team.id, user_id)).copied() else {
            return Ok(None);
        };
        Ok(Some(TeamMemberContext {
            team_id: team.id,
            team_slug: team.slug.clone(),
            user_id,
            role: member.role,
            grant_id,
        }))
    }

    async fn list_team_bundles(
        &self,
        team_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> StoreResult<(Vec<TeamBundleSummary>, i64)> {
        let g = self.lock();
        let mut rows: Vec<&TeamBundleRow> = g
            .team_bundles
            .values()
            .filter(|b| b.team_id == team_id && b.status != BundleStatus::Deleted)
            .collect();
        rows.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then(a.id.cmp(&b.id)));
        let total = rows.len() as i64;
        let start = offset.max(0) as usize;
        let count = limit.max(0) as usize;
        let items = rows
            .into_iter()
            .skip(start)
            .take(count)
            .map(|b| TeamBundleSummary {
                id: b.id,
                slug: b.slug.clone(),
                title: b.title.clone(),
                description: b.description.clone(),
                icon_key: b.icon_key.clone(),
                owner_user_id: b.owner_user_id,
                owner_name: g.display_names.get(&b.owner_user_id).cloned(),
                status: b.status,
                current_version: b.current_version,
                revision: b.revision,
                updated_at: b.updated_at,
            })
            .collect();
        Ok((items, total))
    }

    async fn get_team_bundle_detail(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
    ) -> StoreResult<Option<TeamBundleDetail>> {
        let g = self.lock();
        let Some(b) = g.team_bundles.get(&bundle_id) else {
            return Ok(None);
        };
        if b.team_id != team_id || b.status == BundleStatus::Deleted {
            return Ok(None);
        }
        let Some(v) = g.team_bundle_versions.get(&(b.id, b.current_version)) else {
            return Ok(None);
        };
        Ok(Some(TeamBundleDetail {
            summary: TeamBundleSummary {
                id: b.id,
                slug: b.slug.clone(),
                title: b.title.clone(),
                description: b.description.clone(),
                icon_key: b.icon_key.clone(),
                owner_user_id: b.owner_user_id,
                owner_name: g.display_names.get(&b.owner_user_id).cloned(),
                status: b.status,
                current_version: b.current_version,
                revision: b.revision,
                updated_at: b.updated_at,
            },
            owner_grant_id: b.owner_grant_id,
            created_at: b.created_at,
            manifest_json: v.manifest_json.clone(),
            manifest_sha256: v.manifest_sha256.clone(),
            archive_sha256: v.archive_sha256.clone(),
            archive_size: v.archive_bytes.len() as i64,
            unpacked_size: v.unpacked_size,
            file_count: v.file_count,
            current_version_yanked: v.yanked_at.is_some(),
        }))
    }

    async fn get_team_bundle_archive(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
    ) -> StoreResult<Option<TeamBundleArchive>> {
        let g = self.lock();
        let Some(b) = g.team_bundles.get(&bundle_id) else {
            return Ok(None);
        };
        if b.team_id != team_id {
            return Ok(None);
        }
        let Some(v) = g.team_bundle_versions.get(&(bundle_id, version)) else {
            return Ok(None);
        };
        Ok(Some(TeamBundleArchive {
            bundle_id: b.id,
            version: v.version,
            archive_bytes: v.archive_bytes.clone(),
            manifest_sha256: v.manifest_sha256.clone(),
            archive_sha256: v.archive_sha256.clone(),
            yanked: v.yanked_at.is_some(),
            bundle_status: b.status,
        }))
    }

    async fn create_team_bundle(&self, input: NewTeamBundle) -> StoreResult<CreateBundleOutcome> {
        let mut g = self.lock();
        let idem_key = (
            input.team_id,
            input.owner_user_id,
            "create_bundle".to_string(),
            input.idempotency_key.clone(),
        );
        if let Some(prev) = g.team_bundle_idempotency.get(&idem_key) {
            if prev.expires_at > input.now {
                if prev.request_sha256 == input.idempotency_request_sha256 {
                    return Ok(CreateBundleOutcome::IdempotencyReplay {
                        status_code: prev.status_code,
                        response_json: prev.response_json.clone(),
                    });
                }
                return Ok(CreateBundleOutcome::IdempotencyConflict);
            }
        }

        let slug_taken = g.team_bundles.values().any(|b| {
            b.team_id == input.team_id && b.slug == input.slug && b.status != BundleStatus::Deleted
        });
        if slug_taken {
            return Ok(CreateBundleOutcome::SlugConflict);
        }

        let bundle_id = Uuid::new_v4();
        g.team_bundles.insert(
            bundle_id,
            TeamBundleRow {
                id: bundle_id,
                team_id: input.team_id,
                slug: input.slug.clone(),
                title: input.title.clone(),
                description: input.description,
                icon_key: input.icon_key,
                owner_user_id: input.owner_user_id,
                owner_grant_id: input.owner_grant_id,
                status: BundleStatus::Active,
                current_version: 1,
                revision: 1,
                created_at: input.now,
                updated_at: input.now,
            },
        );
        g.team_bundle_versions.insert(
            (bundle_id, 1),
            TeamBundleVersionRow {
                version: 1,
                manifest_json: input.manifest_json,
                manifest_sha256: input.manifest_sha256.clone(),
                archive_sha256: input.archive_sha256.clone(),
                archive_bytes: input.archive_bytes,
                unpacked_size: input.unpacked_size,
                file_count: input.file_count,
                yanked_at: None,
            },
        );
        g.team_bundle_events.push(TeamBundleEventRecord {
            team_id: input.team_id,
            bundle_id,
            actor_user_id: Some(input.owner_user_id),
            actor_grant_id: Some(input.owner_grant_id),
            action: BundleEventAction::Publish,
            version: Some(1),
            reason: None,
            created_at: input.now,
        });

        let created = CreatedTeamBundle {
            bundle_id,
            slug: input.slug,
            title: input.title,
            version: 1,
            revision: 1,
            manifest_sha256: input.manifest_sha256,
            archive_sha256: input.archive_sha256,
        };
        let response_json = serde_json::json!({
            "bundleId": created.bundle_id,
            "slug": created.slug,
            "title": created.title,
            "version": created.version,
            "revision": created.revision,
            "manifestSha256": created.manifest_sha256,
            "archiveSha256": created.archive_sha256,
        });
        g.team_bundle_idempotency.insert(
            idem_key,
            TeamBundleIdempotencyRow {
                request_sha256: input.idempotency_request_sha256,
                status_code: 201,
                response_json,
                expires_at: input.idempotency_expires_at,
            },
        );
        Ok(CreateBundleOutcome::Created(created))
    }

    async fn publish_team_bundle_version(
        &self,
        input: NewTeamBundleVersion,
    ) -> StoreResult<PublishVersionOutcome> {
        let mut g = self.lock();
        let op = format!("publish_version:{}", input.bundle_id);
        let idem_key = (
            input.team_id,
            input.actor_user_id,
            op,
            input.idempotency_key.clone(),
        );
        if let Some(prev) = g.team_bundle_idempotency.get(&idem_key) {
            if prev.expires_at > input.now {
                if prev.request_sha256 == input.idempotency_request_sha256 {
                    return Ok(PublishVersionOutcome::IdempotencyReplay {
                        status_code: prev.status_code,
                        response_json: prev.response_json.clone(),
                    });
                }
                return Ok(PublishVersionOutcome::IdempotencyConflict);
            }
        }

        let Some(bundle) = g.team_bundles.get_mut(&input.bundle_id) else {
            return Ok(PublishVersionOutcome::NotFound);
        };
        if bundle.team_id != input.team_id || bundle.status == BundleStatus::Deleted {
            return Ok(PublishVersionOutcome::NotFound);
        }
        if bundle.status != BundleStatus::Active
            || bundle.owner_user_id != input.actor_user_id
            || bundle.owner_grant_id != input.actor_grant_id
        {
            return Ok(PublishVersionOutcome::Forbidden);
        }
        if bundle.revision != input.expected_revision {
            return Ok(PublishVersionOutcome::RevisionMismatch);
        }

        let next_version = bundle.current_version + 1;
        let next_revision = bundle.revision + 1;
        bundle.title = input.title;
        bundle.description = input.description;
        bundle.icon_key = input.icon_key;
        bundle.current_version = next_version;
        bundle.revision = next_revision;
        bundle.updated_at = input.now;

        g.team_bundle_versions.insert(
            (input.bundle_id, next_version),
            TeamBundleVersionRow {
                version: next_version,
                manifest_json: input.manifest_json,
                manifest_sha256: input.manifest_sha256.clone(),
                archive_sha256: input.archive_sha256.clone(),
                archive_bytes: input.archive_bytes,
                unpacked_size: input.unpacked_size,
                file_count: input.file_count,
                yanked_at: None,
            },
        );
        g.team_bundle_events.push(TeamBundleEventRecord {
            team_id: input.team_id,
            bundle_id: input.bundle_id,
            actor_user_id: Some(input.actor_user_id),
            actor_grant_id: Some(input.actor_grant_id),
            action: BundleEventAction::PublishVersion,
            version: Some(next_version),
            reason: None,
            created_at: input.now,
        });

        let created = CreatedTeamBundleVersion {
            bundle_id: input.bundle_id,
            version: next_version,
            revision: next_revision,
            manifest_sha256: input.manifest_sha256,
            archive_sha256: input.archive_sha256,
        };
        let response_json = serde_json::json!({
            "bundleId": created.bundle_id,
            "version": created.version,
            "revision": created.revision,
            "manifestSha256": created.manifest_sha256,
            "archiveSha256": created.archive_sha256,
        });
        g.team_bundle_idempotency.insert(
            idem_key,
            TeamBundleIdempotencyRow {
                request_sha256: input.idempotency_request_sha256,
                status_code: 201,
                response_json,
                expires_at: input.idempotency_expires_at,
            },
        );
        Ok(PublishVersionOutcome::Published(created))
    }

    async fn yank_team_bundle_version(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        is_admin: bool,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<YankVersionOutcome> {
        let mut g = self.lock();
        let Some(bundle) = g.team_bundles.get(&bundle_id) else {
            return Ok(YankVersionOutcome::NotFound);
        };
        if bundle.team_id != team_id || bundle.status == BundleStatus::Deleted {
            return Ok(YankVersionOutcome::NotFound);
        }
        let is_owner = bundle.status == BundleStatus::Active
            && bundle.owner_user_id == actor_user_id
            && bundle.owner_grant_id == actor_grant_id;
        if !is_admin && !is_owner {
            return Ok(YankVersionOutcome::Forbidden);
        }
        let Some(ver) = g.team_bundle_versions.get_mut(&(bundle_id, version)) else {
            return Ok(YankVersionOutcome::NotFound);
        };
        if ver.yanked_at.is_none() {
            ver.yanked_at = Some(now);
            let bundle = g.team_bundles.get_mut(&bundle_id).expect("checked above");
            bundle.revision += 1;
            bundle.updated_at = now;
            let rev = bundle.revision;
            g.team_bundle_events.push(TeamBundleEventRecord {
                team_id,
                bundle_id,
                actor_user_id: Some(actor_user_id),
                actor_grant_id: Some(actor_grant_id),
                action: BundleEventAction::Yank,
                version: Some(version),
                reason: reason.map(ToOwned::to_owned),
                created_at: now,
            });
            return Ok(YankVersionOutcome::Yanked {
                bundle_id,
                version,
                revision: rev,
            });
        }
        let rev = g
            .team_bundles
            .get(&bundle_id)
            .expect("checked above")
            .revision;
        Ok(YankVersionOutcome::Yanked {
            bundle_id,
            version,
            revision: rev,
        })
    }

    async fn delete_team_bundle(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        is_admin: bool,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<DeleteBundleOutcome> {
        let mut g = self.lock();
        let Some(bundle) = g.team_bundles.get_mut(&bundle_id) else {
            return Ok(DeleteBundleOutcome::NotFound);
        };
        if bundle.team_id != team_id || bundle.status == BundleStatus::Deleted {
            return Ok(DeleteBundleOutcome::NotFound);
        }
        let is_owner = bundle.status == BundleStatus::Active
            && bundle.owner_user_id == actor_user_id
            && bundle.owner_grant_id == actor_grant_id;
        if !is_admin && !is_owner {
            return Ok(DeleteBundleOutcome::Forbidden);
        }
        bundle.status = BundleStatus::Deleted;
        bundle.revision += 1;
        bundle.updated_at = now;
        let rev = bundle.revision;
        let ver = bundle.current_version;
        g.team_bundle_events.push(TeamBundleEventRecord {
            team_id,
            bundle_id,
            actor_user_id: Some(actor_user_id),
            actor_grant_id: Some(actor_grant_id),
            action: BundleEventAction::Delete,
            version: Some(ver),
            reason: reason.map(ToOwned::to_owned),
            created_at: now,
        });
        Ok(DeleteBundleOutcome::Deleted {
            bundle_id,
            revision: rev,
        })
    }

    async fn claim_team_bundle(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<ClaimBundleOutcome> {
        let mut g = self.lock();
        let Some(bundle) = g.team_bundles.get_mut(&bundle_id) else {
            return Ok(ClaimBundleOutcome::NotFound);
        };
        if bundle.team_id != team_id || bundle.status == BundleStatus::Deleted {
            return Ok(ClaimBundleOutcome::NotFound);
        }
        if bundle.status != BundleStatus::Frozen {
            return Ok(ClaimBundleOutcome::NotFrozen);
        }
        bundle.owner_user_id = actor_user_id;
        bundle.owner_grant_id = actor_grant_id;
        bundle.status = BundleStatus::Active;
        bundle.revision += 1;
        bundle.updated_at = now;
        let rev = bundle.revision;
        let ver = bundle.current_version;
        g.team_bundle_events.push(TeamBundleEventRecord {
            team_id,
            bundle_id,
            actor_user_id: Some(actor_user_id),
            actor_grant_id: Some(actor_grant_id),
            action: BundleEventAction::Claim,
            version: Some(ver),
            reason: reason.map(ToOwned::to_owned),
            created_at: now,
        });
        Ok(ClaimBundleOutcome::Claimed {
            bundle_id,
            owner_user_id: actor_user_id,
            revision: rev,
        })
    }

    async fn record_team_bundle_download_event(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        self.lock().team_bundle_events.push(TeamBundleEventRecord {
            team_id,
            bundle_id,
            actor_user_id: Some(actor_user_id),
            actor_grant_id: Some(actor_grant_id),
            action: BundleEventAction::Download,
            version: Some(version),
            reason: None,
            created_at: now,
        });
        Ok(())
    }

    async fn list_team_bundle_events(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
    ) -> StoreResult<Vec<TeamBundleEventRecord>> {
        let g = self.lock();
        Ok(g.team_bundle_events
            .iter()
            .filter(|e| e.team_id == team_id && e.bundle_id == bundle_id)
            .cloned()
            .collect())
    }
}

#[async_trait]
impl DesktopUpdateStore for MemoryStore {
    async fn consume_desktop_update_pop_nonce(
        &self,
        device_id: Uuid,
        nonce: &str,
        expires_at: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let mut g = self.lock();
        let key = (device_id, nonce.to_string());
        if g.desktop_update_pop_nonces.contains_key(&key) {
            return Ok(false);
        }
        g.desktop_update_pop_nonces.insert(key, expires_at);
        Ok(true)
    }

    async fn insert_beta_release(
        &self,
        release: BetaRelease,
    ) -> StoreResult<InsertBetaReleaseOutcome> {
        let mut g = self.lock();
        if let Some(existing) = g
            .beta_releases
            .values()
            .find(|r| r.target == release.target && r.version == release.version)
        {
            return Ok(if existing.status == BetaReleaseStatus::Revoked {
                InsertBetaReleaseOutcome::TombstoneConflict
            } else {
                InsertBetaReleaseOutcome::VersionConflict
            });
        }
        if g.beta_releases.contains_key(&release.release_id) {
            return Ok(InsertBetaReleaseOutcome::VersionConflict);
        }
        g.beta_releases.insert(release.release_id.clone(), release);
        Ok(InsertBetaReleaseOutcome::Inserted)
    }

    async fn get_beta_release(&self, release_id: &str) -> StoreResult<Option<BetaRelease>> {
        Ok(self.lock().beta_releases.get(release_id).cloned())
    }

    async fn get_beta_head(&self, target: &str) -> StoreResult<Option<BetaChannelHead>> {
        Ok(self.lock().beta_channel_heads.get(target).cloned())
    }

    async fn activate_beta_release(
        &self,
        release_id: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<ActivateReleaseOutcome> {
        let mut g = self.lock();
        let Some(existing) = g.beta_releases.get(release_id).cloned() else {
            return Ok(ActivateReleaseOutcome::NotFound);
        };
        if existing.status == BetaReleaseStatus::Revoked {
            return Ok(ActivateReleaseOutcome::Revoked);
        }
        let target = existing.target.clone();
        let head = g
            .beta_channel_heads
            .entry(target.clone())
            .or_insert_with(|| BetaChannelHead {
                target: target.clone(),
                active_release_id: None,
                generation: 0,
                updated_at: now,
            });
        head.active_release_id = Some(release_id.to_string());
        head.generation += 1;
        head.updated_at = now;
        let generation = head.generation;
        let release = g
            .beta_releases
            .get_mut(release_id)
            .expect("release exists under same lock");
        release.status = BetaReleaseStatus::Active;
        release.updated_at = now;
        Ok(ActivateReleaseOutcome::Activated {
            release: Box::new(release.clone()),
            generation,
        })
    }

    async fn revoke_beta_release(
        &self,
        release_id: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<RevokeReleaseOutcome> {
        let mut g = self.lock();
        let Some(existing) = g.beta_releases.get(release_id).cloned() else {
            return Ok(RevokeReleaseOutcome::NotFound);
        };
        if existing.status != BetaReleaseStatus::Revoked {
            let release = g
                .beta_releases
                .get_mut(release_id)
                .expect("release exists under same lock");
            release.status = BetaReleaseStatus::Revoked;
            if release.revoked_at.is_none() {
                release.revoked_at = Some(now);
            }
            if release.revoked_reason.is_none() {
                release.revoked_reason = reason.map(str::to_string);
            }
            release.updated_at = now;
        }
        let target = existing.target.clone();
        let mut cleared_generation = None;
        if let Some(head) = g.beta_channel_heads.get_mut(&target) {
            if head.active_release_id.as_deref() == Some(release_id) {
                head.active_release_id = None;
                head.generation += 1;
                head.updated_at = now;
                cleared_generation = Some(head.generation);
            }
        }
        let generation = cleared_generation.unwrap_or_else(|| {
            g.beta_channel_heads
                .get(&target)
                .map(|h| h.generation)
                .unwrap_or(1)
        });
        let active_release_id = g
            .beta_channel_heads
            .get(&target)
            .and_then(|h| h.active_release_id.clone());
        let release = g
            .beta_releases
            .get(release_id)
            .expect("release exists under same lock")
            .clone();
        Ok(RevokeReleaseOutcome::Revoked {
            release: Box::new(release),
            generation,
            active_release_id,
        })
    }

    async fn promote_beta_release(
        &self,
        release_id: &str,
        promoted_by: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<PromoteReleaseOutcome> {
        let mut g = self.lock();
        let Some(existing) = g.beta_releases.get(release_id).cloned() else {
            return Ok(PromoteReleaseOutcome::NotFound);
        };
        if existing.status == BetaReleaseStatus::Revoked {
            return Ok(PromoteReleaseOutcome::Revoked);
        }
        if existing.status == BetaReleaseStatus::Promoted {
            return Ok(PromoteReleaseOutcome::Promoted {
                release: Box::new(existing),
            });
        }
        let candidate_version = parse_strict_version(&existing.version)
            .ok_or_else(|| anyhow::anyhow!("stored beta release has invalid version"))?;
        let mut existing_max: Option<(crate::desktop_updates::semver::StrictVersion, String)> =
            None;
        for other in g.beta_releases.values() {
            if other.release_id == release_id
                || other.target != existing.target
                || other.status != BetaReleaseStatus::Promoted
            {
                continue;
            }
            let parsed = parse_strict_version(&other.version)
                .ok_or_else(|| anyhow::anyhow!("stored promoted release has invalid version"))?;
            if existing_max.as_ref().is_none_or(|(max, _)| parsed > *max) {
                existing_max = Some((parsed, other.version.clone()));
            }
        }
        if let Some((max_version, max_str)) = &existing_max {
            if *max_version >= candidate_version {
                return Ok(PromoteReleaseOutcome::VersionNotMonotonic {
                    existing_max: Some(max_str.clone()),
                });
            }
        }
        let release = g
            .beta_releases
            .get_mut(release_id)
            .expect("release exists under same lock");
        release.status = BetaReleaseStatus::Promoted;
        release.promoted_at = Some(now);
        release.promoted_by = Some(promoted_by.to_string());
        release.updated_at = now;
        Ok(PromoteReleaseOutcome::Promoted {
            release: Box::new(release.clone()),
        })
    }
}
