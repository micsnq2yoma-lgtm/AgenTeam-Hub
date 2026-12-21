//! Persistence boundary.
//!
//! Every method that must be atomic (login-or-register, refresh rotation, email code
//! consumption, challenge consumption, rate bucket hit, team join, account deletion)
//! is a single trait method so each backend can implement it as one transaction /
//! one critical section; callers never compose read-then-write races.

use std::net::IpAddr;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::challenge::AuthChallenge;
use crate::identity::Identifier;
use crate::teams::{Team, TeamJoinCode, TeamMemberRecord, TeamMembershipSummary, TeamRole};

pub mod blobs;
pub mod desktop_updates;
pub mod gateway;
pub mod llm;
pub mod memory;
pub mod postgres;
pub mod quota;
pub mod team_bundles;

pub use memory::MemoryStore;
pub use postgres::PgStore;

pub type StoreResult<T> = anyhow::Result<T>;

/// A backend that serves both the account service and the Skills center.
pub trait HubStore: Store + crate::skills::SkillStore {}
impl<T: Store + crate::skills::SkillStore> HubStore for T {}

/// Runtime registration gate controlling whether uninvited identities may create
/// new accounts. Defaults to `InviteOnly` for safe dark-launch deployments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    #[default]
    InviteOnly,
    EmailOnly,
    Open,
}

impl RegistrationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RegistrationMode::InviteOnly => "invite_only",
            RegistrationMode::EmailOnly => "email_only",
            RegistrationMode::Open => "open",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "invite_only" => Some(RegistrationMode::InviteOnly),
            "email_only" => Some(RegistrationMode::EmailOnly),
            "open" => Some(RegistrationMode::Open),
            _ => None,
        }
    }

    /// True if open registration without an invite is allowed for `kind`.
    pub fn allows_open_for(self, kind: crate::identity::IdentityKind) -> bool {
        match self {
            RegistrationMode::InviteOnly => false,
            RegistrationMode::EmailOnly => kind == crate::identity::IdentityKind::Email,
            RegistrationMode::Open => true,
        }
    }
}

/// How `/v1/auth/{sms,email}/send` handles requests without a PoW+PoP challenge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyUnchallengedSendPolicy {
    /// Existing accounts and active invites may still request codes without a
    /// challenge (for seamless compatibility with pre-PoW clients). Uninvited
    /// strangers get `426 upgrade_required` in open modes (zero upstream cost)
    /// or silent 202 skip in `invite_only`.
    #[default]
    ExistingOrInvited,
    /// Reject every unchallenged send request with `400 challenge_required`.
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Macos,
    Windows,
    Linux,
    Ios,
    Android,
    Other,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Macos => "macos",
            Platform::Windows => "windows",
            Platform::Linux => "linux",
            Platform::Ios => "ios",
            Platform::Android => "android",
            Platform::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "macos" => Platform::Macos,
            "windows" => Platform::Windows,
            "linux" => Platform::Linux,
            "ios" => Platform::Ios,
            "android" => Platform::Android,
            "other" => Platform::Other,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub disabled_at: Option<DateTime<Utc>>,
}

/// Stored avatar metadata (the bytes are fetched separately).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarMeta {
    pub sha256: Vec<u8>,
    pub updated_at: DateTime<Utc>,
}

/// User-editable profile. Both fields are optional.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    pub display_name: Option<String>,
    pub avatar: Option<AvatarMeta>,
}

/// A validated avatar ready to store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAvatar {
    pub mime: &'static str,
    pub bytes: Vec<u8>,
    pub sha256: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRecord {
    pub user_id: Uuid,
    pub identifier: Identifier,
    pub verified: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub identifier: Identifier,
    pub note: Option<String>,
    pub team_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub used_at: Option<DateTime<Utc>>,
    pub used_by: Option<Uuid>,
}

impl Invite {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none() && self.used_at.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub platform: Platform,
    /// Stable id of the client installation that registered this device.
    pub client_id: Option<Uuid>,
    /// Ed25519 device public key (32 bytes) registered during Device PoP login.
    pub device_pubkey: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub app_version: Option<String>,
    pub app_version_updated_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub(crate) const VERSION_REFRESH: Duration = Duration::hours(6);

impl Device {
    pub(crate) fn version_due(&self, version: &str, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none()
            && self.app_version_updated_at.is_none_or(|at| {
                at <= now
                    && (self.app_version.as_deref() != Some(version) || now - at >= VERSION_REFRESH)
            })
    }
}

/// One access/refresh pair. Rotation preserves the absolute family expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub access_hash: Vec<u8>,
    pub access_expires_at: DateTime<Utc>,
    pub refresh_hash: Vec<u8>,
    pub refresh_expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    /// Set when this session's refresh token was exchanged for a new pair.
    pub rotated_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Token material for a session being created; user/device come from context.
#[derive(Clone, Debug)]
pub struct NewTokens {
    pub session_id: Uuid,
    pub access_hash: Vec<u8>,
    pub access_expires_at: DateTime<Utc>,
    pub refresh_hash: Vec<u8>,
    pub refresh_expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailCode {
    pub email: String,
    pub salt: Vec<u8>,
    pub code_hash: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    /// Number of verify attempts made so far (incremented before comparison).
    pub attempts: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    Existing(User),
    /// Account created (either from an active invite or via open registration).
    Created(User),
    NotInvited,
    /// Existing account has `disabled_at` set.
    Disabled,
}

pub struct RefreshProof {
    signature: String,
    canonical: String,
    key_hash: Vec<u8>,
    nonce_hash: Vec<u8>,
    grace: i64,
}
impl RefreshProof {
    pub fn parse(
        headers: &axum::http::HeaderMap,
        body: &[u8],
        now: DateTime<Utc>,
        grace: i64,
    ) -> Option<Self> {
        use crate::llm::pop;
        let get = |name: &str| headers.get(name)?.to_str().ok();
        let key = get("idempotency-key")?;
        if !(16..=128).contains(&key.len())
            || !key.bytes().all(|b| b.is_ascii_graphic())
            || headers.get_all("idempotency-key").iter().count() != 1
        {
            return None;
        }
        let p = pop::PopHeaders {
            timestamp: get("x-hub-timestamp")?,
            nonce: get("x-hub-nonce")?,
            body_sha256: get("x-hub-body-sha256")?,
            signature: get("x-hub-device-sig")?,
        };
        pop::check_envelope(&p, body, now.timestamp()).ok()?;
        let base = pop::canonical_string(
            "POST",
            "/v1/auth/refresh",
            p.timestamp,
            p.nonce,
            p.body_sha256,
        );
        Some(Self {
            signature: p.signature.into(),
            canonical: format!("{base}\n{key}"),
            key_hash: crate::crypto::token_digest(key),
            nonce_hash: crate::crypto::token_digest(p.nonce),
            grace,
        })
    }
    fn verified(&self, pk: &[u8]) -> bool {
        crate::llm::pop::verify_signature(pk, &self.canonical, &self.signature).is_ok()
    }
    fn recoverable(&self, start: DateTime<Utc>, now: DateTime<Utc>, key: &[u8]) -> bool {
        now >= start
            && (now - start).num_milliseconds() <= self.grace.saturating_mul(1000)
            && crate::crypto::ct_eq(key, &self.key_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotateOutcome {
    Rotated(SessionRecord),
    Conflict,
    /// Unknown, expired or revoked.
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinTeamOutcome {
    Joined(TeamMembershipSummary),
    AlreadyMember,
    InvalidCode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveTeamOutcome {
    Left,
    NotMember,
    SoleOwner,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteAccountOutcome {
    /// Account deleted; returns active/stored speech job ids for spool cleanup.
    Deleted { speech_job_ids: Vec<Uuid> },
    /// User is the sole owner of at least one team.
    SoleTeamOwner,
    /// Account does not exist.
    NotFound,
}

/// Outcome of an atomic rate-bucket increment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateHit {
    pub hits: u32,
    pub retry_after_seconds: u64,
}

#[async_trait]
pub trait Store:
    quota::QuotaStore
    + blobs::BlobStore
    + llm::LlmStore
    + team_bundles::TeamBundleStore
    + desktop_updates::DesktopUpdateStore
    + Send
    + Sync
{
    async fn team_icon(
        &self,
        _team: Uuid,
        _user: Uuid,
    ) -> StoreResult<Option<(String, String, Vec<u8>)>> {
        Ok(None)
    }
    // --- invites (admin CLI) ---
    /// Insert, or re-activate a revoked invite bound to `team_id` (defaults to `founders`).
    async fn add_invite_for_team(
        &self,
        id: &Identifier,
        note: Option<&str>,
        team_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite>;

    /// Insert, or re-activate a revoked invite (binds to default `founders` team).
    async fn add_invite(
        &self,
        id: &Identifier,
        note: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite> {
        self.add_invite_for_team(id, note, None, now).await
    }

    async fn list_invites(&self) -> StoreResult<Vec<Invite>>;
    /// Revoke an unused invite. Returns false if there was no active invite.
    async fn revoke_invite(&self, id: &Identifier, now: DateTime<Utc>) -> StoreResult<bool>;

    // --- accounts ---
    /// True if the identifier belongs to an account or has an active invite.
    async fn is_login_eligible(&self, id: &Identifier) -> StoreResult<bool>;
    /// True if the identifier already belongs to a registered account.
    async fn is_registered(&self, id: &Identifier) -> StoreResult<bool>;
    /// True if an active (non-revoked) device carries `device_pubkey`.
    async fn has_active_device_pubkey(&self, pubkey: &[u8]) -> StoreResult<bool>;
    /// Atomically: return the identifier's account (or `Disabled`), or create one
    /// according to `mode`, inheriting any active monthly speech tombstone for
    /// `tombstone_hmac`.
    async fn login_identity_with_mode(
        &self,
        id: &Identifier,
        mode: RegistrationMode,
        tombstone_hmac: Option<&[u8]>,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome>;
    /// Invite-only convenience wrapper kept for backwards compatibility with callers/tests.
    async fn login_identity(
        &self,
        id: &Identifier,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome> {
        self.login_identity_with_mode(id, RegistrationMode::InviteOnly, None, now)
            .await
    }
    async fn get_user(&self, user_id: Uuid) -> StoreResult<Option<User>>;
    async fn set_user_disabled(
        &self,
        user_id: Uuid,
        disabled_at: Option<DateTime<Utc>>,
    ) -> StoreResult<bool>;
    async fn list_identities(&self, user_id: Uuid) -> StoreResult<Vec<IdentityRecord>>;
    async fn find_identity(&self, id: &Identifier) -> StoreResult<Option<IdentityRecord>>;
    /// Atomically delete an account, persist anonymized monthly speech tombstones,
    /// and refuse if the user is the sole owner of any team.
    async fn delete_account(
        &self,
        user_id: Uuid,
        tombstone_hmacs: &[Vec<u8>],
        now: DateTime<Utc>,
    ) -> StoreResult<DeleteAccountOutcome>;

    // --- profile ---
    /// Profile of an existing user (empty when nothing was set).
    async fn get_profile(&self, user_id: Uuid) -> StoreResult<Profile>;
    /// Set or clear (`None`) the display name. The caller validated it.
    async fn set_display_name(&self, user_id: Uuid, name: Option<&str>) -> StoreResult<()>;
    /// Insert or replace the user's avatar.
    async fn put_avatar(
        &self,
        user_id: Uuid,
        avatar: &NewAvatar,
        now: DateTime<Utc>,
    ) -> StoreResult<()>;
    /// `(mime, bytes)` of the user's avatar.
    async fn get_avatar(&self, user_id: Uuid) -> StoreResult<Option<(String, Vec<u8>)>>;
    /// Remove the avatar (idempotent).
    async fn delete_avatar(&self, user_id: Uuid) -> StoreResult<()>;

    // --- devices ---
    /// Register a device (optionally binding its Ed25519 PoP public key). With
    /// `client_id`, atomically revoke the user's active devices carrying the same
    /// `client_id` (and their sessions) first.
    async fn create_device_with_pubkey(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        device_pubkey: Option<&[u8]>,
        now: DateTime<Utc>,
    ) -> StoreResult<Device>;

    async fn create_device(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Device> {
        self.create_device_with_pubkey(user_id, name, platform, client_id, None, now)
            .await
    }
    async fn get_device(&self, device_id: Uuid) -> StoreResult<Option<Device>>;
    /// Newest first.
    async fn list_devices(&self, user_id: Uuid) -> StoreResult<Vec<Device>>;
    async fn touch_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()>;
    /// Atomically ignore stale, revoked and recently observed identical versions.
    async fn record_device_version(
        &self,
        device_id: Uuid,
        version: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<()>;
    /// Mark the device revoked and revoke all of its sessions (idempotent).
    async fn revoke_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()>;

    // --- sessions ---
    async fn insert_session(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        tokens: NewTokens,
    ) -> StoreResult<()>;
    async fn find_session_by_access(
        &self,
        access_hash: &[u8],
    ) -> StoreResult<Option<SessionRecord>>;
    /// Atomically exchange a refresh token for `tokens`, with reuse detection.
    async fn rotate_refresh(
        &self,
        refresh_hash: &[u8],
        tokens: NewTokens,
        now: DateTime<Utc>,
        proof: crate::store::RefreshProof,
    ) -> StoreResult<RotateOutcome>;

    // --- email codes ---
    /// Insert or replace the pending code for `code.email`.
    async fn put_email_code(&self, code: EmailCode) -> StoreResult<()>;
    /// Atomically increment `attempts` and return the updated record.
    async fn bump_email_code_attempts(&self, email: &str) -> StoreResult<Option<EmailCode>>;
    /// Delete the record only if it still carries `code_hash`. Returns whether this
    /// call deleted it, so exactly one concurrent verifier can win.
    async fn consume_email_code(&self, email: &str, code_hash: &[u8]) -> StoreResult<bool>;
    async fn delete_email_code(&self, email: &str) -> StoreResult<()>;

    // --- challenges & persistent anti-abuse ---
    async fn put_auth_challenge(&self, challenge: AuthChallenge) -> StoreResult<()>;
    /// Atomically consume a non-expired, unconsumed challenge once. Returns
    /// `None` if unknown, already consumed, or expired.
    async fn consume_auth_challenge(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<AuthChallenge>>;

    /// Read-only check: returns `Err(retry_after_seconds)` if the active bucket
    /// already reached `max`.
    async fn rate_bucket_check(
        &self,
        bucket_key: &str,
        max: u32,
        now: DateTime<Utc>,
    ) -> StoreResult<Result<(), u64>>;
    /// Current active hit count for `bucket_key` (0 if missing or expired).
    async fn rate_bucket_current(&self, bucket_key: &str, now: DateTime<Utc>) -> StoreResult<u32>;
    /// Atomically increment `bucket_key` (starting a new `window` if absent or
    /// expired). Returns `Ok(RateHit)` if the new count is `<= max`, or
    /// `Err(retry_after_seconds)` if the bucket was already at/above `max`.
    async fn rate_bucket_hit(
        &self,
        bucket_key: &str,
        max: u32,
        window: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<Result<RateHit, u64>>;
    /// Unconditionally record a hit into `bucket_key` and return the new count.
    async fn rate_bucket_record(
        &self,
        bucket_key: &str,
        window: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<u32>;
    async fn rate_bucket_clear(&self, bucket_key: &str) -> StoreResult<()>;

    /// Returns `Some(retry_after_seconds)` if `ip` is currently banned.
    async fn ip_ban_remaining(&self, ip: IpAddr, now: DateTime<Utc>) -> StoreResult<Option<u64>>;
    async fn ban_ip(
        &self,
        ip: IpAddr,
        reason: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> StoreResult<()>;

    async fn is_email_domain_blocked(&self, domain: &str) -> StoreResult<bool>;
    async fn add_blocked_email_domain(&self, domain: &str, now: DateTime<Utc>) -> StoreResult<()>;

    // --- teams & speech quota ---
    /// Create a team; returns `None` if `slug` already exists.
    async fn create_team(
        &self,
        slug: &str,
        name: &str,
        speech_daily_minutes: i32,
        speech_monthly_minutes: i32,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<Team>>;
    async fn get_team(&self, team_id: Uuid) -> StoreResult<Option<Team>>;
    async fn get_team_by_slug(&self, slug: &str) -> StoreResult<Option<Team>>;
    async fn list_teams(&self) -> StoreResult<Vec<Team>>;
    #[allow(clippy::too_many_arguments)]
    async fn create_team_join_code(
        &self,
        team_id: Uuid,
        code_prefix: &str,
        code_hash: &[u8],
        max_uses: Option<i32>,
        note: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> StoreResult<TeamJoinCode>;
    async fn list_team_join_codes(&self, team_id: Uuid) -> StoreResult<Vec<TeamJoinCode>>;
    async fn revoke_team_join_code(
        &self,
        team_id: Uuid,
        code_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<bool>;
    async fn revoke_all_team_join_codes(
        &self,
        team_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<u64>;
    /// Atomically verify join code hash, increment `uses_count`, and add membership.
    async fn join_team_by_code(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        now: DateTime<Utc>,
    ) -> StoreResult<JoinTeamOutcome>;
    async fn leave_team(&self, user_id: Uuid, team_id: Uuid) -> StoreResult<LeaveTeamOutcome>;
    async fn list_user_teams(&self, user_id: Uuid) -> StoreResult<Vec<TeamMembershipSummary>>;
    async fn list_team_members(&self, team_id: Uuid) -> StoreResult<Vec<TeamMemberRecord>>;
    async fn add_team_member(
        &self,
        team_id: Uuid,
        user_id: Uuid,
        role: TeamRole,
        now: DateTime<Utc>,
    ) -> StoreResult<bool>;
    async fn remove_team_member(&self, team_id: Uuid, user_id: Uuid) -> StoreResult<bool>;
    async fn is_team_member(&self, user_id: Uuid, team_id: Uuid) -> StoreResult<bool>;

    /// Effective per-user speech limits computed from user overrides and active
    /// team memberships (`(0, 0)` when public user has no team speech quota).
    async fn effective_speech_limits(&self, user_id: Uuid) -> StoreResult<quota::Limits>;

    // --- housekeeping ---
    /// Delete expired email codes, sessions (> 7d past refresh expiry), challenges,
    /// rate buckets, IP bans and expired tombstones. Returns rows removed.
    async fn purge_expired(&self, now: DateTime<Utc>) -> StoreResult<u64>;
}
