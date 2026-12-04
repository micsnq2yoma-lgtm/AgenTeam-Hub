//! Persistence boundary.
//!
//! Every method that must be atomic (login-or-register, refresh rotation, email code
//! consumption) is a single trait method so each backend can implement it as one
//! transaction / one critical section; callers never compose read-then-write races.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::Identifier;

pub mod blobs;
pub mod memory;
pub mod postgres;
pub mod quota;

pub use memory::MemoryStore;
pub use postgres::PgStore;

pub type StoreResult<T> = anyhow::Result<T>;

/// A backend that serves both the account service and the Skills center.
pub trait HubStore: Store + crate::skills::SkillStore {}
impl<T: Store + crate::skills::SkillStore> HubStore for T {}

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
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// One access/refresh pair. All sessions of a device form its "family": reuse of a
/// rotated refresh token revokes the whole family.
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
    /// Account created from an active invite, which is now marked used.
    Created(User),
    NotInvited,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotateOutcome {
    Rotated(SessionRecord),
    /// The refresh token had already been rotated; every session of the device was
    /// revoked as part of this call.
    Reused {
        device_id: Uuid,
    },
    /// Unknown, expired or revoked.
    Invalid,
}

#[async_trait]
pub trait Store: quota::QuotaStore + blobs::BlobStore + Send + Sync {
    // --- invites (admin CLI) ---
    /// Insert, or re-activate a revoked invite. Returns the stored invite.
    async fn add_invite(
        &self,
        id: &Identifier,
        note: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite>;
    async fn list_invites(&self) -> StoreResult<Vec<Invite>>;
    /// Revoke an unused invite. Returns false if there was no active invite.
    async fn revoke_invite(&self, id: &Identifier, now: DateTime<Utc>) -> StoreResult<bool>;

    // --- accounts ---
    /// True if the identifier belongs to an account or has an active invite.
    async fn is_login_eligible(&self, id: &Identifier) -> StoreResult<bool>;
    /// Atomically: return the identifier's account, or create one if (and only if) an
    /// active invite exists (marking it used), or report `NotInvited`.
    async fn login_identity(
        &self,
        id: &Identifier,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome>;
    async fn get_user(&self, user_id: Uuid) -> StoreResult<Option<User>>;
    async fn list_identities(&self, user_id: Uuid) -> StoreResult<Vec<IdentityRecord>>;
    async fn find_identity(&self, id: &Identifier) -> StoreResult<Option<IdentityRecord>>;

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
    /// Register a device. With `client_id`, atomically revoke the user's active
    /// devices carrying the same `client_id` (and their sessions) first, so one
    /// installation is one active device. Device ids are never reused.
    async fn create_device(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Device>;
    async fn get_device(&self, device_id: Uuid) -> StoreResult<Option<Device>>;
    /// Newest first.
    async fn list_devices(&self, user_id: Uuid) -> StoreResult<Vec<Device>>;
    async fn touch_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()>;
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

    // --- housekeeping ---
    /// Delete expired email codes and sessions whose refresh token expired over a
    /// week ago. Returns the number of rows removed.
    async fn purge_expired(&self, now: DateTime<Utc>) -> StoreResult<u64>;
}
