//! Storage trait and persistence models for the developer-only desktop beta
//! update channel and release control plane (ISS-023).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::StoreResult;

/// Lifecycle state of a beta release candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum BetaReleaseStatus {
    Staged,
    Active,
    Promoted,
    Revoked,
}

impl BetaReleaseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BetaReleaseStatus::Staged => "STAGED",
            BetaReleaseStatus::Active => "ACTIVE",
            BetaReleaseStatus::Promoted => "PROMOTED",
            BetaReleaseStatus::Revoked => "REVOKED",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "STAGED" => Some(BetaReleaseStatus::Staged),
            "ACTIVE" => Some(BetaReleaseStatus::Active),
            "PROMOTED" => Some(BetaReleaseStatus::Promoted),
            "REVOKED" => Some(BetaReleaseStatus::Revoked),
            _ => None,
        }
    }
}

/// A registered desktop release candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BetaRelease {
    pub release_id: String,
    pub version: String,
    pub target: String,
    pub artifact_key: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub signature: String,
    pub notes: String,
    pub pub_date: DateTime<Utc>,
    pub source_sha: String,
    pub status: BetaReleaseStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
    pub promoted_at: Option<DateTime<Utc>>,
    pub promoted_by: Option<String>,
}

/// Current beta head for one platform target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BetaChannelHead {
    pub target: String,
    pub active_release_id: Option<String>,
    pub generation: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertBetaReleaseOutcome {
    Inserted,
    /// Same `(target, version)` already exists with a non-REVOKED status
    /// (including duplicate registration or a `release_id` collision).
    VersionConflict,
    /// Same `(target, version)` already exists as a permanent REVOKED
    /// tombstone and can never be reused.
    TombstoneConflict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivateReleaseOutcome {
    Activated {
        release: Box<BetaRelease>,
        generation: i64,
    },
    NotFound,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevokeReleaseOutcome {
    Revoked {
        release: Box<BetaRelease>,
        generation: i64,
        active_release_id: Option<String>,
    },
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromoteReleaseOutcome {
    Promoted { release: Box<BetaRelease> },
    NotFound,
    Revoked,
    VersionNotMonotonic { existing_max: Option<String> },
}

#[async_trait]
pub trait DesktopUpdateStore: Send + Sync {
    /// Atomically record a Device PoP nonce (`INSERT ... ON CONFLICT DO NOTHING`).
    /// Returns `true` only for a fresh nonce.
    async fn consume_desktop_update_pop_nonce(
        &self,
        device_id: Uuid,
        nonce: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool>;

    /// Insert a new `STAGED` candidate, distinguishing a live
    /// `(target, version)`/`release_id` conflict from a permanent REVOKED
    /// tombstone.
    async fn insert_beta_release(
        &self,
        release: BetaRelease,
    ) -> StoreResult<InsertBetaReleaseOutcome>;

    async fn get_beta_release(&self, release_id: &str) -> StoreResult<Option<BetaRelease>>;

    async fn get_beta_head(&self, target: &str) -> StoreResult<Option<BetaChannelHead>>;

    /// Atomically mark a release `ACTIVE` and point the target's beta head at
    /// it, strictly incrementing `generation`. A REVOKED release is never
    /// reactivated.
    async fn activate_beta_release(
        &self,
        release_id: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<ActivateReleaseOutcome>;

    /// Atomically and irreversibly mark a release `REVOKED`; if it is the
    /// current beta head, clear the head and strictly increment `generation`.
    async fn revoke_beta_release(
        &self,
        release_id: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<RevokeReleaseOutcome>;

    /// Atomically promote a release to `PROMOTED` when its version is strictly
    /// greater than the highest already-PROMOTED version for the same target.
    /// Re-promoting the same `release_id` is idempotent. A REVOKED release is
    /// never promoted.
    async fn promote_beta_release(
        &self,
        release_id: &str,
        promoted_by: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<PromoteReleaseOutcome>;
}
