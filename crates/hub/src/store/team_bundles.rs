//! Storage trait and persistence models for organization team bundles (ISS-020).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::teams::TeamRole;

use super::StoreResult;

/// Lifecycle state of an organization team bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleStatus {
    Active,
    Frozen,
    Deleted,
}

impl BundleStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BundleStatus::Active => "active",
            BundleStatus::Frozen => "frozen",
            BundleStatus::Deleted => "deleted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(BundleStatus::Active),
            "frozen" => Some(BundleStatus::Frozen),
            "deleted" => Some(BundleStatus::Deleted),
            _ => None,
        }
    }
}

/// Append-only audit actions recorded in `org_team_bundle_events`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleEventAction {
    Publish,
    PublishVersion,
    Download,
    Yank,
    Delete,
    Freeze,
    Claim,
}

impl BundleEventAction {
    pub fn as_str(self) -> &'static str {
        match self {
            BundleEventAction::Publish => "publish",
            BundleEventAction::PublishVersion => "publish_version",
            BundleEventAction::Download => "download",
            BundleEventAction::Yank => "yank",
            BundleEventAction::Delete => "delete",
            BundleEventAction::Freeze => "freeze",
            BundleEventAction::Claim => "claim",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "publish" => Some(BundleEventAction::Publish),
            "publish_version" => Some(BundleEventAction::PublishVersion),
            "download" => Some(BundleEventAction::Download),
            "yank" => Some(BundleEventAction::Yank),
            "delete" => Some(BundleEventAction::Delete),
            "freeze" => Some(BundleEventAction::Freeze),
            "claim" => Some(BundleEventAction::Claim),
            _ => None,
        }
    }
}

/// Active membership resolved at the `/v1/orgs/{slug}/team-bundles` boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamMemberContext {
    pub team_id: Uuid,
    pub team_slug: String,
    pub user_id: Uuid,
    pub role: TeamRole,
    pub grant_id: Uuid,
}

impl TeamMemberContext {
    pub fn is_admin(&self) -> bool {
        matches!(self.role, TeamRole::Owner | TeamRole::Admin)
    }
}

/// List entry returned by `GET /v1/orgs/{slug}/team-bundles`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamBundleSummary {
    pub id: Uuid,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub icon_key: String,
    pub owner_user_id: Uuid,
    pub owner_name: Option<String>,
    pub status: BundleStatus,
    pub current_version: i32,
    pub revision: i64,
    pub updated_at: DateTime<Utc>,
}

/// Detail view returned by `GET /v1/orgs/{slug}/team-bundles/{bundle_id}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamBundleDetail {
    pub summary: TeamBundleSummary,
    pub owner_grant_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub manifest_json: Value,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub archive_size: i64,
    pub unpacked_size: i64,
    pub file_count: i32,
    pub current_version_yanked: bool,
}

/// Raw archive payload fetched for download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamBundleArchive {
    pub bundle_id: Uuid,
    pub version: i32,
    pub archive_bytes: Vec<u8>,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub yanked: bool,
    pub bundle_status: BundleStatus,
}

/// Inputs for creating v1 of a team bundle.
#[derive(Clone, Debug)]
pub struct NewTeamBundle {
    pub team_id: Uuid,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub icon_key: String,
    pub owner_user_id: Uuid,
    pub owner_grant_id: Uuid,
    pub manifest_json: Value,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub archive_bytes: Vec<u8>,
    pub unpacked_size: i64,
    pub file_count: i32,
    pub idempotency_key: String,
    pub idempotency_request_sha256: String,
    pub idempotency_expires_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedTeamBundle {
    pub bundle_id: Uuid,
    pub slug: String,
    pub title: String,
    pub version: i32,
    pub revision: i64,
    pub manifest_sha256: String,
    pub archive_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateBundleOutcome {
    Created(CreatedTeamBundle),
    SlugConflict,
    IdempotencyReplay {
        status_code: i32,
        response_json: Value,
    },
    IdempotencyConflict,
}

/// Inputs for publishing a new version of an existing team bundle.
#[derive(Clone, Debug)]
pub struct NewTeamBundleVersion {
    pub team_id: Uuid,
    pub bundle_id: Uuid,
    pub expected_revision: i64,
    pub title: String,
    pub description: String,
    pub icon_key: String,
    pub actor_user_id: Uuid,
    pub actor_grant_id: Uuid,
    pub manifest_json: Value,
    pub manifest_sha256: String,
    pub archive_sha256: String,
    pub archive_bytes: Vec<u8>,
    pub unpacked_size: i64,
    pub file_count: i32,
    pub idempotency_key: String,
    pub idempotency_request_sha256: String,
    pub idempotency_expires_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedTeamBundleVersion {
    pub bundle_id: Uuid,
    pub version: i32,
    pub revision: i64,
    pub manifest_sha256: String,
    pub archive_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishVersionOutcome {
    Published(CreatedTeamBundleVersion),
    NotFound,
    Forbidden,
    RevisionMismatch,
    IdempotencyReplay {
        status_code: i32,
        response_json: Value,
    },
    IdempotencyConflict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YankVersionOutcome {
    Yanked {
        bundle_id: Uuid,
        version: i32,
        revision: i64,
    },
    NotFound,
    Forbidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteBundleOutcome {
    Deleted { bundle_id: Uuid, revision: i64 },
    NotFound,
    Forbidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimBundleOutcome {
    Claimed {
        bundle_id: Uuid,
        owner_user_id: Uuid,
        revision: i64,
    },
    NotFound,
    NotFrozen,
}

/// Audit log row returned for inspection/testing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamBundleEventRecord {
    pub team_id: Uuid,
    pub bundle_id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub actor_grant_id: Option<Uuid>,
    pub action: BundleEventAction,
    pub version: Option<i32>,
    pub reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait TeamBundleStore: Send + Sync {
    /// Atomically consume a Device PoP nonce for team bundle APIs.
    /// Returns `true` when freshly recorded, `false` if already used and unexpired.
    async fn consume_team_bundle_pop_nonce(
        &self,
        device_id: Uuid,
        nonce: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool>;

    /// Resolve active team membership (including `grant_id`) by team slug.
    /// Returns `None` when the team does not exist, is archived, or user is not a member.
    async fn resolve_team_membership_by_slug(
        &self,
        slug: &str,
        user_id: Uuid,
    ) -> StoreResult<Option<TeamMemberContext>>;

    /// List non-deleted bundles in `team_id`, ordered by `updated_at DESC, id ASC`.
    async fn list_team_bundles(
        &self,
        team_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> StoreResult<(Vec<TeamBundleSummary>, i64)>;

    /// Fetch details + current version manifest for a non-deleted bundle in `team_id`.
    async fn get_team_bundle_detail(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
    ) -> StoreResult<Option<TeamBundleDetail>>;

    /// Fetch raw archive payload + yank/deleted status for a specific bundle version.
    async fn get_team_bundle_archive(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
    ) -> StoreResult<Option<TeamBundleArchive>>;

    /// Atomically create v1 of a team bundle (including idempotency check & audit event).
    async fn create_team_bundle(&self, input: NewTeamBundle) -> StoreResult<CreateBundleOutcome>;

    /// Atomically publish the next version of an active bundle owned by `actor_grant_id`.
    async fn publish_team_bundle_version(
        &self,
        input: NewTeamBundleVersion,
    ) -> StoreResult<PublishVersionOutcome>;

    /// Atomically yank one version of a team bundle and append an audit event.
    #[allow(clippy::too_many_arguments)]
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
    ) -> StoreResult<YankVersionOutcome>;

    /// Atomically soft-delete a team bundle (`status = 'deleted'`) and append an audit event.
    #[allow(clippy::too_many_arguments)]
    async fn delete_team_bundle(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        is_admin: bool,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<DeleteBundleOutcome>;

    /// Atomically claim a `frozen` bundle for an organization admin/owner.
    async fn claim_team_bundle(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<ClaimBundleOutcome>;

    /// Record an append-only download audit event.
    async fn record_team_bundle_download_event(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<()>;

    /// List audit events for a bundle (oldest first), used for verification and auditing.
    async fn list_team_bundle_events(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
    ) -> StoreResult<Vec<TeamBundleEventRecord>>;
}
