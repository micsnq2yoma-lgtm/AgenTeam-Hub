//! Skills center: multi-tenant catalog of CI-signed Skill bundles.
//!
//! Contract: AgenTeam-Protocol `hub-api/skills.openapi.yaml`.
//!
//! Trust & isolation model:
//! * `AgenTeam-Skills` CI signs every bundle with an Ed25519 key that exists only
//!   as a CI secret. Hub verifies the signature on publish against trusted keys.
//! * Every Skill is either `public` (visible to all authenticated accounts) or
//!   `team` (scoped to a single `team_id`, default on publish).
//! * Reads (`GET /v1/skills`, `/versions`, `/bundle`) enforce team membership in
//!   the store query. Unknown or unauthorized names uniformly return
//!   `404 skill_not_found` to prevent blind probing.
//! * Existing Skills lock their `(visibility, team_id)` against cross-team
//!   overwrite during publishing.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::clock::Clock;
use crate::error::{ApiError, ErrorCode};
use crate::identity::Identifier;
use crate::service::AuthContext;
use crate::store::StoreResult;
use crate::teams::{TeamRef, FOUNDERS_TEAM_ID};

/// Compressed bundle cap. The client additionally enforces its own uncompressed
/// package limits when extracting.
pub const MAX_BUNDLE_BYTES: usize = 10 * 1024 * 1024;
/// Body cap for the publish endpoint: base64 of a maximal bundle plus metadata.
pub const MAX_PUBLISH_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REPORTED_SKILLS: usize = 500;
pub const MAX_SKILL_DISPLAY_NAME_CHARS: usize = 64;
pub const MAX_SKILL_ICON_DATA_URL_BYTES: usize = 64 * 1024;
pub const MAX_SKILL_ICON_HTTPS_URL_BYTES: usize = 2048;
pub const PUBLISHER_TOKEN_PREFIX: &str = "pt_";
const SIGNED_MESSAGE_TAG: &str = "agenteam-skill-bundle-v1";

// ------------------------------------------------------------------ types

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Member,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Member => "member",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "member" => Some(Role::Member),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    Required,
    Recommended,
    Optional,
}

impl Policy {
    pub fn as_str(self) -> &'static str {
        match self {
            Policy::Required => "required",
            Policy::Recommended => "recommended",
            Policy::Optional => "optional",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "required" => Some(Policy::Required),
            "recommended" => Some(Policy::Recommended),
            "optional" => Some(Policy::Optional),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    Public,
    #[default]
    Team,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Visibility::Public => "public",
            Visibility::Team => "team",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Visibility::Public),
            "team" => Some(Visibility::Team),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillRecord {
    pub name: String,
    pub display_name: Option<String>,
    pub description: String,
    pub icon_url: Option<String>,
    pub policy: Policy,
    pub visibility: Visibility,
    pub team_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// Version metadata without the bundle bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRecord {
    pub version: String,
    pub sha256: String,
    pub size: i64,
    pub signature: String,
    pub key_id: String,
    pub commit: String,
    pub published_at: DateTime<Utc>,
    pub yanked_at: Option<DateTime<Utc>>,
    pub yank_reason: Option<String>,
}

impl VersionRecord {
    pub fn is_yanked(&self) -> bool {
        self.yanked_at.is_some()
    }
}

#[derive(Clone, Debug)]
pub struct NewVersion {
    pub publisher: Option<(Uuid, Option<Uuid>)>,
    pub name: String,
    pub display_name: Option<String>,
    pub description: String,
    pub icon_url: Option<String>,
    pub visibility: Visibility,
    pub team_id: Option<Uuid>,
    pub version: VersionRecord,
    pub bundle: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Created,
    /// Same bytes as this version, or as the current version: nothing stored.
    Unchanged,
    /// The version id exists with different bytes.
    Conflict,
    /// The skill already exists under a different `(visibility, team_id)`.
    OwnershipConflict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherToken {
    pub id: Uuid,
    pub note: String,
    pub allowed_team_id: Option<Uuid>,
    pub allow_public: bool,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Persistence for the Skills center. Each method that must be atomic is one call,
/// as in [`crate::store::Store`].
#[async_trait]
pub trait SkillStore: Send + Sync {
    // roles
    async fn user_role(&self, user_id: Uuid) -> StoreResult<Role>;
    /// Set the role of the account owning `id`. Returns false if no such account.
    async fn set_role(&self, id: &Identifier, role: Role) -> StoreResult<bool>;

    // publisher tokens
    async fn create_publisher_token_scoped(
        &self,
        token_hash: &[u8],
        note: &str,
        allowed_team_id: Option<Uuid>,
        allow_public: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<PublisherToken>;

    async fn create_publisher_token(
        &self,
        token_hash: &[u8],
        note: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<PublisherToken> {
        self.create_publisher_token_scoped(token_hash, note, None, true, now)
            .await
    }

    async fn find_active_publisher_token(
        &self,
        token_hash: &[u8],
    ) -> StoreResult<Option<PublisherToken>>;

    async fn publisher_token_active(&self, token_hash: &[u8]) -> StoreResult<bool> {
        Ok(self
            .find_active_publisher_token(token_hash)
            .await?
            .is_some())
    }
    async fn list_publisher_tokens(&self) -> StoreResult<Vec<PublisherToken>>;
    async fn revoke_publisher_token(&self, id: Uuid, now: DateTime<Utc>) -> StoreResult<bool>;

    // catalog
    /// Atomically insert a version, creating the Skill if needed (see [`PublishOutcome`]).
    async fn publish_version(
        &self,
        v: NewVersion,
        now: DateTime<Utc>,
    ) -> StoreResult<PublishOutcome>;
    /// All Skills (admin/CLI), sorted by name.
    async fn list_skills(&self) -> StoreResult<Vec<SkillRecord>>;
    /// Skills visible to `user_id` (`public` or belonging to a team the user is in).
    async fn list_skills_for_user(&self, user_id: Uuid) -> StoreResult<Vec<SkillRecord>>;
    async fn get_skill(&self, name: &str) -> StoreResult<Option<SkillRecord>>;
    /// Fetch a Skill only if visible to `user_id`.
    async fn get_skill_for_user(
        &self,
        user_id: Uuid,
        name: &str,
    ) -> StoreResult<Option<SkillRecord>>;
    /// Resolve a team slug to its UUID (for publisher requests).
    async fn resolve_team_id_by_slug(&self, slug: &str) -> StoreResult<Option<Uuid>>;
    /// Resolve a team UUID to its lightweight public reference (`id`, `slug`, `name`).
    async fn resolve_team_ref(&self, team_id: Uuid) -> StoreResult<Option<TeamRef>>;
    /// Newest first, yanked included.
    async fn list_versions(&self, name: &str) -> StoreResult<Vec<VersionRecord>>;
    async fn get_bundle(
        &self,
        name: &str,
        version: &str,
    ) -> StoreResult<Option<(VersionRecord, Vec<u8>)>>;
    async fn set_policy(&self, name: &str, policy: Policy) -> StoreResult<bool>;
    async fn set_skill_visibility(
        &self,
        name: &str,
        visibility: Visibility,
        team_id: Option<Uuid>,
    ) -> StoreResult<bool>;
    /// `Some(reason)` yanks, `None` restores. Returns false if the version is unknown.
    async fn set_yanked(
        &self,
        name: &str,
        version: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool>;

    // install reports
    /// Replace the device's report, keeping only names present in the catalog.
    async fn replace_device_skills(
        &self,
        device_id: Uuid,
        installed: &[(String, String)],
        now: DateTime<Utc>,
    ) -> StoreResult<()>;
    /// `(version, active device count)` for one Skill, sorted by version.
    async fn install_counts(&self, name: &str) -> StoreResult<Vec<(String, i64)>>;
}

// ------------------------------------------------------------- validation

pub fn valid_skill_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn valid_version(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'-')
}

fn valid_commit(s: &str) -> bool {
    (7..=40).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_key_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

const ALLOWED_ICON_DATA_PREFIXES: &[&str] = &[
    "data:image/png;base64,",
    "data:image/svg+xml;base64,",
    "data:image/webp;base64,",
    "data:image/jpeg;base64,",
];

pub fn normalize_display_name(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_SKILL_DISPLAY_NAME_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn normalize_icon_url(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(ApiError::new(ErrorCode::InvalidRequest));
    }
    if let Some(payload) = ALLOWED_ICON_DATA_PREFIXES
        .iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix))
    {
        if trimmed.len() > MAX_SKILL_ICON_DATA_URL_BYTES || payload.is_empty() {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        let decoded = STANDARD
            .decode(payload.as_bytes())
            .map_err(|_| ApiError::new(ErrorCode::InvalidRequest))?;
        if decoded.is_empty() {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        return Ok(Some(trimmed.to_string()));
    }
    if trimmed.starts_with("https://") {
        if trimmed.len() > MAX_SKILL_ICON_HTTPS_URL_BYTES
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        let parsed = Url::parse(trimmed).map_err(|_| ApiError::new(ErrorCode::InvalidRequest))?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        return Ok(Some(trimmed.to_string()));
    }
    Err(ApiError::new(ErrorCode::InvalidRequest))
}

/// The exact bytes the publisher signs (see the API description).
pub fn signed_message(name: &str, version: &str, sha256: &str) -> String {
    format!("{SIGNED_MESSAGE_TAG}\n{name}\n{version}\n{sha256}\n")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Public keys that may sign bundles, by `key_id`. Several keys allow rotation.
#[derive(Clone, Default)]
pub struct TrustedKeys(BTreeMap<String, VerifyingKey>);

impl TrustedKeys {
    /// Parse `key_id → base64 32-byte Ed25519 public key`.
    pub fn from_base64(keys: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        let mut out = BTreeMap::new();
        for (id, b64) in keys {
            anyhow::ensure!(valid_key_id(id), "invalid skills key id {id:?}");
            let raw = STANDARD
                .decode(b64.trim())
                .map_err(|_| anyhow::anyhow!("skills key {id:?} is not base64"))?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| anyhow::anyhow!("skills key {id:?} must be 32 bytes"))?;
            let key = VerifyingKey::from_bytes(&arr)
                .map_err(|_| anyhow::anyhow!("skills key {id:?} is not a valid Ed25519 key"))?;
            out.insert(id.clone(), key);
        }
        Ok(Self(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Strict verification (rejects malleable / small-order signatures).
    pub fn verify(&self, key_id: &str, message: &[u8], signature_b64: &str) -> bool {
        let Some(key) = self.0.get(key_id) else {
            return false;
        };
        let Ok(raw) = STANDARD.decode(signature_b64) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&raw) else {
            return false;
        };
        key.verify_strict(message, &sig).is_ok() && key.verify(message, &sig).is_ok()
    }
}

// --------------------------------------------------------------- wire types

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SkillVersionView {
    pub version: String,
    pub sha256: String,
    pub size: i64,
    pub signature: String,
    pub key_id: String,
    pub commit: String,
    pub published_at: DateTime<Utc>,
    pub yanked: bool,
}

impl From<&VersionRecord> for SkillVersionView {
    fn from(v: &VersionRecord) -> Self {
        SkillVersionView {
            version: v.version.clone(),
            sha256: v.sha256.clone(),
            size: v.size,
            signature: v.signature.clone(),
            key_id: v.key_id.clone(),
            commit: v.commit.clone(),
            published_at: v.published_at,
            yanked: v.is_yanked(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CatalogEntry {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    pub policy: Policy,
    pub visibility: Visibility,
    pub team: Option<TeamRef>,
    pub current: SkillVersionView,
}

#[derive(Debug, Serialize)]
pub struct Catalog {
    pub skills: Vec<CatalogEntry>,
}

#[derive(Debug, Serialize)]
pub struct VersionList {
    pub versions: Vec<SkillVersionView>,
}

#[derive(Debug, Serialize)]
pub struct AdminSkillVersion {
    #[serde(flatten)]
    pub version: SkillVersionView,
    pub yank_reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InstallCount {
    pub version: String,
    pub devices: i64,
}

#[derive(Debug, Serialize)]
pub struct AdminSkill {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    pub policy: Policy,
    pub visibility: Visibility,
    pub team: Option<TeamRef>,
    pub versions: Vec<AdminSkillVersion>,
    pub installs: Vec<InstallCount>,
}

#[derive(Debug, Serialize)]
pub struct AdminSkillList {
    pub skills: Vec<AdminSkill>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    pub version: String,
    pub description: String,
    #[serde(default, alias = "icon_data_url")]
    pub icon_url: Option<String>,
    pub commit: String,
    pub sha256: String,
    pub key_id: String,
    pub signature: String,
    pub bundle_base64: String,
    #[serde(default)]
    pub visibility: Option<Visibility>,
    #[serde(default)]
    pub team_slug: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PublishResult {
    pub name: String,
    pub version: String,
    pub created: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledItem {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledReport {
    pub installed: Vec<InstalledItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    pub policy: Policy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YankRequest {
    pub reason: String,
}

// ---------------------------------------------------------------- service

pub struct SkillsService {
    store: Arc<dyn SkillStore>,
    clock: Arc<dyn Clock>,
    keys: TrustedKeys,
}

/// Newest non-yanked version (versions are newest first).
fn current(versions: &[VersionRecord]) -> Option<&VersionRecord> {
    versions.iter().find(|v| !v.is_yanked())
}

impl SkillsService {
    pub fn new(store: Arc<dyn SkillStore>, clock: Arc<dyn Clock>, keys: TrustedKeys) -> Self {
        SkillsService { store, clock, keys }
    }

    pub fn store(&self) -> &Arc<dyn SkillStore> {
        &self.store
    }

    pub async fn require_admin(&self, ctx: &AuthContext) -> Result<(), ApiError> {
        match self.store.user_role(ctx.user_id).await? {
            Role::Admin => Ok(()),
            Role::Member => Err(ApiError::new(ErrorCode::Forbidden)),
        }
    }

    pub async fn authenticate_publisher(&self, token: &str) -> Result<PublisherToken, ApiError> {
        if !token.starts_with(PUBLISHER_TOKEN_PREFIX) || token.len() > 128 {
            return Err(ApiError::new(ErrorCode::InvalidToken));
        }
        self.store
            .find_active_publisher_token(&crate::crypto::token_digest(token))
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::InvalidToken))
    }

    pub async fn catalog_for_user(&self, user_id: Uuid) -> Result<Catalog, ApiError> {
        let mut skills = Vec::new();
        for s in self.store.list_skills_for_user(user_id).await? {
            let versions = self.store.list_versions(&s.name).await?;
            if let Some(cur) = current(&versions) {
                let team = match s.team_id {
                    Some(tid) => self.store.resolve_team_ref(tid).await?,
                    None => None,
                };
                skills.push(CatalogEntry {
                    name: s.name,
                    display_name: s.display_name,
                    description: s.description,
                    icon_url: s.icon_url,
                    policy: s.policy,
                    visibility: s.visibility,
                    team,
                    current: cur.into(),
                });
            }
        }
        Ok(Catalog { skills })
    }

    pub async fn versions_for_user(
        &self,
        user_id: Uuid,
        name: &str,
    ) -> Result<VersionList, ApiError> {
        let not_found = || ApiError::new(ErrorCode::SkillNotFound);
        if !valid_skill_name(name)
            || self
                .store
                .get_skill_for_user(user_id, name)
                .await?
                .is_none()
        {
            return Err(not_found());
        }
        let versions = self.store.list_versions(name).await?;
        Ok(VersionList {
            versions: versions.iter().map(Into::into).collect(),
        })
    }

    pub async fn bundle_for_user(
        &self,
        user_id: Uuid,
        name: &str,
        version: &str,
    ) -> Result<(String, Vec<u8>), ApiError> {
        let not_found = || ApiError::new(ErrorCode::SkillNotFound);
        if !valid_skill_name(name) || !valid_version(version) {
            return Err(not_found());
        }
        if self
            .store
            .get_skill_for_user(user_id, name)
            .await?
            .is_none()
        {
            return Err(not_found());
        }
        let (meta, bytes) = self
            .store
            .get_bundle(name, version)
            .await?
            .ok_or_else(not_found)?;
        if meta.is_yanked() {
            return Err(ApiError::new(ErrorCode::VersionYanked));
        }
        Ok((meta.sha256, bytes))
    }

    pub async fn report_installed(
        &self,
        ctx: &AuthContext,
        report: &InstalledReport,
    ) -> Result<(), ApiError> {
        if report.installed.len() > MAX_REPORTED_SKILLS
            || report
                .installed
                .iter()
                .any(|i| !valid_skill_name(&i.name) || !valid_version(&i.version))
        {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        let mut seen = std::collections::BTreeMap::new();
        for i in &report.installed {
            seen.insert(i.name.clone(), i.version.clone());
        }
        let items: Vec<(String, String)> = seen.into_iter().collect();
        self.store
            .replace_device_skills(ctx.device_id, &items, self.clock.now())
            .await?;
        Ok(())
    }

    pub async fn publish(
        &self,
        token: &PublisherToken,
        req: PublishRequest,
    ) -> Result<PublishResult, ApiError> {
        let bad = || ApiError::new(ErrorCode::InvalidRequest);
        let description = req.description.trim();
        let display_name = normalize_display_name(req.display_name)?;
        let icon_url = normalize_icon_url(req.icon_url)?;
        if !valid_skill_name(&req.name)
            || !valid_version(&req.version)
            || !valid_commit(&req.commit)
            || !valid_key_id(&req.key_id)
            || !valid_sha256(&req.sha256)
            || description.is_empty()
            || description.chars().count() > 1024
        {
            return Err(bad());
        }

        // Resolve target visibility & team scope. Defaults to `team` (safe-by-default).
        let visibility = req.visibility.unwrap_or(Visibility::Team);
        let team_id = match visibility {
            Visibility::Public => {
                if req.team_slug.is_some() {
                    return Err(bad());
                }
                if !token.allow_public {
                    return Err(ApiError::new(ErrorCode::Forbidden));
                }
                None
            }
            Visibility::Team => {
                let target = if let Some(slug) = req.team_slug.as_deref() {
                    self.store
                        .resolve_team_id_by_slug(slug.trim())
                        .await?
                        .ok_or_else(bad)?
                } else {
                    token.allowed_team_id.unwrap_or(FOUNDERS_TEAM_ID)
                };
                if let Some(allowed) = token.allowed_team_id {
                    if allowed != target {
                        return Err(ApiError::new(ErrorCode::Forbidden));
                    }
                }
                Some(target)
            }
        };

        // Size check before decoding: base64 expands by 4/3.
        if req.bundle_base64.len() > MAX_BUNDLE_BYTES.div_ceil(3) * 4 {
            return Err(ApiError::new(ErrorCode::InvalidBundle));
        }
        let bundle = STANDARD
            .decode(req.bundle_base64.as_bytes())
            .map_err(|_| ApiError::new(ErrorCode::InvalidBundle))?;
        if bundle.is_empty() || bundle.len() > MAX_BUNDLE_BYTES || sha256_hex(&bundle) != req.sha256
        {
            return Err(ApiError::new(ErrorCode::InvalidBundle));
        }
        let message = signed_message(&req.name, &req.version, &req.sha256);
        if !self
            .keys
            .verify(&req.key_id, message.as_bytes(), &req.signature)
        {
            tracing::warn!(skill = %req.name, version = %req.version, key_id = %req.key_id, "publish rejected: signature");
            return Err(ApiError::new(ErrorCode::InvalidSignature));
        }
        let now = self.clock.now();
        let outcome = self
            .store
            .publish_version(
                NewVersion {
                    publisher: Some((token.id, token.allowed_team_id)),
                    name: req.name.clone(),
                    display_name,
                    description: description.to_string(),
                    icon_url,
                    visibility,
                    team_id,
                    version: VersionRecord {
                        version: req.version.clone(),
                        sha256: req.sha256.clone(),
                        size: bundle.len() as i64,
                        signature: req.signature.clone(),
                        key_id: req.key_id.clone(),
                        commit: req.commit.clone(),
                        published_at: now,
                        yanked_at: None,
                        yank_reason: None,
                    },
                    bundle,
                },
                now,
            )
            .await?;
        match outcome {
            PublishOutcome::Created => {
                tracing::info!(
                    skill = %req.name,
                    version = %req.version,
                    visibility = visibility.as_str(),
                    "skill version published"
                );
            }
            PublishOutcome::Unchanged => {
                tracing::info!(skill = %req.name, version = %req.version, "publish skipped: unchanged");
            }
            PublishOutcome::Conflict => return Err(ApiError::new(ErrorCode::VersionExists)),
            PublishOutcome::OwnershipConflict => return Err(ApiError::new(ErrorCode::Forbidden)),
        }
        Ok(PublishResult {
            name: req.name,
            version: req.version,
            created: outcome == PublishOutcome::Created,
        })
    }

    pub async fn admin_list(&self) -> Result<AdminSkillList, ApiError> {
        let mut skills = Vec::new();
        for s in self.store.list_skills().await? {
            let versions = self.store.list_versions(&s.name).await?;
            let installs = self.store.install_counts(&s.name).await?;
            let team = match s.team_id {
                Some(tid) => self.store.resolve_team_ref(tid).await?,
                None => None,
            };
            skills.push(AdminSkill {
                name: s.name,
                display_name: s.display_name,
                description: s.description,
                icon_url: s.icon_url,
                policy: s.policy,
                visibility: s.visibility,
                team,
                versions: versions
                    .iter()
                    .map(|v| AdminSkillVersion {
                        version: v.into(),
                        yank_reason: v.yank_reason.clone(),
                    })
                    .collect(),
                installs: installs
                    .into_iter()
                    .map(|(version, devices)| InstallCount { version, devices })
                    .collect(),
            });
        }
        Ok(AdminSkillList { skills })
    }

    pub async fn set_policy(&self, name: &str, policy: Policy) -> Result<(), ApiError> {
        if valid_skill_name(name) && self.store.set_policy(name, policy).await? {
            tracing::info!(skill = %name, policy = policy.as_str(), "skill policy changed");
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::NotFound))
        }
    }

    pub async fn set_yanked(
        &self,
        name: &str,
        version: &str,
        reason: Option<&str>,
    ) -> Result<(), ApiError> {
        if let Some(r) = reason {
            let r = r.trim();
            if r.is_empty() || r.chars().count() > 500 {
                return Err(ApiError::new(ErrorCode::InvalidRequest));
            }
        }
        let reason = reason.map(str::trim);
        if valid_skill_name(name)
            && valid_version(version)
            && self
                .store
                .set_yanked(name, version, reason, self.clock.now())
                .await?
        {
            tracing::info!(skill = %name, version = %version, yanked = reason.is_some(), "skill version yank state changed");
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::NotFound))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn names_and_versions_follow_the_contract() {
        assert!(valid_skill_name("invoice-reimbursement"));
        assert!(valid_skill_name("k7"));
        assert!(!valid_skill_name("-lead"));
        assert!(!valid_skill_name("Upper"));
        assert!(!valid_skill_name("../x"));
        assert!(!valid_skill_name(&"a".repeat(65)));
        assert!(valid_version("20261202-a1b2c3d"));
        assert!(valid_version("1.2.3"));
        assert!(!valid_version(".hidden"));
        assert!(!valid_version("a/b"));
    }

    #[test]
    fn signatures_verify_only_for_the_exact_message_and_key() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert(
            "k1".to_string(),
            STANDARD.encode(sk.verifying_key().to_bytes()),
        );
        let trusted = TrustedKeys::from_base64(&keys).unwrap();
        let msg = signed_message("skill", "1", &"a".repeat(64));
        let sig = STANDARD.encode(sk.sign(msg.as_bytes()).to_bytes());
        assert!(trusted.verify("k1", msg.as_bytes(), &sig));
        assert!(!trusted.verify("k2", msg.as_bytes(), &sig));
        let other = signed_message("skill", "2", &"a".repeat(64));
        assert!(!trusted.verify("k1", other.as_bytes(), &sig));
        assert!(!trusted.verify("k1", msg.as_bytes(), "not-base64!"));
        assert!(!trusted.verify("k1", msg.as_bytes(), &STANDARD.encode([0u8; 64])));
    }

    #[test]
    fn signed_message_is_line_oriented_and_tagged() {
        assert_eq!(
            signed_message("a", "1", "ff"),
            "agenteam-skill-bundle-v1\na\n1\nff\n"
        );
    }

    #[test]
    fn bad_keys_are_rejected() {
        let mut keys = BTreeMap::new();
        keys.insert("k".to_string(), "AAAA".to_string());
        assert!(TrustedKeys::from_base64(&keys).is_err());
        let mut keys = BTreeMap::new();
        keys.insert("bad id!".to_string(), STANDARD.encode([1u8; 32]));
        assert!(TrustedKeys::from_base64(&keys).is_err());
    }

    #[test]
    fn display_name_validation_trims_and_rejects_bad_inputs() {
        assert_eq!(normalize_display_name(None).unwrap(), None);
        assert_eq!(
            normalize_display_name(Some("  麻醉科排班系统  ".to_string())).unwrap(),
            Some("麻醉科排班系统".to_string())
        );
        assert_eq!(
            normalize_display_name(Some("中".repeat(64))).unwrap(),
            Some("中".repeat(64))
        );
        assert!(normalize_display_name(Some("   ".to_string())).is_err());
        assert!(normalize_display_name(Some("中".repeat(65))).is_err());
        assert!(normalize_display_name(Some("bad\nname".to_string())).is_err());
        assert!(normalize_display_name(Some("bad\x00name".to_string())).is_err());
    }

    #[test]
    fn icon_url_validation_enforces_allowlist_and_limits() {
        assert_eq!(normalize_icon_url(None).unwrap(), None);
        let b64 = STANDARD.encode(b"icon-bytes");
        for mime in ["image/png", "image/svg+xml", "image/webp", "image/jpeg"] {
            let uri = format!("data:{mime};base64,{b64}");
            assert_eq!(
                normalize_icon_url(Some(format!("  {uri}  "))).unwrap(),
                Some(uri)
            );
        }
        let https = "https://cdn.example.com/icons/pbs.png".to_string();
        assert_eq!(
            normalize_icon_url(Some(https.clone())).unwrap(),
            Some(https)
        );

        // Reject disallowed schemes, MIME types, invalid base64, and oversize values.
        for bad in [
            "",
            "   ",
            "http://cdn.example.com/icon.png",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:image/gif;base64,R0lGODlhAQABAAAAACw=",
            "data:text/html;base64,PHNjcmlwdD4=",
            "data:image/svg+xml,<svg/>",
            "data:image/png;base64,",
            "data:image/png;base64,!!!not-base64!!!",
            "https://cdn.example.com/has space.png",
            "https://",
        ] {
            assert!(
                normalize_icon_url(Some(bad.to_string())).is_err(),
                "expected reject for {bad:?}"
            );
        }
        let oversize_data = format!(
            "data:image/png;base64,{}",
            STANDARD.encode(vec![1u8; 49 * 1024])
        );
        assert!(oversize_data.len() > MAX_SKILL_ICON_DATA_URL_BYTES);
        assert!(normalize_icon_url(Some(oversize_data)).is_err());

        let oversize_https = format!("https://example.com/{}", "a".repeat(2040));
        assert!(oversize_https.len() > MAX_SKILL_ICON_HTTPS_URL_BYTES);
        assert!(normalize_icon_url(Some(oversize_https)).is_err());
    }
}
