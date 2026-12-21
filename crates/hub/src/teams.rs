//! Multi-tenant teams and rotatable HMAC-hashed team join codes.
//!
//! Security model:
//! * Team join codes carry 60 bits of entropy (12 chars from an unambiguous
//!   32-character alphabet formatted `XXXX-XXXX-XXXX`).
//! * Only `HMAC-SHA256(pepper, "team-code\0" || normalized)` is persisted in
//!   `team_join_codes.code_hash`; leaked codes can be revoked or rotated at any
//!   time without affecting existing team members or published skills.
//! * `POST /v1/teams/join` enforces strict per-user and per-IP failure rate
//!   limits (5 failures/hour) to make brute force mathematically infeasible.

use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use crate::api::SpeechQuotaView;
use crate::clock::Clock;
use crate::error::{ApiError, ErrorCode};
use crate::service::AuthContext;
use crate::store::{JoinTeamOutcome, LeaveTeamOutcome, Store};

/// Fixed UUID for the default `founders` team created by migration 0007.
pub const FOUNDERS_TEAM_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001);
pub const FOUNDERS_TEAM_SLUG: &str = "founders";
pub const FOUNDERS_TEAM_NAME: &str = "核心团队";
pub const FOUNDERS_SPEECH_DAILY_MINUTES: i32 = 120;
pub const FOUNDERS_SPEECH_MONTHLY_MINUTES: i32 = 1800;

/// 32-character unambiguous alphabet (omits `0/O/1/I`), yielding 5 bits/char.
const TEAM_CODE_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const TEAM_CODE_CHARS: usize = 12;
const TEAM_JOIN_FAIL_CAP_PER_HOUR: u32 = 5;
const TEAM_JOIN_FAIL_WINDOW_SECS: i64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeamRole {
    Owner,
    Admin,
    Member,
}

impl TeamRole {
    pub fn as_str(self) -> &'static str {
        match self {
            TeamRole::Owner => "owner",
            TeamRole::Admin => "admin",
            TeamRole::Member => "member",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(TeamRole::Owner),
            "admin" => Some(TeamRole::Admin),
            "member" => Some(TeamRole::Member),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Team {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub speech_daily_minutes: i32,
    pub speech_monthly_minutes: i32,
    pub created_at: DateTime<Utc>,
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamRef {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
}

impl From<&Team> for TeamRef {
    fn from(t: &Team) -> Self {
        TeamRef {
            id: t.id,
            slug: t.slug.clone(),
            name: t.name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamMembershipSummary {
    #[serde(flatten, default)]
    pub icon: crate::icons::Meta,
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub role: TeamRole,
    pub joined_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamMemberRecord {
    pub team_id: Uuid,
    pub user_id: Uuid,
    pub role: TeamRole,
    pub joined_via_code_id: Option<Uuid>,
    pub joined_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamJoinCode {
    pub id: Uuid,
    pub team_id: Uuid,
    pub code_prefix: String,
    pub max_uses: Option<i32>,
    pub uses_count: i32,
    pub note: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl TeamJoinCode {
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none()
            && self.expires_at.is_none_or(|e| e > now)
            && self.max_uses.is_none_or(|m| self.uses_count < m)
    }
}

/// Validate a stable team slug (`^[a-z0-9][a-z0-9-]{1,31}$`).
pub fn valid_team_slug(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Validate a team display name (1–48 chars, no control chars).
pub fn valid_team_name(s: &str) -> bool {
    let t = s.trim();
    let count = t.chars().count();
    (1..=48).contains(&count) && !t.chars().any(char::is_control)
}

/// Generate a fresh 60-bit team join code formatted as `XXXX-XXXX-XXXX`.
pub fn generate_team_code() -> String {
    let mut rng = OsRng;
    let mut raw = String::with_capacity(TEAM_CODE_CHARS + 2);
    for i in 0..TEAM_CODE_CHARS {
        if i > 0 && i % 4 == 0 {
            raw.push('-');
        }
        let idx = rng.gen_range(0..TEAM_CODE_ALPHABET.len());
        raw.push(char::from(TEAM_CODE_ALPHABET[idx]));
    }
    raw
}

/// Strip hyphens/whitespace and uppercase a user-supplied team code. Returns
/// `None` if the normalized string does not have 12 valid alphabet characters.
pub fn normalize_team_code(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() != TEAM_CODE_CHARS {
        return None;
    }
    if !cleaned.bytes().all(|b| TEAM_CODE_ALPHABET.contains(&b)) {
        return None;
    }
    Some(cleaned)
}

pub fn team_code_prefix(normalized: &str) -> String {
    normalized.chars().take(4).collect()
}

pub fn hash_team_code(pepper: &[u8], normalized: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(b"team-code\0");
    mac.update(normalized.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinTeamRequest {
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JoinTeamResponse {
    pub team: TeamMembershipSummary,
    pub teams: Vec<TeamMembershipSummary>,
    pub speech_quota: SpeechQuotaView,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTeamRequest {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub speech_daily_minutes: i32,
    #[serde(default)]
    pub speech_monthly_minutes: i32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTeamCodeRequest {
    #[serde(default)]
    pub max_uses: Option<i32>,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreatedTeamCodeResponse {
    pub code: String,
    pub record: TeamJoinCode,
}

pub struct TeamService {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    pepper: Vec<u8>,
}

impl TeamService {
    pub fn new(store: Arc<dyn Store>, clock: Arc<dyn Clock>, pepper: Vec<u8>) -> Self {
        TeamService {
            store,
            clock,
            pepper,
        }
    }

    pub async fn join_team(
        &self,
        ctx: &AuthContext,
        ip: IpAddr,
        raw_code: &str,
    ) -> Result<JoinTeamResponse, ApiError> {
        let now = self.clock.now();
        let user_key = format!("team_join:fail:user:{}", ctx.user_id);
        let ip_key = format!("team_join:fail:ip:{ip}");

        for key in [&user_key, &ip_key] {
            if let Err(retry) = self
                .store
                .rate_bucket_check(key, TEAM_JOIN_FAIL_CAP_PER_HOUR, now)
                .await?
            {
                return Err(ApiError::retry_after(ErrorCode::RateLimited, retry));
            }
        }

        let Some(normalized) = normalize_team_code(raw_code) else {
            self.record_join_failure(&user_key, &ip_key, now).await?;
            return Err(ApiError::new(ErrorCode::InvalidTeamCode));
        };
        let code_hash = hash_team_code(&self.pepper, &normalized);

        match self
            .store
            .join_team_by_code(ctx.user_id, &code_hash, now)
            .await?
        {
            JoinTeamOutcome::Joined(summary) => {
                let teams = self.store.list_user_teams(ctx.user_id).await?;
                let limits = self.store.effective_speech_limits(ctx.user_id).await?;
                let speech_quota = SpeechQuotaView {
                    enabled: !limits.is_zero(),
                    daily_minutes: limits.daily_ms / 60_000,
                    monthly_minutes: limits.monthly_ms / 60_000,
                };
                tracing::info!(
                    user_id = %ctx.user_id,
                    team_id = %summary.id,
                    team_slug = %summary.slug,
                    "user joined team via join code"
                );
                Ok(JoinTeamResponse {
                    team: summary,
                    teams,
                    speech_quota,
                })
            }
            JoinTeamOutcome::AlreadyMember => Err(ApiError::new(ErrorCode::AlreadyTeamMember)),
            JoinTeamOutcome::InvalidCode => {
                self.record_join_failure(&user_key, &ip_key, now).await?;
                Err(ApiError::new(ErrorCode::InvalidTeamCode))
            }
        }
    }

    async fn record_join_failure(
        &self,
        user_key: &str,
        ip_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let window = Duration::seconds(TEAM_JOIN_FAIL_WINDOW_SECS);
        let _ = self
            .store
            .rate_bucket_hit(user_key, TEAM_JOIN_FAIL_CAP_PER_HOUR, window, now)
            .await?;
        let _ = self
            .store
            .rate_bucket_hit(ip_key, TEAM_JOIN_FAIL_CAP_PER_HOUR, window, now)
            .await?;
        Ok(())
    }

    pub async fn leave_team(&self, ctx: &AuthContext, team_id: Uuid) -> Result<(), ApiError> {
        match self.store.leave_team(ctx.user_id, team_id).await? {
            LeaveTeamOutcome::Left => {
                tracing::info!(user_id = %ctx.user_id, team_id = %team_id, "user left team");
                Ok(())
            }
            LeaveTeamOutcome::NotMember => Err(ApiError::new(ErrorCode::NotFound)),
            LeaveTeamOutcome::SoleOwner => Err(ApiError::new(ErrorCode::SoleTeamOwner)),
        }
    }

    pub async fn create_team(&self, req: CreateTeamRequest) -> Result<Team, ApiError> {
        let slug = req.slug.trim().to_ascii_lowercase();
        let name = req.name.trim();
        if !valid_team_slug(&slug)
            || !valid_team_name(name)
            || req.speech_daily_minutes < 0
            || req.speech_monthly_minutes < 0
        {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        let Some(team) = self
            .store
            .create_team(
                &slug,
                name,
                req.speech_daily_minutes,
                req.speech_monthly_minutes,
                self.clock.now(),
            )
            .await?
        else {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        };
        Ok(team)
    }

    pub async fn list_teams(&self) -> Result<Vec<Team>, ApiError> {
        Ok(self.store.list_teams().await?)
    }

    pub async fn create_code(
        &self,
        team_id: Uuid,
        req: CreateTeamCodeRequest,
    ) -> Result<CreatedTeamCodeResponse, ApiError> {
        if req.max_uses.is_some_and(|m| m <= 0) || req.expires_in_hours.is_some_and(|h| h <= 0) {
            return Err(ApiError::new(ErrorCode::InvalidRequest));
        }
        if self.store.get_team(team_id).await?.is_none() {
            return Err(ApiError::new(ErrorCode::NotFound));
        }
        let now = self.clock.now();
        let code = generate_team_code();
        let normalized = normalize_team_code(&code).expect("generated code is valid");
        let prefix = team_code_prefix(&normalized);
        let hash = hash_team_code(&self.pepper, &normalized);
        let expires_at = req.expires_in_hours.map(|h| now + Duration::hours(h));
        let record = self
            .store
            .create_team_join_code(
                team_id,
                &prefix,
                &hash,
                req.max_uses,
                req.note.as_deref(),
                expires_at,
                now,
            )
            .await?;
        Ok(CreatedTeamCodeResponse { code, record })
    }

    pub async fn list_codes(&self, team_id: Uuid) -> Result<Vec<TeamJoinCode>, ApiError> {
        if self.store.get_team(team_id).await?.is_none() {
            return Err(ApiError::new(ErrorCode::NotFound));
        }
        Ok(self.store.list_team_join_codes(team_id).await?)
    }

    pub async fn revoke_code(&self, team_id: Uuid, code_id: Uuid) -> Result<(), ApiError> {
        if self
            .store
            .revoke_team_join_code(team_id, code_id, self.clock.now())
            .await?
        {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::NotFound))
        }
    }

    pub async fn rotate_codes(
        &self,
        team_id: Uuid,
        req: CreateTeamCodeRequest,
    ) -> Result<CreatedTeamCodeResponse, ApiError> {
        if self.store.get_team(team_id).await?.is_none() {
            return Err(ApiError::new(ErrorCode::NotFound));
        }
        self.store
            .revoke_all_team_join_codes(team_id, self.clock.now())
            .await?;
        self.create_code(team_id, req).await
    }

    pub async fn list_members(&self, team_id: Uuid) -> Result<Vec<TeamMemberRecord>, ApiError> {
        if self.store.get_team(team_id).await?.is_none() {
            return Err(ApiError::new(ErrorCode::NotFound));
        }
        Ok(self.store.list_team_members(team_id).await?)
    }

    pub async fn remove_member(&self, team_id: Uuid, user_id: Uuid) -> Result<(), ApiError> {
        if self.store.remove_team_member(team_id, user_id).await? {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::NotFound))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_has_32_unique_unambiguous_chars() {
        let mut seen = std::collections::HashSet::new();
        for &b in TEAM_CODE_ALPHABET {
            assert!(seen.insert(b), "duplicate char {}", char::from(b));
            assert!(!matches!(b, b'0' | b'O' | b'1' | b'I'));
        }
        assert_eq!(seen.len(), 32);
    }

    #[test]
    fn generated_codes_normalize_and_hash_consistently() {
        let code = generate_team_code();
        assert_eq!(code.len(), 14);
        assert_eq!(&code[4..5], "-");
        assert_eq!(&code[9..10], "-");
        let n1 = normalize_team_code(&code).unwrap();
        let n2 = normalize_team_code(&code.to_ascii_lowercase().replace('-', " ")).unwrap();
        assert_eq!(n1, n2);
        assert_eq!(n1.len(), 12);
        assert_eq!(
            hash_team_code(b"pepper", &n1),
            hash_team_code(b"pepper", &n2)
        );
        assert_ne!(
            hash_team_code(b"pepper", &n1),
            hash_team_code(b"other", &n1)
        );
        assert!(normalize_team_code("0000-0000-0000").is_none());
        assert!(normalize_team_code("short").is_none());
    }

    #[test]
    fn slug_and_name_validation() {
        assert!(valid_team_slug("founders"));
        assert!(valid_team_slug("acme-dev-1"));
        assert!(!valid_team_slug("a"));
        assert!(!valid_team_slug("-bad"));
        assert!(!valid_team_slug("BadSlug"));
        assert!(valid_team_name("核心团队"));
        assert!(!valid_team_name("   "));
        assert!(!valid_team_name("bad\u{0007}name"));
    }
}
