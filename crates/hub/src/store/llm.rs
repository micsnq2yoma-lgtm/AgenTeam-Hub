//! Organization LLM gateway persistence: encrypted upstreams, the model
//! allowlist, quota policy and the numeric usage ledger.
//!
//! Every type here is metadata only. Nothing in this module may carry prompt or
//! completion text — the tables in migration `0009` have no text payload columns
//! and this interface must not grow one.

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use uuid::Uuid;

use super::StoreResult;

/// Default per-member daily ceiling (¥50.00).
pub const DEFAULT_MEMBER_DAILY_CAP_MICRO: i64 = 50_000_000;
/// Default whole-team daily circuit breaker (¥200.00).
pub const DEFAULT_TEAM_DAILY_CAP_MICRO: i64 = 200_000_000;
pub const DEFAULT_MEMBER_MAX_CONCURRENT: i16 = 3;
pub const DEFAULT_MEMBER_RPM_LIMIT: i16 = 20;

/// Four-dimensional token prices in micro-CNY per million tokens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LlmPrices {
    pub input_per_1m_micro: i64,
    pub cache_read_per_1m_micro: i64,
    pub cache_write_per_1m_micro: i64,
    pub output_per_1m_micro: i64,
}

/// How a domestic primary route may fall back to an overseas backup route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HybridFailoverMode {
    #[default]
    StrictSingle,
    FailoverToBackup,
}

impl HybridFailoverMode {
    pub fn as_str(self) -> &'static str {
        match self {
            HybridFailoverMode::StrictSingle => "strict_single",
            HybridFailoverMode::FailoverToBackup => "failover_to_backup",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "strict_single" => Some(HybridFailoverMode::StrictSingle),
            "failover_to_backup" => Some(HybridFailoverMode::FailoverToBackup),
            _ => None,
        }
    }
}

/// Quota and anti-abuse policy for one team. `None` means "no ceiling".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmPolicy {
    pub member_daily_cap_micro: i64,
    pub member_monthly_cap_micro: Option<i64>,
    pub team_daily_cap_micro: i64,
    pub team_monthly_cap_micro: Option<i64>,
    pub member_max_concurrent: i16,
    pub member_rpm_limit: i16,
    pub require_device_pop: bool,
    pub hide_reasoning_effort: bool,
    pub allowed_reasoning_efforts: Option<Vec<String>>,
    pub default_reasoning_effort: Option<String>,
    pub hybrid_failover_mode: HybridFailoverMode,
}

impl Default for LlmPolicy {
    fn default() -> Self {
        LlmPolicy {
            member_daily_cap_micro: DEFAULT_MEMBER_DAILY_CAP_MICRO,
            member_monthly_cap_micro: None,
            team_daily_cap_micro: DEFAULT_TEAM_DAILY_CAP_MICRO,
            team_monthly_cap_micro: None,
            member_max_concurrent: DEFAULT_MEMBER_MAX_CONCURRENT,
            member_rpm_limit: DEFAULT_MEMBER_RPM_LIMIT,
            require_device_pop: true,
            hide_reasoning_effort: false,
            allowed_reasoning_efforts: None,
            default_reasoning_effort: None,
            hybrid_failover_mode: HybridFailoverMode::StrictSingle,
        }
    }
}

impl LlmPolicy {
    /// Validate operator input before it reaches the database.
    pub fn validate(&self) -> StoreResult<()> {
        anyhow::ensure!(
            self.member_daily_cap_micro > 0 && self.team_daily_cap_micro > 0,
            "daily caps must be positive"
        );
        anyhow::ensure!(
            self.member_monthly_cap_micro.is_none_or(|v| v > 0)
                && self.team_monthly_cap_micro.is_none_or(|v| v > 0),
            "monthly caps must be positive or unset"
        );
        anyhow::ensure!(
            (1..=8).contains(&self.member_max_concurrent),
            "member_max_concurrent must be 1..=8"
        );
        anyhow::ensure!(
            (1..=600).contains(&self.member_rpm_limit),
            "member_rpm_limit must be 1..=600"
        );
        anyhow::ensure!(
            self.allowed_reasoning_efforts
                .as_deref()
                .is_none_or(|v| crate::llm::effort::canonical_subset(v).is_some()),
            "allowed_reasoning_efforts must be a non-empty subset of low/medium/high/xhigh/max"
        );
        anyhow::ensure!(
            self.default_reasoning_effort
                .as_deref()
                .is_none_or(|v| crate::llm::effort::rank(v).is_some()),
            "default_reasoning_effort must be one of low/medium/high/xhigh/max"
        );
        Ok(())
    }
}

/// How a request's cost was determined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementKind {
    /// Authoritative `message_delta.usage` (or a non-stream body) was received.
    Exact,
    /// The client disconnected or the upstream stalled before the final usage
    /// frame; the cost is a conservative estimate from emitted bytes.
    AbortedEstimated,
    /// The upstream failed before producing a usable response.
    UpstreamError,
}

impl SettlementKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SettlementKind::Exact => "exact",
            SettlementKind::AbortedEstimated => "aborted_estimated",
            SettlementKind::UpstreamError => "upstream_error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(SettlementKind::Exact),
            "aborted_estimated" => Some(SettlementKind::AbortedEstimated),
            "upstream_error" => Some(SettlementKind::UpstreamError),
            _ => None,
        }
    }
}

/// Token counts and integer micro-CNY cost. All fields are additive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LlmUsageTotals {
    pub request_count: i64,
    pub input_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub output_tokens: i64,
    pub cost_micro_cny: i64,
}

/// A stored upstream credential (still encrypted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmUpstreamRow {
    pub id: Uuid,
    pub team_id: Uuid,
    pub vendor: String,
    pub protocol: String,
    pub base_url: String,
    pub key_version: i16,
    pub key_nonce: Vec<u8>,
    pub encrypted_api_key: Vec<u8>,
    pub key_hint: String,
    pub enabled: bool,
}

/// An upstream credential about to be written.
#[derive(Clone, Debug)]
pub struct NewLlmUpstream<'a> {
    pub team_id: Uuid,
    pub vendor: &'a str,
    pub protocol: &'a str,
    pub base_url: &'a str,
    pub key_version: i16,
    pub key_nonce: &'a [u8],
    pub encrypted_api_key: &'a [u8],
    pub key_hint: &'a str,
}

/// A model whitelisted for one team, joined with its upstream routing data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmModelRow {
    pub team_id: Uuid,
    pub model_id: String,
    pub upstream_id: Uuid,
    pub display_name: String,
    pub vendor: String,
    pub protocol: String,
    pub base_url: String,
    pub context_window: i32,
    pub max_output_tokens: i32,
    pub supports_vision: bool,
    pub supports_thinking: bool,
    pub is_default: bool,
    pub sort_order: i16,
    pub prices: LlmPrices,
    pub enabled: bool,
    /// Binding rank: smaller is preferred (primary = 1, backup = 2, legacy = 0).
    pub priority_rank: i32,
    /// Per-model overrides; `None` inherits the organization policy.
    pub hide_reasoning_effort: Option<bool>,
    pub allowed_reasoning_efforts: Option<Vec<String>>,
    pub default_reasoning_effort: Option<String>,
}

/// A model about to be written. `upstream_id` is resolved by the caller.
#[derive(Clone, Debug)]
pub struct NewLlmModel<'a> {
    pub team_id: Uuid,
    pub model_id: &'a str,
    pub upstream_id: Uuid,
    pub display_name: &'a str,
    pub vendor: &'a str,
    pub context_window: i32,
    pub max_output_tokens: i32,
    pub supports_vision: bool,
    pub supports_thinking: bool,
    pub is_default: bool,
    pub sort_order: i16,
    pub prices: LlmPrices,
    pub enabled: bool,
}

/// Membership view used to authorize one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmOrgRef {
    pub icon: crate::icons::Meta,
    pub team_id: Uuid,
    pub slug: String,
    pub name: String,
    pub joined_at: DateTime<Utc>,
}

/// One organization in `GET /v1/me/llm-catalog`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmOrgCatalog {
    pub org: LlmOrgRef,
    pub models: Vec<LlmModelRow>,
}

/// One settled request, ready to be folded into the ledger.
#[derive(Clone, Debug)]
pub struct LlmUsageRecord {
    pub intent_id: Option<Uuid>,
    pub team_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub model_id: String,
    pub usage_day: NaiveDate,
    pub settlement: SettlementKind,
    pub status_code: i16,
    pub totals: LlmUsageTotals,
    pub latency_ms: i32,
    pub stream: bool,
}

/// Per-member, per-model usage for operator statistics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmUsageBreakdownRow {
    pub user_id: Uuid,
    pub model_id: String,
    pub totals: LlmUsageTotals,
}

#[async_trait]
pub trait LlmStore: Send + Sync {
    async fn llm_route(
        &self,
        team: Uuid,
        model: &str,
    ) -> StoreResult<Option<super::gateway::Route>>;
    /// Active routes for one public model ordered by preference (primary first,
    /// then backup). Used by `failover_to_backup`.
    async fn llm_routes(&self, team: Uuid, model: &str) -> StoreResult<Vec<super::gateway::Route>>;
    async fn llm_reserve(
        &self,
        req: &super::gateway::Admission<'_>,
    ) -> StoreResult<Result<super::gateway::Hold, &'static str>>;
    /// Insert or replace the credential for `(team, vendor, protocol)`.
    async fn llm_put_upstream(&self, upstream: &NewLlmUpstream<'_>) -> StoreResult<Uuid>;
    async fn llm_get_upstream(
        &self,
        team_id: Uuid,
        vendor: &str,
        protocol: &str,
    ) -> StoreResult<Option<LlmUpstreamRow>>;
    async fn llm_list_upstreams(&self, team_id: Uuid) -> StoreResult<Vec<LlmUpstreamRow>>;

    /// Insert or replace one model allowlist entry.
    async fn llm_put_model(&self, model: &NewLlmModel<'_>) -> StoreResult<()>;
    async fn llm_list_models(&self, team_id: Uuid) -> StoreResult<Vec<LlmModelRow>>;
    /// Enabled model joined with an enabled upstream, or `None`.
    async fn llm_get_model(
        &self,
        team_id: Uuid,
        model_id: &str,
    ) -> StoreResult<Option<LlmModelRow>>;

    async fn llm_put_policy(
        &self,
        team_id: Uuid,
        policy: &LlmPolicy,
        now: DateTime<Utc>,
    ) -> StoreResult<()>;
    /// Stored policy, or the safe defaults when the team never configured one.
    async fn llm_get_policy(&self, team_id: Uuid) -> StoreResult<LlmPolicy>;

    /// The user's active membership of `slug`, or `None` if not a member.
    async fn llm_member_org(&self, user_id: Uuid, slug: &str) -> StoreResult<Option<LlmOrgRef>>;
    /// Organizations the user belongs to that have at least one enabled model
    /// behind an enabled upstream.
    async fn llm_user_catalog(&self, user_id: Uuid) -> StoreResult<Vec<LlmOrgCatalog>>;

    /// Sum of the ledger between `from` and `to` (inclusive). `user_id = None`
    /// aggregates the whole team.
    async fn llm_usage_totals(
        &self,
        team_id: Uuid,
        user_id: Option<Uuid>,
        from: NaiveDate,
        to: NaiveDate,
    ) -> StoreResult<LlmUsageTotals>;
    async fn llm_usage_breakdown(
        &self,
        team_id: Uuid,
        day: NaiveDate,
    ) -> StoreResult<Vec<LlmUsageBreakdownRow>>;

    /// Fold one settled request into the daily ledger and append the audit event.
    async fn llm_record_usage(&self, record: &LlmUsageRecord) -> StoreResult<()>;

    /// Active Ed25519 public key registered for this user's device.
    async fn llm_device_pubkey(
        &self,
        user_id: Uuid,
        device_id: Uuid,
    ) -> StoreResult<Option<Vec<u8>>>;
}
