//! The organization LLM gateway service: catalog projection, quota snapshots and
//! the shared HTTP client used to reach upstream `/v1/messages` endpoints.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::clock::Clock;
use crate::store::llm::{LlmModelRow, LlmOrgCatalog, LlmPolicy, LlmUsageTotals};
use crate::store::Store;

use super::runtime::LlmRuntime;
use super::vault::MasterKey;

/// East-eight offset used for every business day boundary.
pub fn shanghai_offset() -> FixedOffset {
    FixedOffset::east_opt(8 * 3600).expect("UTC+8 is a valid offset")
}

/// Business day (`Asia/Shanghai`) for a UTC instant.
pub fn shanghai_day(now: DateTime<Utc>) -> NaiveDate {
    now.with_timezone(&shanghai_offset()).date_naive()
}

/// First day of the business month containing `day`.
pub fn month_start(day: NaiveDate) -> NaiveDate {
    day.with_day(1).expect("every month has a first day")
}

/// Tunables that come from `[llm]` in the config file.
#[derive(Clone, Copy, Debug)]
pub struct LlmSettings {
    pub connect_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub total_timeout: Duration,
    pub max_body_bytes: usize,
}

impl Default for LlmSettings {
    fn default() -> Self {
        LlmSettings {
            connect_timeout: Duration::from_secs(10),
            stream_idle_timeout: Duration::from_secs(90),
            total_timeout: Duration::from_secs(600),
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

/// `GET /v1/me/llm-catalog` body.
#[derive(Debug, Serialize)]
pub struct CatalogResponse {
    pub orgs: Vec<CatalogOrg>,
}

#[derive(Debug, Serialize)]
pub struct CatalogOrg {
    #[serde(flatten)]
    pub icon: crate::icons::Meta,
    pub team_id: Uuid,
    pub slug: String,
    pub name: String,
    pub joined_at: DateTime<Utc>,
    pub quota: QuotaView,
    pub models: Vec<CatalogModel>,
}

#[derive(Debug, Serialize)]
pub struct CatalogModel {
    pub model_id: String,
    pub display_name: String,
    pub vendor: String,
    pub protocol: String,
    pub context_window: i32,
    pub max_output_tokens: i32,
    pub supports_vision: bool,
    pub supports_thinking: bool,
    pub is_default: bool,
    pub sort_order: i16,
    pub hide_reasoning_effort: bool,
    pub supported_reasoning_efforts: Option<Vec<String>>,
    pub default_reasoning_effort: Option<String>,
}

/// Derive the public vendor label from the model family, never from the
/// upstream endpoint vendor (which would leak the routing channel).
pub fn model_family_vendor(model_id: &str, display_name: &str) -> String {
    let hay = format!("{model_id} {display_name}").to_ascii_lowercase();
    const FAMILIES: [(&str, &[&str]); 9] = [
        ("anthropic", &["claude"]),
        ("google", &["gemini", "gemma"]),
        ("openai", &["gpt", "chatgpt", "openai", "o1-", "o3-", "o4-"]),
        ("deepseek", &["deepseek"]),
        ("qwen", &["qwen", "qwq"]),
        ("glm", &["glm", "chatglm", "zhipu"]),
        ("kimi", &["kimi", "moonshot"]),
        ("minimax", &["minimax"]),
        ("xai", &["grok", "xai"]),
    ];
    for (vendor, needles) in FAMILIES {
        if needles.iter().any(|n| hay.contains(n)) {
            return vendor.to_string();
        }
    }
    String::new()
}

impl CatalogModel {
    pub fn from_policy(model: &LlmModelRow, policy: &LlmPolicy) -> Self {
        let hidden = model
            .hide_reasoning_effort
            .unwrap_or(policy.hide_reasoning_effort);
        let allowed = model
            .allowed_reasoning_efforts
            .as_deref()
            .or(policy.allowed_reasoning_efforts.as_deref())
            .and_then(super::effort::canonical_subset);
        let supported = if hidden { Some(Vec::new()) } else { allowed };
        let default = model
            .default_reasoning_effort
            .clone()
            .or_else(|| policy.default_reasoning_effort.clone());
        CatalogModel {
            model_id: model.model_id.clone(),
            display_name: model.display_name.clone(),
            vendor: model_family_vendor(&model.model_id, &model.display_name),
            protocol: model.protocol.clone(),
            context_window: model.context_window,
            max_output_tokens: model.max_output_tokens,
            supports_vision: model.supports_vision,
            supports_thinking: model.supports_thinking,
            is_default: model.is_default,
            sort_order: model.sort_order,
            hide_reasoning_effort: hidden,
            supported_reasoning_efforts: supported,
            default_reasoning_effort: default,
        }
    }
}

/// The quota block of one organization in the catalog.
#[derive(Debug, Serialize)]
pub struct QuotaView {
    pub currency: &'static str,
    pub day: NaiveDate,
    pub member_daily_used_micro: i64,
    pub member_daily_cap_micro: i64,
    pub member_daily_used_pct: f64,
    pub team_daily_used_micro: i64,
    pub team_daily_cap_micro: i64,
    pub team_daily_used_pct: f64,
    pub exhausted: bool,
    pub exhausted_scope: Option<&'static str>,
}

/// Which ceiling a member has reached, in evaluation order.
pub const SCOPE_MEMBER_DAILY: &str = "member_daily";
pub const SCOPE_TEAM_DAILY: &str = "team_daily";
pub const SCOPE_MEMBER_MONTHLY: &str = "member_monthly";
pub const SCOPE_TEAM_MONTHLY: &str = "team_monthly";

/// Live quota numbers for one member in one organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaState {
    pub member_daily_used_micro: i64,
    pub team_daily_used_micro: i64,
    pub member_daily_cap_micro: i64,
    pub team_daily_cap_micro: i64,
    pub exhausted_scope: Option<&'static str>,
}

impl QuotaState {
    pub fn exhausted(&self) -> bool {
        self.exhausted_scope.is_some()
    }

    pub fn to_view(&self, day: NaiveDate) -> QuotaView {
        QuotaView {
            currency: "CNY",
            day,
            member_daily_used_micro: self.member_daily_used_micro,
            member_daily_cap_micro: self.member_daily_cap_micro,
            member_daily_used_pct: percent(
                self.member_daily_used_micro,
                self.member_daily_cap_micro,
            ),
            team_daily_used_micro: self.team_daily_used_micro,
            team_daily_cap_micro: self.team_daily_cap_micro,
            team_daily_used_pct: percent(self.team_daily_used_micro, self.team_daily_cap_micro),
            exhausted: self.exhausted(),
            exhausted_scope: self.exhausted_scope,
        }
    }
}

fn percent(used: i64, cap: i64) -> f64 {
    if cap <= 0 {
        return 0.0;
    }
    let pct = (used as f64 / cap as f64) * 100.0;
    (pct * 100.0).round() / 100.0
}

/// Shared gateway state. Constructing it requires a master key, so an
/// unconfigured deployment simply has no gateway at all.
pub struct LlmGateway {
    store: Arc<dyn Store>,
    clock: Arc<dyn Clock>,
    master: MasterKey,
    runtime: Arc<LlmRuntime>,
    client: reqwest::Client,
    settings: LlmSettings,
}

impl LlmGateway {
    pub fn new(
        store: Arc<dyn Store>,
        clock: Arc<dyn Clock>,
        master: MasterKey,
        settings: LlmSettings,
    ) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(settings.connect_timeout)
            .timeout(settings.total_timeout)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()?;
        Ok(LlmGateway {
            store,
            clock,
            master,
            runtime: Arc::new(LlmRuntime::new()),
            client,
            settings,
        })
    }

    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn master(&self) -> &MasterKey {
        &self.master
    }

    pub fn runtime(&self) -> &Arc<LlmRuntime> {
        &self.runtime
    }

    pub(crate) fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn settings(&self) -> LlmSettings {
        self.settings
    }

    /// Project the catalog for one user, with today's (UTC+8) quota numbers.
    pub async fn catalog(&self, user_id: Uuid) -> anyhow::Result<CatalogResponse> {
        let day = shanghai_day(self.clock.now());
        let orgs = self.store.llm_user_catalog(user_id).await?;
        let mut out = Vec::with_capacity(orgs.len());
        for org in orgs {
            out.push(self.catalog_org(org, user_id, day).await?);
        }
        Ok(CatalogResponse { orgs: out })
    }

    async fn catalog_org(
        &self,
        org: LlmOrgCatalog,
        user_id: Uuid,
        day: NaiveDate,
    ) -> anyhow::Result<CatalogOrg> {
        let policy = self.store.llm_get_policy(org.org.team_id).await?;
        let quota = self
            .quota_state(org.org.team_id, user_id, day, &policy)
            .await?;
        Ok(CatalogOrg {
            icon: org.org.icon,
            team_id: org.org.team_id,
            slug: org.org.slug,
            name: org.org.name,
            joined_at: org.org.joined_at,
            quota: quota.to_view(day),
            models: org
                .models
                .iter()
                .map(|m| CatalogModel::from_policy(m, &policy))
                .collect(),
        })
    }

    /// Read the ledger and decide whether the member may start another request.
    pub async fn quota_state(
        &self,
        team_id: Uuid,
        user_id: Uuid,
        day: NaiveDate,
        policy: &LlmPolicy,
    ) -> anyhow::Result<QuotaState> {
        let member_day: LlmUsageTotals = self
            .store
            .llm_usage_totals(team_id, Some(user_id), day, day)
            .await?;
        let team_day: LlmUsageTotals = self.store.llm_usage_totals(team_id, None, day, day).await?;
        let mut state = QuotaState {
            member_daily_used_micro: member_day.cost_micro_cny,
            team_daily_used_micro: team_day.cost_micro_cny,
            member_daily_cap_micro: policy.member_daily_cap_micro,
            team_daily_cap_micro: policy.team_daily_cap_micro,
            exhausted_scope: None,
        };
        if state.member_daily_used_micro >= policy.member_daily_cap_micro {
            state.exhausted_scope = Some(SCOPE_MEMBER_DAILY);
            return Ok(state);
        }
        if state.team_daily_used_micro >= policy.team_daily_cap_micro {
            state.exhausted_scope = Some(SCOPE_TEAM_DAILY);
            return Ok(state);
        }
        let first = month_start(day);
        if let Some(cap) = policy.member_monthly_cap_micro {
            let month = self
                .store
                .llm_usage_totals(team_id, Some(user_id), first, day)
                .await?;
            if month.cost_micro_cny >= cap {
                state.exhausted_scope = Some(SCOPE_MEMBER_MONTHLY);
                return Ok(state);
            }
        }
        if let Some(cap) = policy.team_monthly_cap_micro {
            let month = self
                .store
                .llm_usage_totals(team_id, None, first, day)
                .await?;
            if month.cost_micro_cny >= cap {
                state.exhausted_scope = Some(SCOPE_TEAM_MONTHLY);
            }
        }
        Ok(state)
    }
}

/// Format micro-CNY for operator output.
pub fn format_micro_cny(micro: i64) -> String {
    format!("{}.{:02}", micro / 1_000_000, (micro % 1_000_000) / 10_000)
}
