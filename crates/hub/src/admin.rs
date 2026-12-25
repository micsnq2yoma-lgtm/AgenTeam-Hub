//! `hub-admin`: invites, roles, teams, publisher tokens and Skill policy.
//!
//! Output goes to the operator's terminal, not to logs, so identifiers are printed
//! in full there; the operator needs to see exactly what is on the list.

use std::io::Write;

use anyhow::Context as _;
use chrono::{DateTime, Duration, Utc};
use clap::{Parser, Subcommand};

use crate::identity::Identifier;
use crate::skills::{Policy, Role, SkillStore, PUBLISHER_TOKEN_PREFIX};
use crate::store::Store;
use crate::teams::{
    generate_team_code, hash_team_code, normalize_team_code, team_code_prefix, valid_team_name,
    valid_team_slug, TeamRole,
};

#[derive(Debug, Parser)]
#[command(name = "hub-admin", about = "AgenTeam Hub administration")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Bootstrap the first console admin, or provision a read-only account for one team.
    ConsoleCreate {
        username: String,
        #[arg(long)]
        team: Option<uuid::Uuid>,
    },
    /// Manage the invite allowlist.
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// Manage user roles and account status.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Manage tokens that let AgenTeam-Skills CI publish bundles.
    PublisherToken {
        #[command(subcommand)]
        action: PublisherTokenAction,
    },
    /// Inspect the team Skill catalog and set install policy / yanks.
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
    /// Manage multi-tenant teams, team join codes and memberships.
    Team {
        #[command(subcommand)]
        action: TeamAction,
    },
    /// Manage organization-level LLM gateway upstreams, models and quotas.
    Llm {
        #[command(subcommand)]
        action: LlmAction,
    },
    /// Apply database migrations and exit.
    Migrate,
}

#[derive(Debug, Subcommand)]
pub enum UserAction {
    /// e.g. `hub-admin user set-role alice@example.com admin`
    SetRole {
        /// Phone number or email of an existing account.
        identifier: String,
        /// `member` or `admin`.
        role: String,
    },
    /// Disable an existing account immediately (blocks auth and login).
    Disable { identifier: String },
    /// Re-enable a disabled account.
    Enable { identifier: String },
}

#[derive(Debug, Subcommand)]
pub enum PublisherTokenAction {
    /// Create a token; it is printed once and only its digest is stored.
    Create {
        #[arg(long)]
        note: String,
        /// Restrict publishing to a single team slug.
        #[arg(long)]
        team: Option<String>,
        /// Allow publishing `public` skills (defaults to true when `--team` is omitted).
        #[arg(long)]
        allow_public: bool,
    },
    List,
    Revoke {
        id: uuid::Uuid,
    },
}

#[derive(Debug, Subcommand)]
pub enum SkillAction {
    /// Skills with policy, current version and install counts.
    List,
    /// `required`, `recommended` or `optional`.
    Policy { name: String, policy: String },
    /// Withdraw a version; clients fall back to the previous one.
    Yank {
        name: String,
        version: String,
        #[arg(long)]
        reason: String,
    },
    /// Restore a yanked version.
    Unyank { name: String, version: String },
}

#[derive(Debug, Subcommand)]
pub enum InviteAction {
    /// Invite a +86 mobile number or an email address.
    Add {
        /// e.g. 13812345678, +8613812345678 or alice@example.com
        identifier: String,
        /// Free-form note, e.g. the person's name.
        #[arg(long)]
        note: Option<String>,
        /// Optional team slug to join automatically upon first login (default: founders).
        #[arg(long)]
        team: Option<String>,
    },
    /// List all invites.
    List,
    /// Revoke an unused invite (existing accounts are not affected).
    Revoke { identifier: String },
}

#[derive(Debug, Subcommand)]
pub enum TeamAction {
    /// Create a new team with optional cloud speech quotas (in minutes).
    Create {
        slug: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 0)]
        speech_daily_minutes: i32,
        #[arg(long, default_value_t = 0)]
        speech_monthly_minutes: i32,
    },
    /// List all teams.
    List,
    /// Issue a new team join code (printed once).
    CodeCreate {
        team_slug: String,
        #[arg(long)]
        max_uses: Option<i32>,
        #[arg(long)]
        expires_in_hours: Option<i64>,
        #[arg(long)]
        note: Option<String>,
    },
    /// List join codes for a team.
    CodeList { team_slug: String },
    /// Revoke one team join code by UUID.
    CodeRevoke {
        team_slug: String,
        code_id: uuid::Uuid,
    },
    /// Revoke all active join codes for a team and issue a fresh one.
    CodeRotate {
        team_slug: String,
        #[arg(long)]
        max_uses: Option<i32>,
        #[arg(long)]
        expires_in_hours: Option<i64>,
        #[arg(long)]
        note: Option<String>,
    },
    /// List members of a team.
    MemberList { team_slug: String },
    /// Add an existing account to a team (or update its team role).
    MemberAdd {
        team_slug: String,
        identifier: String,
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// Remove an account from a team.
    MemberRemove {
        team_slug: String,
        identifier: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum LlmAction {
    /// Seal an upstream API key with AES-256-GCM and store it for a team.
    SetUpstream {
        team_slug: String,
        #[arg(long, default_value = "deepseek")]
        vendor: String,
        #[arg(long, default_value = "anthropic")]
        protocol: String,
        /// Upstream base URL, e.g. https://api.deepseek.com/anthropic
        #[arg(long)]
        base_url: String,
        /// Environment variable holding the raw upstream key (preferred).
        #[arg(long, default_value = "HUB_LLM_UPSTREAM_KEY")]
        api_key_env: String,
        /// Raw upstream key. Prefer --api-key-env: argv is visible in `ps`.
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Add or update a whitelisted model and its CNY-per-million-token prices.
    AddModel {
        team_slug: String,
        #[arg(long)]
        model_id: String,
        #[arg(long)]
        display_name: String,
        #[arg(long, default_value = "deepseek")]
        vendor: String,
        #[arg(long, default_value = "anthropic")]
        protocol: String,
        #[arg(long, default_value_t = 131072)]
        context_window: i32,
        #[arg(long, default_value_t = 8192)]
        max_output_tokens: i32,
        #[arg(long, default_value_t = 0.0)]
        input_cny_per_1m: f64,
        #[arg(long, default_value_t = 0.0)]
        cache_read_cny_per_1m: f64,
        #[arg(long, default_value_t = 0.0)]
        cache_write_cny_per_1m: f64,
        #[arg(long, default_value_t = 0.0)]
        output_cny_per_1m: f64,
        #[arg(long)]
        supports_vision: bool,
        #[arg(long)]
        supports_thinking: bool,
        /// Make this the organization's default model.
        #[arg(long = "default")]
        is_default: bool,
        #[arg(long, default_value_t = 0)]
        sort_order: i16,
        /// Keep the row but stop offering the model.
        #[arg(long)]
        disabled: bool,
    },
    /// Set daily/monthly micro-CNY ceilings and concurrency/RPM limits.
    SetPolicy {
        team_slug: String,
        /// Per-member daily ceiling in CNY (default ¥50).
        #[arg(long, default_value_t = 50.0)]
        member_daily_cny: f64,
        /// Per-member monthly ceiling in CNY (omit for no monthly ceiling).
        #[arg(long)]
        member_monthly_cny: Option<f64>,
        /// Whole-team daily ceiling in CNY (default ¥200).
        #[arg(long, default_value_t = 200.0)]
        team_daily_cny: f64,
        /// Whole-team monthly ceiling in CNY (omit for no monthly ceiling).
        #[arg(long)]
        team_monthly_cny: Option<f64>,
        #[arg(long, default_value_t = 3)]
        member_max_concurrent: i16,
        #[arg(long, default_value_t = 20)]
        member_rpm_limit: i16,
        /// Accept requests from devices that never registered an Ed25519 key.
        #[arg(long)]
        allow_missing_device_pop: bool,
    },
    /// Per-member, per-model usage for one UTC+8 business day.
    Stats {
        team_slug: String,
        /// `YYYY-MM-DD` (defaults to today in Asia/Shanghai).
        #[arg(long)]
        day: Option<String>,
    },
}

/// Convert CNY per million tokens into integer micro-CNY.
fn cny_to_micro(cny: f64, field: &str) -> anyhow::Result<i64> {
    anyhow::ensure!(
        cny.is_finite() && (0.0..=1_000_000.0).contains(&cny),
        "{field} must be a non-negative CNY amount"
    );
    Ok((cny * 1_000_000.0).round() as i64)
}

pub async fn run_llm(
    action: &LlmAction,
    store: &dyn Store,
    master: Option<&crate::llm::MasterKey>,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    use crate::store::llm::{LlmPolicy, LlmPrices, NewLlmModel, NewLlmUpstream};

    match action {
        LlmAction::SetUpstream {
            team_slug,
            vendor,
            protocol,
            base_url,
            api_key_env,
            api_key,
        } => {
            let master = master.context(
                "HUB_LLM_MASTER_KEY is not set; refusing to store an unencrypted upstream key",
            )?;
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let raw = match api_key {
                Some(key) => key.clone(),
                None => std::env::var(api_key_env)
                    .with_context(|| format!("environment variable {api_key_env} is not set"))?,
            };
            anyhow::ensure!(!raw.trim().is_empty(), "upstream key is empty");
            anyhow::ensure!(
                base_url.starts_with("https://"),
                "--base-url must be an https:// URL"
            );
            let sealed = master.encrypt(team.id, vendor, raw.trim())?;
            let hint = crate::llm::vault::key_hint(raw.trim());
            store
                .llm_put_upstream(&NewLlmUpstream {
                    team_id: team.id,
                    vendor,
                    protocol,
                    base_url,
                    key_version: sealed.key_version,
                    key_nonce: &sealed.nonce,
                    encrypted_api_key: &sealed.ciphertext,
                    key_hint: &hint,
                })
                .await?;
            writeln!(
                out,
                "stored {} upstream for {} ({}) — key {}",
                vendor, team.slug, base_url, hint
            )?;
        }
        LlmAction::AddModel {
            team_slug,
            model_id,
            display_name,
            vendor,
            protocol,
            context_window,
            max_output_tokens,
            input_cny_per_1m,
            cache_read_cny_per_1m,
            cache_write_cny_per_1m,
            output_cny_per_1m,
            supports_vision,
            supports_thinking,
            is_default,
            sort_order,
            disabled,
        } => {
            anyhow::ensure!(
                !model_id.trim().is_empty() && !display_name.trim().is_empty(),
                "--model-id and --display-name must not be empty"
            );
            anyhow::ensure!(
                *context_window > 0 && *max_output_tokens > 0,
                "context window and max output tokens must be positive"
            );
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let upstream = store
                .llm_get_upstream(team.id, vendor, protocol)
                .await?
                .with_context(|| {
                    format!("configure the {vendor}/{protocol} upstream first (llm set-upstream)")
                })?;
            store
                .llm_put_model(&NewLlmModel {
                    team_id: team.id,
                    model_id: model_id.trim(),
                    upstream_id: upstream.id,
                    display_name: display_name.trim(),
                    vendor,
                    context_window: *context_window,
                    max_output_tokens: *max_output_tokens,
                    supports_vision: *supports_vision,
                    supports_thinking: *supports_thinking,
                    is_default: *is_default,
                    sort_order: *sort_order,
                    prices: LlmPrices {
                        input_per_1m_micro: cny_to_micro(*input_cny_per_1m, "input price")?,
                        cache_read_per_1m_micro: cny_to_micro(
                            *cache_read_cny_per_1m,
                            "cache read price",
                        )?,
                        cache_write_per_1m_micro: cny_to_micro(
                            *cache_write_cny_per_1m,
                            "cache write price",
                        )?,
                        output_per_1m_micro: cny_to_micro(*output_cny_per_1m, "output price")?,
                    },
                    enabled: !disabled,
                })
                .await?;
            writeln!(
                out,
                "model {} for {} — display {}, default={}, enabled={}",
                model_id.trim(),
                team.slug,
                display_name.trim(),
                is_default,
                !disabled
            )?;
        }
        LlmAction::SetPolicy {
            team_slug,
            member_daily_cny,
            member_monthly_cny,
            team_daily_cny,
            team_monthly_cny,
            member_max_concurrent,
            member_rpm_limit,
            allow_missing_device_pop,
        } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let policy = LlmPolicy {
                member_daily_cap_micro: cny_to_micro(*member_daily_cny, "member daily cap")?,
                member_monthly_cap_micro: member_monthly_cny
                    .map(|v| cny_to_micro(v, "member monthly cap"))
                    .transpose()?,
                team_daily_cap_micro: cny_to_micro(*team_daily_cny, "team daily cap")?,
                team_monthly_cap_micro: team_monthly_cny
                    .map(|v| cny_to_micro(v, "team monthly cap"))
                    .transpose()?,
                member_max_concurrent: *member_max_concurrent,
                member_rpm_limit: *member_rpm_limit,
                require_device_pop: !allow_missing_device_pop,
                hide_reasoning_effort: false,
                allowed_reasoning_efforts: None,
                default_reasoning_effort: None,
                hybrid_failover_mode: Default::default(),
            };
            store.llm_put_policy(team.id, &policy, now).await?;
            writeln!(
                out,
                "policy for {}: member {}/day ({}), team {}/day ({}) — concurrency {}, rpm {}, pop {}",
                team.slug,
                crate::llm::service::format_micro_cny(policy.member_daily_cap_micro),
                policy
                    .member_monthly_cap_micro
                    .map(|v| format!("{}/month", crate::llm::service::format_micro_cny(v)))
                    .unwrap_or_else(|| "no monthly cap".into()),
                crate::llm::service::format_micro_cny(policy.team_daily_cap_micro),
                policy
                    .team_monthly_cap_micro
                    .map(|v| format!("{}/month", crate::llm::service::format_micro_cny(v)))
                    .unwrap_or_else(|| "no monthly cap".into()),
                policy.member_max_concurrent,
                policy.member_rpm_limit,
                policy.require_device_pop
            )?;
        }
        LlmAction::Stats { team_slug, day } => {
            use crate::store::llm::LlmUsageTotals;
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let day = match day {
                Some(raw) => chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d")
                    .context("--day must be YYYY-MM-DD")?,
                None => crate::llm::shanghai_day(now),
            };
            let rows = store.llm_usage_breakdown(team.id, day).await?;
            if rows.is_empty() {
                writeln!(out, "no LLM usage for {} on {day}", team.slug)?;
                return Ok(());
            }
            let mut total = LlmUsageTotals::default();
            for row in &rows {
                total.request_count += row.totals.request_count;
                total.input_tokens += row.totals.input_tokens;
                total.cache_read_tokens += row.totals.cache_read_tokens;
                total.cache_write_tokens += row.totals.cache_write_tokens;
                total.output_tokens += row.totals.output_tokens;
                total.cost_micro_cny += row.totals.cost_micro_cny;
                writeln!(
                    out,
                    "{}  {:<24} req={:<6} in={:<10} cache_r={:<10} cache_w={:<8} out={:<10} ¥{}",
                    row.user_id,
                    row.model_id,
                    row.totals.request_count,
                    row.totals.input_tokens,
                    row.totals.cache_read_tokens,
                    row.totals.cache_write_tokens,
                    row.totals.output_tokens,
                    crate::llm::service::format_micro_cny(row.totals.cost_micro_cny)
                )?;
            }
            writeln!(
                out,
                "{} {day}: {} requests, {} input / {} cache-read / {} cache-write / {} output tokens, total ¥{}",
                team.slug,
                total.request_count,
                total.input_tokens,
                total.cache_read_tokens,
                total.cache_write_tokens,
                total.output_tokens,
                crate::llm::service::format_micro_cny(total.cost_micro_cny)
            )?;
        }
    }
    Ok(())
}

pub async fn run_invite(
    action: &InviteAction,
    store: &dyn Store,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match action {
        InviteAction::Add {
            identifier,
            note,
            team,
        } => {
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let team_id = match team.as_deref() {
                Some(slug) => Some(
                    store
                        .get_team_by_slug(slug)
                        .await?
                        .with_context(|| format!("unknown team `{slug}`"))?
                        .id,
                ),
                None => None,
            };
            let inv = store
                .add_invite_for_team(&id, note.as_deref(), team_id, now)
                .await?;
            let registered = store.find_identity(&id).await?.is_some();
            let state = if registered {
                "already registered (invite not needed)"
            } else if inv.used_at.is_some() {
                "already used"
            } else {
                "active"
            };
            writeln!(
                out,
                "invited {} {} — {state}",
                id.kind().as_str(),
                id.value()
            )?;
        }
        InviteAction::List => {
            let invites = store.list_invites().await?;
            if invites.is_empty() {
                writeln!(out, "no invites")?;
            }
            for inv in invites {
                let state = match (inv.revoked_at, inv.used_at) {
                    (Some(_), _) => "revoked",
                    (None, Some(_)) => "used",
                    (None, None) => "active",
                };
                writeln!(
                    out,
                    "{:<6} {:<32} {:<8} {}  {}",
                    inv.identifier.kind().as_str(),
                    inv.identifier.value(),
                    state,
                    inv.created_at.format("%Y-%m-%d %H:%M"),
                    inv.note.unwrap_or_default()
                )?;
            }
        }
        InviteAction::Revoke { identifier } => {
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            if store.revoke_invite(&id, now).await? {
                writeln!(
                    out,
                    "revoked invite for {} {}",
                    id.kind().as_str(),
                    id.value()
                )?;
            } else {
                anyhow::bail!("no active invite for {} {}", id.kind().as_str(), id.value());
            }
        }
    }
    Ok(())
}

pub async fn run_user(
    action: &UserAction,
    store: &dyn crate::store::HubStore,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match action {
        UserAction::SetRole { identifier, role } => {
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let role = Role::parse(role).context("role must be `member` or `admin`")?;
            if !store.set_role(&id, role).await? {
                anyhow::bail!(
                    "no account for {} {} (they must log in once first)",
                    id.kind().as_str(),
                    id.value()
                );
            }
            writeln!(
                out,
                "{} {} is now {}",
                id.kind().as_str(),
                id.value(),
                role.as_str()
            )?;
        }
        UserAction::Disable { identifier } => {
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let rec = store
                .find_identity(&id)
                .await?
                .with_context(|| format!("no account for {} {}", id.kind().as_str(), id.value()))?;
            store.set_user_disabled(rec.user_id, Some(now)).await?;
            writeln!(out, "disabled {} {}", id.kind().as_str(), id.value())?;
        }
        UserAction::Enable { identifier } => {
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let rec = store
                .find_identity(&id)
                .await?
                .with_context(|| format!("no account for {} {}", id.kind().as_str(), id.value()))?;
            store.set_user_disabled(rec.user_id, None).await?;
            writeln!(out, "enabled {} {}", id.kind().as_str(), id.value())?;
        }
    }
    Ok(())
}

pub async fn run_publisher_token(
    action: &PublisherTokenAction,
    store: &dyn SkillStore,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match action {
        PublisherTokenAction::Create {
            note,
            team,
            allow_public,
        } => {
            let allowed_team_id = match team.as_deref() {
                Some(slug) => Some(
                    store
                        .resolve_team_id_by_slug(slug)
                        .await?
                        .with_context(|| format!("unknown team `{slug}`"))?,
                ),
                None => None,
            };
            let effective_allow_public = *allow_public || allowed_team_id.is_none();
            let token = crate::crypto::random_token(PUBLISHER_TOKEN_PREFIX);
            let t = store
                .create_publisher_token_scoped(
                    &crate::crypto::token_digest(&token),
                    note,
                    allowed_team_id,
                    effective_allow_public,
                    now,
                )
                .await?;
            writeln!(out, "publisher token {} ({})", t.id, t.note)?;
            writeln!(out, "{token}")?;
            writeln!(
                out,
                "Store it as the HUB_PUBLISH_TOKEN secret of AgenTeam-Skills; it is not shown again."
            )?;
        }
        PublisherTokenAction::List => {
            let tokens = store.list_publisher_tokens().await?;
            if tokens.is_empty() {
                writeln!(out, "no publisher tokens")?;
            }
            for t in tokens {
                let state = if t.revoked_at.is_some() {
                    "revoked"
                } else {
                    "active"
                };
                writeln!(
                    out,
                    "{}  {:<8} {}  {}",
                    t.id,
                    state,
                    t.created_at.format("%Y-%m-%d %H:%M"),
                    t.note
                )?;
            }
        }
        PublisherTokenAction::Revoke { id } => {
            if !store.revoke_publisher_token(*id, now).await? {
                anyhow::bail!("no active publisher token {id}");
            }
            writeln!(out, "revoked publisher token {id}")?;
        }
    }
    Ok(())
}

pub async fn run_skill(
    action: &SkillAction,
    store: &dyn SkillStore,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match action {
        SkillAction::List => {
            let skills = store.list_skills().await?;
            if skills.is_empty() {
                writeln!(out, "no skills published")?;
            }
            for s in skills {
                let versions = store.list_versions(&s.name).await?;
                let current = versions
                    .iter()
                    .find(|v| !v.is_yanked())
                    .map(|v| v.version.as_str())
                    .unwrap_or("(all yanked)");
                let installs: i64 = store
                    .install_counts(&s.name)
                    .await?
                    .iter()
                    .map(|(_, n)| n)
                    .sum();
                writeln!(
                    out,
                    "{:<32} {:<12} {:<8} current {:<24} {} versions, {} devices",
                    s.name,
                    s.policy.as_str(),
                    s.visibility.as_str(),
                    current,
                    versions.len(),
                    installs
                )?;
            }
        }
        SkillAction::Policy { name, policy } => {
            let p = Policy::parse(policy)
                .context("policy must be `required`, `recommended` or `optional`")?;
            if !store.set_policy(name, p).await? {
                anyhow::bail!("no skill {name}");
            }
            writeln!(out, "{name}: policy {}", p.as_str())?;
        }
        SkillAction::Yank {
            name,
            version,
            reason,
        } => {
            anyhow::ensure!(!reason.trim().is_empty(), "--reason must not be empty");
            if !store
                .set_yanked(name, version, Some(reason.trim()), now)
                .await?
            {
                anyhow::bail!("no version {version} of {name}");
            }
            writeln!(out, "yanked {name} {version}")?;
        }
        SkillAction::Unyank { name, version } => {
            if !store.set_yanked(name, version, None, now).await? {
                anyhow::bail!("no version {version} of {name}");
            }
            writeln!(out, "restored {name} {version}")?;
        }
    }
    Ok(())
}

pub async fn run_team(
    action: &TeamAction,
    store: &dyn Store,
    pepper: &[u8],
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match action {
        TeamAction::Create {
            slug,
            name,
            speech_daily_minutes,
            speech_monthly_minutes,
        } => {
            let slug = slug.trim().to_ascii_lowercase();
            anyhow::ensure!(valid_team_slug(&slug), "invalid team slug `{slug}`");
            anyhow::ensure!(valid_team_name(name), "invalid team name");
            anyhow::ensure!(
                *speech_daily_minutes >= 0 && *speech_monthly_minutes >= 0,
                "speech quotas must be non-negative"
            );
            let team = store
                .create_team(
                    &slug,
                    name.trim(),
                    *speech_daily_minutes,
                    *speech_monthly_minutes,
                    now,
                )
                .await?
                .with_context(|| format!("team `{slug}` already exists"))?;
            writeln!(
                out,
                "created team {} ({}) — {} (speech: {}/{} min)",
                team.slug,
                team.id,
                team.name,
                team.speech_daily_minutes,
                team.speech_monthly_minutes
            )?;
        }
        TeamAction::List => {
            let teams = store.list_teams().await?;
            if teams.is_empty() {
                writeln!(out, "no teams")?;
            }
            for t in teams {
                writeln!(
                    out,
                    "{}  {:<24} {:<24} speech={}/{}m",
                    t.id, t.slug, t.name, t.speech_daily_minutes, t.speech_monthly_minutes
                )?;
            }
        }
        TeamAction::CodeCreate {
            team_slug,
            max_uses,
            expires_in_hours,
            note,
        } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let code = generate_team_code();
            let normalized = normalize_team_code(&code).expect("generated code valid");
            let prefix = team_code_prefix(&normalized);
            let hash = hash_team_code(pepper, &normalized);
            let expires_at = expires_in_hours.map(|h| now + Duration::hours(h));
            let rec = store
                .create_team_join_code(
                    team.id,
                    &prefix,
                    &hash,
                    *max_uses,
                    note.as_deref(),
                    expires_at,
                    now,
                )
                .await?;
            writeln!(out, "team join code {} for {}", rec.id, team.slug)?;
            writeln!(out, "{code}")?;
        }
        TeamAction::CodeList { team_slug } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let codes = store.list_team_join_codes(team.id).await?;
            if codes.is_empty() {
                writeln!(out, "no join codes for {}", team.slug)?;
            }
            for c in codes {
                let state = if c.revoked_at.is_some() {
                    "revoked"
                } else if c.is_active(now) {
                    "active"
                } else {
                    "inactive"
                };
                writeln!(
                    out,
                    "{}  {}****  {:<8} uses={}/{}  {}",
                    c.id,
                    c.code_prefix,
                    state,
                    c.uses_count,
                    c.max_uses
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "∞".into()),
                    c.note.unwrap_or_default()
                )?;
            }
        }
        TeamAction::CodeRevoke { team_slug, code_id } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            if !store.revoke_team_join_code(team.id, *code_id, now).await? {
                anyhow::bail!("no active join code {code_id} in team {}", team.slug);
            }
            writeln!(out, "revoked join code {code_id} for {}", team.slug)?;
        }
        TeamAction::CodeRotate {
            team_slug,
            max_uses,
            expires_in_hours,
            note,
        } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let revoked = store.revoke_all_team_join_codes(team.id, now).await?;
            let code = generate_team_code();
            let normalized = normalize_team_code(&code).expect("generated code valid");
            let prefix = team_code_prefix(&normalized);
            let hash = hash_team_code(pepper, &normalized);
            let expires_at = expires_in_hours.map(|h| now + Duration::hours(h));
            let rec = store
                .create_team_join_code(
                    team.id,
                    &prefix,
                    &hash,
                    *max_uses,
                    note.as_deref(),
                    expires_at,
                    now,
                )
                .await?;
            writeln!(
                out,
                "rotated {} old code(s); new join code {} for {}",
                revoked, rec.id, team.slug
            )?;
            writeln!(out, "{code}")?;
        }
        TeamAction::MemberList { team_slug } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let members = store.list_team_members(team.id).await?;
            if members.is_empty() {
                writeln!(out, "no members in {}", team.slug)?;
            }
            for m in members {
                writeln!(
                    out,
                    "{}  {:<8} {}",
                    m.user_id,
                    m.role.as_str(),
                    m.joined_at.format("%Y-%m-%d %H:%M")
                )?;
            }
        }
        TeamAction::MemberAdd {
            team_slug,
            identifier,
            role,
        } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let role =
                TeamRole::parse(role).context("role must be `owner`, `admin` or `member`")?;
            let rec = store
                .find_identity(&id)
                .await?
                .with_context(|| format!("no account for {} {}", id.kind().as_str(), id.value()))?;
            store
                .add_team_member(team.id, rec.user_id, role, now)
                .await?;
            writeln!(
                out,
                "added {} {} to {} as {}",
                id.kind().as_str(),
                id.value(),
                team.slug,
                role.as_str()
            )?;
        }
        TeamAction::MemberRemove {
            team_slug,
            identifier,
        } => {
            let team = store
                .get_team_by_slug(team_slug)
                .await?
                .with_context(|| format!("unknown team `{team_slug}`"))?;
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let rec = store
                .find_identity(&id)
                .await?
                .with_context(|| format!("no account for {} {}", id.kind().as_str(), id.value()))?;
            if !store.remove_team_member(team.id, rec.user_id).await? {
                anyhow::bail!("user is not a member of {}", team.slug);
            }
            writeln!(
                out,
                "removed {} {} from {}",
                id.kind().as_str(),
                id.value(),
                team.slug
            )?;
        }
    }
    Ok(())
}
