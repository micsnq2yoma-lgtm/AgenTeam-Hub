//! `hub-admin`: invites, roles, publisher tokens and Skill policy (no web admin UI
//! in this slice).
//!
//! Output goes to the operator's terminal, not to logs, so identifiers are printed
//! in full there; the operator needs to see exactly what is on the list.

use std::io::Write;

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};

use crate::identity::Identifier;
use crate::skills::{Policy, Role, SkillStore, PUBLISHER_TOKEN_PREFIX};
use crate::store::Store;

#[derive(Debug, Parser)]
#[command(name = "hub-admin", about = "AgenTeam Hub administration")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage the invite allowlist.
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// Set an account's role (admins manage Skill policy and yanks).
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
}

#[derive(Debug, Subcommand)]
pub enum PublisherTokenAction {
    /// Create a token; it is printed once and only its digest is stored.
    Create {
        #[arg(long)]
        note: String,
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
    },
    /// List all invites.
    List,
    /// Revoke an unused invite (existing accounts are not affected).
    Revoke { identifier: String },
}

pub async fn run_invite(
    action: &InviteAction,
    store: &dyn Store,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match action {
        InviteAction::Add { identifier, note } => {
            let id = Identifier::parse_any(identifier).context("invalid identifier")?;
            let inv = store.add_invite(&id, note.as_deref(), now).await?;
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
    store: &dyn SkillStore,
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
        PublisherTokenAction::Create { note } => {
            let token = crate::crypto::random_token(PUBLISHER_TOKEN_PREFIX);
            let t = store
                .create_publisher_token(&crate::crypto::token_digest(&token), note, now)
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
                    "{:<32} {:<12} current {:<24} {} versions, {} devices",
                    s.name,
                    s.policy.as_str(),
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
