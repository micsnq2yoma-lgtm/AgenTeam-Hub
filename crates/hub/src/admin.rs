//! `hub-admin`: invite allowlist management (no web admin UI in this slice).
//!
//! Output goes to the operator's terminal, not to logs, so identifiers are printed
//! in full there; the operator needs to see exactly what is on the list.

use std::io::Write;

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};

use crate::identity::Identifier;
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
    /// Apply database migrations and exit.
    Migrate,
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
