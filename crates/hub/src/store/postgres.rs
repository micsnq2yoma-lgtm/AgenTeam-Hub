//! PostgreSQL store (sqlx, runtime-checked queries so builds need no database).

use std::net::IpAddr;
use std::str::FromStr;

use anyhow::Context as _;
use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, Months, NaiveDate, Utc};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::desktop_updates::{
    ActivateReleaseOutcome, BetaChannelHead, BetaRelease, BetaReleaseStatus, DesktopUpdateStore,
    InsertBetaReleaseOutcome, PromoteReleaseOutcome, RevokeReleaseOutcome,
};
use super::llm::{
    LlmModelRow, LlmOrgCatalog, LlmOrgRef, LlmPolicy, LlmPrices, LlmStore, LlmUpstreamRow,
    LlmUsageBreakdownRow, LlmUsageRecord, LlmUsageTotals, NewLlmModel, NewLlmUpstream,
};
use super::quota::{
    month, transition, Admission, Checkpoint, Limits, QuotaEvent, QuotaStore, Reservation, Usage,
};
use super::team_bundles::{
    BundleEventAction, BundleStatus, ClaimBundleOutcome, CreateBundleOutcome, CreatedTeamBundle,
    CreatedTeamBundleVersion, DeleteBundleOutcome, NewTeamBundle, NewTeamBundleVersion,
    PublishVersionOutcome, TeamBundleArchive, TeamBundleDetail, TeamBundleEventRecord,
    TeamBundleStore, TeamBundleSummary, TeamMemberContext, YankVersionOutcome,
};
use super::{
    AvatarMeta, DeleteAccountOutcome, Device, EmailCode, IdentityRecord, Invite, JoinTeamOutcome,
    LeaveTeamOutcome, LoginOutcome, NewAvatar, NewTokens, Platform, Profile, RateHit,
    RegistrationMode, RotateOutcome, SessionRecord, Store, StoreResult, User,
};
use crate::challenge::{AuthChallenge, ChallengeKind, ChallengePurpose};
use crate::desktop_updates::semver::{parse_strict_version, StrictVersion};
use crate::identity::{Identifier, IdentityKind};
use crate::skills::{
    NewVersion, Policy, PublishOutcome, PublisherToken, Role, SkillRecord, SkillStore,
    VersionRecord, Visibility,
};
use crate::teams::{
    Team, TeamJoinCode, TeamMemberRecord, TeamMembershipSummary, TeamRef, TeamRole,
    FOUNDERS_TEAM_ID,
};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Advisory lock key used to serialize global speech admission checks.
const GLOBAL_SPEECH_LOCK_KEY: i64 = 748_291_042;

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(url: &str, max_connections: u32) -> anyhow::Result<Self> {
        let opts = PgConnectOptions::from_str(url).context("invalid database URL")?;
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect_with(opts)
            .await
            .context("connecting to PostgreSQL")?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// A logical restore preserves usage and idempotency keys but omits private
    /// checkpoints. A job admitted in normal operation creates both rows in one
    /// transaction. Without its checkpoint an uncollected job cannot complete.
    pub async fn release_missing_speech_jobs(&self) -> StoreResult<u64> {
        let result = sqlx::query(
            "UPDATE speech_usage AS u SET state='released', duration_ms=0
             WHERE state IN ('reserved','confirmed')
               AND NOT EXISTS (SELECT 1 FROM speech_jobs AS j
                               WHERE j.user_id=u.user_id AND j.job_id=u.job_id)",
        )
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn migrate(&self) -> anyhow::Result<()> {
        MIGRATOR
            .run(&self.pool)
            .await
            .context("running migrations")?;
        sqlx::query("UPDATE llm_intents SET status='pending_reconcile' WHERE status='open' AND created_at < now()-interval '15 minutes'").execute(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn speech_month_key(day: NaiveDate) -> String {
    format!("{:04}-{:02}", day.year(), day.month())
}

fn next_month_start_utc(day: NaiveDate) -> DateTime<Utc> {
    let first = month(day);
    let next = first
        .checked_add_months(Months::new(1))
        .expect("valid next month");
    next.and_hms_opt(0, 0, 0).expect("midnight").and_utc()
}

fn kind_of(row: &PgRow) -> StoreResult<IdentityKind> {
    let k: String = row.try_get("kind")?;
    IdentityKind::parse(&k).ok_or_else(|| anyhow::anyhow!("bad identity kind in db"))
}

fn user_from(row: &PgRow) -> StoreResult<User> {
    Ok(User {
        id: row.try_get("id")?,
        created_at: row.try_get("created_at")?,
        disabled_at: row.try_get("disabled_at")?,
    })
}

fn invite_from(row: &PgRow) -> StoreResult<Invite> {
    Ok(Invite {
        identifier: Identifier::from_stored(kind_of(row)?, row.try_get("value")?),
        note: row.try_get("note")?,
        team_id: row.try_get("team_id")?,
        created_at: row.try_get("created_at")?,
        revoked_at: row.try_get("revoked_at")?,
        used_at: row.try_get("used_at")?,
        used_by: row.try_get("used_by")?,
    })
}

fn device_from(row: &PgRow) -> StoreResult<Device> {
    let p: String = row.try_get("platform")?;
    Ok(Device {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        name: row.try_get("name")?,
        platform: Platform::parse(&p).unwrap_or(Platform::Other),
        client_id: row.try_get("client_id")?,
        device_pubkey: row.try_get("device_pubkey")?,
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        app_version: row.try_get("app_version")?,
        app_version_updated_at: row.try_get("app_version_updated_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

fn session_from(row: &PgRow) -> StoreResult<SessionRecord> {
    Ok(SessionRecord {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        device_id: row.try_get("device_id")?,
        access_hash: row.try_get("access_hash")?,
        access_expires_at: row.try_get("access_expires_at")?,
        refresh_hash: row.try_get("refresh_hash")?,
        refresh_expires_at: row.try_get("refresh_expires_at")?,
        created_at: row.try_get("created_at")?,
        rotated_at: row.try_get("rotated_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

fn email_code_from(row: &PgRow) -> StoreResult<EmailCode> {
    Ok(EmailCode {
        email: row.try_get("email")?,
        salt: row.try_get("salt")?,
        code_hash: row.try_get("code_hash")?,
        expires_at: row.try_get("expires_at")?,
        attempts: row.try_get("attempts")?,
        created_at: row.try_get("created_at")?,
    })
}

fn challenge_from(row: &PgRow) -> StoreResult<AuthChallenge> {
    let p: String = row.try_get("purpose")?;
    let k: String = row.try_get("kind")?;
    let diff: i16 = row.try_get("difficulty")?;
    Ok(AuthChallenge {
        id: row.try_get("id")?,
        purpose: ChallengePurpose::parse(&p).ok_or_else(|| anyhow::anyhow!("bad purpose"))?,
        kind: ChallengeKind::parse(&k).ok_or_else(|| anyhow::anyhow!("bad challenge kind"))?,
        target_hmac: row.try_get("target_hmac")?,
        subnet_prefix: row.try_get("subnet_prefix")?,
        device_pubkey: row.try_get("device_pubkey")?,
        difficulty: u8::try_from(diff)?,
        expires_at: row.try_get("expires_at")?,
        consumed_at: row.try_get("consumed_at")?,
    })
}

fn team_from(row: &PgRow) -> StoreResult<Team> {
    Ok(Team {
        id: row.try_get("id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        speech_daily_minutes: row.try_get("speech_daily_minutes")?,
        speech_monthly_minutes: row.try_get("speech_monthly_minutes")?,
        created_at: row.try_get("created_at")?,
        archived_at: row.try_get("archived_at")?,
    })
}

fn team_join_code_from(row: &PgRow) -> StoreResult<TeamJoinCode> {
    Ok(TeamJoinCode {
        id: row.try_get("id")?,
        team_id: row.try_get("team_id")?,
        code_prefix: row.try_get("code_prefix")?,
        max_uses: row.try_get("max_uses")?,
        uses_count: row.try_get("uses_count")?,
        note: row.try_get("note")?,
        expires_at: row.try_get("expires_at")?,
        revoked_at: row.try_get("revoked_at")?,
        created_at: row.try_get("created_at")?,
    })
}

fn team_member_from(row: &PgRow) -> StoreResult<TeamMemberRecord> {
    let r: String = row.try_get("role")?;
    Ok(TeamMemberRecord {
        team_id: row.try_get("team_id")?,
        user_id: row.try_get("user_id")?,
        role: TeamRole::parse(&r).ok_or_else(|| anyhow::anyhow!("bad team role in db"))?,
        joined_via_code_id: row.try_get("joined_via_code_id")?,
        joined_at: row.try_get("joined_at")?,
    })
}

const SESSION_COLS: &str = "id, user_id, device_id, access_hash, access_expires_at, refresh_hash, \
     refresh_expires_at, created_at, rotated_at, revoked_at";
const DEVICE_COLS: &str = "id, user_id, name, platform, client_id, device_pubkey, created_at, \
     last_seen_at, app_version, app_version_updated_at, revoked_at";

#[async_trait]
impl Store for PgStore {
    async fn team_icon(
        &self,
        team: Uuid,
        user: Uuid,
    ) -> StoreResult<Option<(String, String, Vec<u8>)>> {
        Ok(sqlx::query_as(
            "SELECT a.sha256,a.content_type,a.bytes FROM team_icon_assets a
 JOIN teams t ON t.id=a.team_id AND t.icon_sha256=a.sha256 AND t.archived_at IS NULL
 JOIN team_memberships m ON m.team_id=t.id JOIN users u ON u.id=m.user_id
 WHERE t.id=$1 AND u.id=$2 AND NOT m.gateway_disabled AND u.disabled_at IS NULL",
        )
        .bind(team)
        .bind(user)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn add_invite_for_team(
        &self,
        id: &Identifier,
        note: Option<&str>,
        team_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite> {
        let effective_team = match team_id {
            Some(tid) => Some(tid),
            None => {
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM teams WHERE id = $1)")
                        .bind(FOUNDERS_TEAM_ID)
                        .fetch_one(&self.pool)
                        .await?;
                exists.then_some(FOUNDERS_TEAM_ID)
            }
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || ':' || $2, 0))")
            .bind(id.kind().as_str())
            .bind(id.value())
            .execute(&mut *tx)
            .await?;
        let previous: Option<Uuid> = sqlx::query_scalar(
            "SELECT team_id FROM invites WHERE kind=$1 AND value=$2 AND team_id IS NOT NULL",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(t) = team_id.or(previous).or(effective_team) {
            lock_active(&mut tx, t).await?;
        }
        let row = sqlx::query(
            "INSERT INTO invites (kind, value, note, team_id, created_at) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (kind, value) DO UPDATE SET
               note = COALESCE(EXCLUDED.note, invites.note),
               team_id = COALESCE($6, invites.team_id, EXCLUDED.team_id),
               created_at = CASE WHEN invites.revoked_at IS NOT NULL
                                 THEN EXCLUDED.created_at ELSE invites.created_at END,
               revoked_at = NULL
             RETURNING kind, value, note, team_id, created_at, revoked_at, used_at, used_by",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .bind(note)
        .bind(effective_team)
        .bind(now)
        .bind(team_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        invite_from(&row)
    }

    async fn list_invites(&self) -> StoreResult<Vec<Invite>> {
        sqlx::query(
            "SELECT kind, value, note, team_id, created_at, revoked_at, used_at, used_by
             FROM invites ORDER BY created_at, value",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(invite_from)
        .collect()
    }

    async fn revoke_invite(&self, id: &Identifier, now: DateTime<Utc>) -> StoreResult<bool> {
        let r = sqlx::query(
            "UPDATE invites SET revoked_at = $3
             WHERE kind = $1 AND value = $2 AND revoked_at IS NULL AND used_at IS NULL",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn is_login_eligible(&self, id: &Identifier) -> StoreResult<bool> {
        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM identities WHERE kind = $1 AND value = $2)
                 OR EXISTS (SELECT 1 FROM invites WHERE kind = $1 AND value = $2
                            AND revoked_at IS NULL AND used_at IS NULL AND (team_id IS NULL OR EXISTS(SELECT FROM teams WHERE id=team_id AND archived_at IS NULL))) AS ok",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("ok")?)
    }

    async fn is_registered(&self, id: &Identifier) -> StoreResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM identities WHERE kind = $1 AND value = $2)",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn has_active_device_pubkey(&self, pubkey: &[u8]) -> StoreResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE device_pubkey = $1 AND revoked_at IS NULL)",
        )
        .bind(pubkey)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn login_identity_with_mode(
        &self,
        id: &Identifier,
        mode: RegistrationMode,
        tombstone_hmac: Option<&[u8]>,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome> {
        let mut tx = self.pool.begin().await?;
        // Serialize concurrent first-time registrations for the same identifier
        // (even without an invite row to lock) so open registration never fails
        // with a unique-constraint 500.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1 || ':' || $2, 0))")
            .bind(id.kind().as_str())
            .bind(id.value())
            .execute(&mut *tx)
            .await?;

        let existing = sqlx::query(
            "SELECT u.id, u.created_at, u.disabled_at
             FROM identities i JOIN users u ON u.id = i.user_id
             WHERE i.kind = $1 AND i.value = $2",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing {
            let user = user_from(&row)?;
            tx.commit().await?;
            if user.disabled_at.is_some() {
                return Ok(LoginOutcome::Disabled);
            }
            return Ok(LoginOutcome::Existing(user));
        }

        sqlx::query("SELECT id FROM teams WHERE id=(SELECT team_id FROM invites WHERE kind=$1 AND value=$2) FOR SHARE").bind(id.kind().as_str()).bind(id.value()).fetch_optional(&mut *tx).await?;
        let invite_row = sqlx::query(
            "SELECT team_id FROM invites WHERE kind = $1 AND value = $2
             AND revoked_at IS NULL AND used_at IS NULL AND (team_id IS NULL OR EXISTS(SELECT FROM teams WHERE id=team_id AND archived_at IS NULL)) FOR UPDATE",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_optional(&mut *tx)
        .await?;

        let has_active_invite = invite_row.is_some();
        let invite_team: Option<Uuid> = match &invite_row {
            Some(row) => Some(
                row.try_get::<Option<Uuid>, _>("team_id")?
                    .unwrap_or(FOUNDERS_TEAM_ID),
            ),
            None => None,
        };

        if !has_active_invite && !mode.allows_open_for(id.kind()) {
            tx.rollback().await?;
            return Ok(LoginOutcome::NotInvited);
        }

        let user = User {
            id: Uuid::new_v4(),
            created_at: now,
            disabled_at: None,
        };
        sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, $2)")
            .bind(user.id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO identities (user_id, kind, value, verified, created_at)
             VALUES ($1, $2, $3, TRUE, $4)",
        )
        .bind(user.id)
        .bind(id.kind().as_str())
        .bind(id.value())
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if has_active_invite {
            sqlx::query(
                "UPDATE invites SET used_at = $3, used_by = $4 WHERE kind = $1 AND value = $2",
            )
            .bind(id.kind().as_str())
            .bind(id.value())
            .bind(now)
            .bind(user.id)
            .execute(&mut *tx)
            .await?;

            if let Some(tid) = invite_team {
                sqlx::query(
                    "INSERT INTO team_memberships (team_id, user_id, role, joined_at)
                     SELECT t.id, $2, 'member', $3 FROM teams t
                     WHERE t.id = $1 AND t.archived_at IS NULL
                     ON CONFLICT (team_id, user_id) DO NOTHING",
                )
                .bind(tid)
                .bind(user.id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
        }

        if let Some(hmac) = tombstone_hmac {
            let ym = speech_month_key(now.date_naive());
            let used_ms: Option<i64> = sqlx::query_scalar(
                "DELETE FROM deleted_identity_tombstones
                 WHERE identity_hmac = $1 AND speech_month = $2 AND expires_at > $3
                 RETURNING speech_used_ms",
            )
            .bind(hmac)
            .bind(&ym)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(ms) = used_ms.filter(|&v| v > 0) {
                sqlx::query(
                    "INSERT INTO speech_usage
                     (user_id, intent, job_id, fingerprint, admitted_day, state, duration_ms)
                     VALUES ($1, $2, $3, $4, $5, 'confirmed', $6)",
                )
                .bind(user.id)
                .bind(Uuid::new_v4())
                .bind(Uuid::new_v4())
                .bind([0u8; 32].as_slice())
                .bind(now.date_naive())
                .bind(ms)
                .execute(&mut *tx)
                .await?;
            }
        }

        tx.commit().await?;
        Ok(LoginOutcome::Created(user))
    }

    async fn get_user(&self, user_id: Uuid) -> StoreResult<Option<User>> {
        let row = sqlx::query("SELECT id, created_at, disabled_at FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(user_from).transpose()
    }

    async fn set_user_disabled(
        &self,
        user_id: Uuid,
        disabled_at: Option<DateTime<Utc>>,
    ) -> StoreResult<bool> {
        let r = sqlx::query("UPDATE users SET disabled_at = $2 WHERE id = $1")
            .bind(user_id)
            .bind(disabled_at)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn list_identities(&self, user_id: Uuid) -> StoreResult<Vec<IdentityRecord>> {
        sqlx::query(
            "SELECT user_id, kind, value, verified, created_at FROM identities
             WHERE user_id = $1 ORDER BY created_at",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| {
            Ok(IdentityRecord {
                user_id: r.try_get("user_id")?,
                identifier: Identifier::from_stored(kind_of(r)?, r.try_get("value")?),
                verified: r.try_get("verified")?,
                created_at: r.try_get("created_at")?,
            })
        })
        .collect()
    }

    async fn find_identity(&self, id: &Identifier) -> StoreResult<Option<IdentityRecord>> {
        let row = sqlx::query(
            "SELECT user_id, verified, created_at FROM identities WHERE kind = $1 AND value = $2",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| {
            Ok(IdentityRecord {
                user_id: r.try_get("user_id")?,
                identifier: id.clone(),
                verified: r.try_get("verified")?,
                created_at: r.try_get("created_at")?,
            })
        })
        .transpose()
    }

    async fn delete_account(
        &self,
        user_id: Uuid,
        tombstone_hmacs: &[Vec<u8>],
        now: DateTime<Utc>,
    ) -> StoreResult<DeleteAccountOutcome> {
        let mut tx = self.pool.begin().await?;
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            tx.rollback().await?;
            return Ok(DeleteAccountOutcome::NotFound);
        }

        let sole_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM team_memberships m
                WHERE m.user_id = $1 AND m.role = 'owner'
                  AND NOT EXISTS (
                    SELECT 1 FROM team_memberships o
                    WHERE o.team_id = m.team_id AND o.user_id <> $1 AND o.role = 'owner'
                  )
            )",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        if sole_owner {
            tx.rollback().await?;
            return Ok(DeleteAccountOutcome::SoleTeamOwner);
        }

        let day = now.date_naive();
        let used = usage(&mut tx, user_id, day, true).await?;
        if used.monthly_ms > 0 {
            let ym = speech_month_key(day);
            let expires_at = next_month_start_utc(day);
            for h in tombstone_hmacs {
                sqlx::query(
                    "INSERT INTO deleted_identity_tombstones
                     (identity_hmac, speech_month, speech_used_ms, expires_at)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (identity_hmac) DO UPDATE SET
                       speech_used_ms = CASE
                         WHEN deleted_identity_tombstones.speech_month = EXCLUDED.speech_month
                              AND deleted_identity_tombstones.expires_at > $5
                         THEN deleted_identity_tombstones.speech_used_ms + EXCLUDED.speech_used_ms
                         ELSE EXCLUDED.speech_used_ms
                       END,
                       speech_month = EXCLUDED.speech_month,
                       expires_at = EXCLUDED.expires_at",
                )
                .bind(h)
                .bind(&ym)
                .bind(used.monthly_ms)
                .bind(expires_at)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
        }

        let speech_job_ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT job_id FROM speech_jobs WHERE user_id = $1")
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await?;

        if !speech_job_ids.is_empty() {
            sqlx::query("DELETE FROM speech_blobs WHERE job_id = ANY($1)")
                .bind(&speech_job_ids)
                .execute(&mut *tx)
                .await?;
        }

        let revoked_grants: Vec<Uuid> = sqlx::query_scalar(
            "SELECT grant_id FROM team_memberships WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
        for grant_id in revoked_grants {
            freeze_bundles_for_grant_tx(&mut tx, grant_id, Some(user_id), "account_deleted", now)
                .await?;
        }

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(DeleteAccountOutcome::Deleted { speech_job_ids })
    }

    async fn get_profile(&self, user_id: Uuid) -> StoreResult<Profile> {
        let row = sqlx::query(
            "SELECT u.display_name, a.sha256, a.updated_at
             FROM users u LEFT JOIN user_avatars a ON a.user_id = u.id
             WHERE u.id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("unknown user"))?;
        let sha256: Option<Vec<u8>> = row.try_get("sha256")?;
        let updated_at: Option<DateTime<Utc>> = row.try_get("updated_at")?;
        Ok(Profile {
            display_name: row.try_get("display_name")?,
            avatar: sha256
                .zip(updated_at)
                .map(|(sha256, updated_at)| AvatarMeta { sha256, updated_at }),
        })
    }

    async fn set_display_name(&self, user_id: Uuid, name: Option<&str>) -> StoreResult<()> {
        let r = sqlx::query("UPDATE users SET display_name = $2 WHERE id = $1")
            .bind(user_id)
            .bind(name)
            .execute(&self.pool)
            .await?;
        anyhow::ensure!(r.rows_affected() == 1, "unknown user");
        Ok(())
    }

    async fn put_avatar(
        &self,
        user_id: Uuid,
        avatar: &NewAvatar,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO user_avatars (user_id, mime, bytes, sha256, updated_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (user_id) DO UPDATE SET
               mime = EXCLUDED.mime, bytes = EXCLUDED.bytes,
               sha256 = EXCLUDED.sha256, updated_at = EXCLUDED.updated_at",
        )
        .bind(user_id)
        .bind(avatar.mime)
        .bind(&avatar.bytes)
        .bind(&avatar.sha256)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_avatar(&self, user_id: Uuid) -> StoreResult<Option<(String, Vec<u8>)>> {
        sqlx::query("SELECT mime, bytes FROM user_avatars WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| Ok((r.try_get("mime")?, r.try_get("bytes")?)))
            .transpose()
    }

    async fn delete_avatar(&self, user_id: Uuid) -> StoreResult<()> {
        sqlx::query("DELETE FROM user_avatars WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn create_device_with_pubkey(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        device_pubkey: Option<&[u8]>,
        now: DateTime<Utc>,
    ) -> StoreResult<Device> {
        let mut tx = self.pool.begin().await?;
        if let Some(client) = client_id {
            sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            let superseded: Vec<Uuid> = sqlx::query_scalar(
                "UPDATE devices SET revoked_at = $3
                 WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL
                 RETURNING id",
            )
            .bind(user_id)
            .bind(client)
            .bind(now)
            .fetch_all(&mut *tx)
            .await?;
            if !superseded.is_empty() {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = $2
                     WHERE device_id = ANY($1) AND revoked_at IS NULL",
                )
                .bind(&superseded)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
        }
        let row = sqlx::query(&format!(
            "INSERT INTO devices
             (id, user_id, name, platform, client_id, device_pubkey, created_at, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7) RETURNING {DEVICE_COLS}"
        ))
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(name)
        .bind(platform.as_str())
        .bind(client_id)
        .bind(device_pubkey)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        device_from(&row)
    }

    async fn get_device(&self, device_id: Uuid) -> StoreResult<Option<Device>> {
        sqlx::query(&format!("SELECT {DEVICE_COLS} FROM devices WHERE id = $1"))
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(device_from)
            .transpose()
    }

    async fn list_devices(&self, user_id: Uuid) -> StoreResult<Vec<Device>> {
        sqlx::query(&format!(
            "SELECT {DEVICE_COLS} FROM devices WHERE user_id = $1 ORDER BY created_at DESC, id DESC"
        ))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(device_from)
        .collect()
    }

    async fn touch_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()> {
        sqlx::query("UPDATE devices SET last_seen_at = $2 WHERE id = $1 AND last_seen_at < $2")
            .bind(device_id)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn record_device_version(
        &self,
        device_id: Uuid,
        version: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE devices SET app_version = $2, app_version_updated_at = $3
             WHERE id = $1 AND revoked_at IS NULL
               AND (app_version_updated_at IS NULL OR
                    (app_version_updated_at <= $3 AND
                     (app_version IS DISTINCT FROM $2 OR app_version_updated_at <= $4)))",
        )
        .bind(device_id)
        .bind(version)
        .bind(now)
        .bind(now - super::VERSION_REFRESH)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn revoke_device(&self, device_id: Uuid, now: DateTime<Utc>) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE devices SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL")
            .bind(device_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE sessions SET revoked_at = $2 WHERE device_id = $1 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn insert_session(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        t: NewTokens,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO sessions (id, user_id, device_id, access_hash, access_expires_at,
                                   refresh_hash, refresh_expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(t.session_id)
        .bind(user_id)
        .bind(device_id)
        .bind(&t.access_hash)
        .bind(t.access_expires_at)
        .bind(&t.refresh_hash)
        .bind(t.refresh_expires_at)
        .bind(t.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn find_session_by_access(
        &self,
        access_hash: &[u8],
    ) -> StoreResult<Option<SessionRecord>> {
        sqlx::query(&format!(
            "SELECT {SESSION_COLS} FROM sessions WHERE access_hash = $1"
        ))
        .bind(access_hash)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(session_from)
        .transpose()
    }

    async fn rotate_refresh(
        &self,
        refresh_hash: &[u8],
        t: NewTokens,
        now: DateTime<Utc>,
        proof: crate::store::RefreshProof,
    ) -> StoreResult<RotateOutcome> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {SESSION_COLS}, refresh_key_hash, refresh_successor FROM sessions WHERE refresh_hash = $1 FOR UPDATE"
        ))
        .bind(refresh_hash)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.rollback().await?;
            return Ok(RotateOutcome::Invalid);
        };
        let old = session_from(&row)?;
        if old.revoked_at.is_some() || old.refresh_expires_at <= now {
            return Ok(RotateOutcome::Invalid);
        }
        let pk: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT d.device_pubkey FROM devices d JOIN users u ON u.id=d.user_id
             WHERE d.id=$1 AND u.id=$2 AND u.disabled_at IS NULL
               AND d.revoked_at IS NULL AND d.device_pubkey IS NOT NULL",
        )
        .bind(old.device_id)
        .bind(old.user_id)
        .fetch_optional(&mut *tx)
        .await?;
        if !pk.is_some_and(|key| proof.verified(&key)) {
            return Ok(RotateOutcome::Invalid);
        }
        sqlx::query("DELETE FROM refresh_proofs WHERE expires_at < $1")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let inserted = sqlx::query(
            "INSERT INTO refresh_proofs(device_id,nonce_hash,expires_at)
             VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(old.device_id)
        .bind(&proof.nonce_hash)
        .bind(now + chrono::Duration::seconds(121))
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(RotateOutcome::Invalid);
        }
        if let Some(start) = old.rotated_at {
            let key: Option<Vec<u8>> = row.try_get("refresh_key_hash")?;
            let child: Option<Uuid> = row.try_get("refresh_successor")?;
            let (Some(key), Some(child)) = (key, child) else {
                return Ok(RotateOutcome::Invalid);
            };
            if !proof.recoverable(start, now, &key) {
                return Ok(RotateOutcome::Invalid);
            }
            let next = sqlx::query(
                "SELECT rotated_at IS NOT NULL AS consumed, revoked_at IS NOT NULL AS revoked
                 FROM sessions WHERE id=$1 AND device_id=$2 FOR UPDATE",
            )
            .bind(child)
            .bind(old.device_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(next) = next else {
                return Ok(RotateOutcome::Invalid);
            };
            if next.try_get::<bool, _>("consumed")? {
                tx.commit().await?;
                return Ok(RotateOutcome::Conflict);
            }
            if next.try_get::<bool, _>("revoked")? {
                return Ok(RotateOutcome::Invalid);
            }
            sqlx::query("UPDATE sessions SET revoked_at=$2 WHERE id=$1")
                .bind(child)
                .bind(now)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "UPDATE sessions SET rotated_at=COALESCE(rotated_at,$2),
             refresh_key_hash=$3,refresh_successor=$4 WHERE id=$1",
        )
        .bind(old.id)
        .bind(now)
        .bind(&proof.key_hash)
        .bind(t.session_id)
        .execute(&mut *tx)
        .await?;
        let mut t = t;
        t.refresh_expires_at = old.refresh_expires_at;
        t.access_expires_at = t.access_expires_at.min(old.refresh_expires_at);
        let row = sqlx::query(&format!(
            "INSERT INTO sessions (id, user_id, device_id, access_hash, access_expires_at,
                                   refresh_hash, refresh_expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {SESSION_COLS}"
        ))
        .bind(t.session_id)
        .bind(old.user_id)
        .bind(old.device_id)
        .bind(&t.access_hash)
        .bind(t.access_expires_at)
        .bind(&t.refresh_hash)
        .bind(t.refresh_expires_at)
        .bind(t.created_at)
        .fetch_one(&mut *tx)
        .await?;
        let new = session_from(&row)?;
        tx.commit().await?;
        Ok(RotateOutcome::Rotated(new))
    }

    async fn put_email_code(&self, c: EmailCode) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO email_codes (email, salt, code_hash, expires_at, attempts, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (email) DO UPDATE SET salt = EXCLUDED.salt,
               code_hash = EXCLUDED.code_hash, expires_at = EXCLUDED.expires_at,
               attempts = EXCLUDED.attempts, created_at = EXCLUDED.created_at",
        )
        .bind(&c.email)
        .bind(&c.salt)
        .bind(&c.code_hash)
        .bind(c.expires_at)
        .bind(c.attempts)
        .bind(c.created_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn bump_email_code_attempts(&self, email: &str) -> StoreResult<Option<EmailCode>> {
        sqlx::query(
            "UPDATE email_codes SET attempts = attempts + 1 WHERE email = $1
             RETURNING email, salt, code_hash, expires_at, attempts, created_at",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(email_code_from)
        .transpose()
    }

    async fn consume_email_code(&self, email: &str, code_hash: &[u8]) -> StoreResult<bool> {
        let r = sqlx::query("DELETE FROM email_codes WHERE email = $1 AND code_hash = $2")
            .bind(email)
            .bind(code_hash)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn delete_email_code(&self, email: &str) -> StoreResult<()> {
        sqlx::query("DELETE FROM email_codes WHERE email = $1")
            .bind(email)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --- challenges & persistent anti-abuse ---

    async fn put_auth_challenge(&self, c: AuthChallenge) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO auth_challenges
             (id, purpose, kind, target_hmac, subnet_prefix, device_pubkey, difficulty, expires_at, consumed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(c.id)
        .bind(c.purpose.as_str())
        .bind(c.kind.as_str())
        .bind(&c.target_hmac)
        .bind(&c.subnet_prefix)
        .bind(c.device_pubkey.as_deref())
        .bind(i16::from(c.difficulty))
        .bind(c.expires_at)
        .bind(c.consumed_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn consume_auth_challenge(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<AuthChallenge>> {
        sqlx::query(
            "UPDATE auth_challenges SET consumed_at = $2
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > $2
             RETURNING id, purpose, kind, target_hmac, subnet_prefix, device_pubkey, difficulty, expires_at, consumed_at",
        )
        .bind(id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(challenge_from)
        .transpose()
    }

    async fn rate_bucket_check(
        &self,
        bucket_key: &str,
        max: u32,
        now: DateTime<Utc>,
    ) -> StoreResult<Result<(), u64>> {
        let row: Option<(i64, DateTime<Utc>)> = sqlx::query_as(
            "SELECT hits, expires_at FROM auth_rate_buckets
             WHERE bucket_key = $1 AND window_start = 0",
        )
        .bind(bucket_key)
        .fetch_optional(&self.pool)
        .await?;
        let Some((hits, expires_at)) = row else {
            return Ok(Ok(()));
        };
        if expires_at <= now || hits < i64::from(max) {
            Ok(Ok(()))
        } else {
            Ok(Err((expires_at - now).num_seconds().max(1) as u64))
        }
    }

    async fn rate_bucket_current(&self, bucket_key: &str, now: DateTime<Utc>) -> StoreResult<u32> {
        let row: Option<(i64, DateTime<Utc>)> = sqlx::query_as(
            "SELECT hits, expires_at FROM auth_rate_buckets
             WHERE bucket_key = $1 AND window_start = 0",
        )
        .bind(bucket_key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row
            .filter(|(_, exp)| *exp > now)
            .map(|(h, _)| u32::try_from(h.max(0)).unwrap_or(u32::MAX))
            .unwrap_or(0))
    }

    async fn rate_bucket_hit(
        &self,
        bucket_key: &str,
        max: u32,
        window: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<Result<RateHit, u64>> {
        let new_exp = now + window;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO auth_rate_buckets (bucket_key, window_start, hits, expires_at)
             VALUES ($1, 0, 0, $2)
             ON CONFLICT (bucket_key, window_start) DO NOTHING",
        )
        .bind(bucket_key)
        .bind(new_exp)
        .execute(&mut *tx)
        .await?;
        let (hits, expires_at): (i64, DateTime<Utc>) = sqlx::query_as(
            "SELECT hits, expires_at FROM auth_rate_buckets
             WHERE bucket_key = $1 AND window_start = 0 FOR UPDATE",
        )
        .bind(bucket_key)
        .fetch_one(&mut *tx)
        .await?;

        let (eff_hits, eff_exp) = if expires_at <= now {
            (0i64, new_exp)
        } else {
            (hits, expires_at)
        };
        let retry = (eff_exp - now).num_seconds().max(1) as u64;
        if eff_hits >= i64::from(max) {
            tx.commit().await?;
            return Ok(Err(retry));
        }
        let next_hits = eff_hits + 1;
        sqlx::query(
            "UPDATE auth_rate_buckets SET hits = $2, expires_at = $3
             WHERE bucket_key = $1 AND window_start = 0",
        )
        .bind(bucket_key)
        .bind(next_hits)
        .bind(eff_exp)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Ok(RateHit {
            hits: u32::try_from(next_hits).unwrap_or(u32::MAX),
            retry_after_seconds: retry,
        }))
    }

    async fn rate_bucket_record(
        &self,
        bucket_key: &str,
        window: Duration,
        now: DateTime<Utc>,
    ) -> StoreResult<u32> {
        let new_exp = now + window;
        let hits: i64 = sqlx::query_scalar(
            "INSERT INTO auth_rate_buckets (bucket_key, window_start, hits, expires_at)
             VALUES ($1, 0, 1, $2)
             ON CONFLICT (bucket_key, window_start) DO UPDATE SET
               hits = CASE
                 WHEN auth_rate_buckets.expires_at <= $3 THEN 1
                 ELSE auth_rate_buckets.hits + 1
               END,
               expires_at = CASE
                 WHEN auth_rate_buckets.expires_at <= $3 THEN EXCLUDED.expires_at
                 ELSE auth_rate_buckets.expires_at
               END
             RETURNING hits",
        )
        .bind(bucket_key)
        .bind(new_exp)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(u32::try_from(hits.max(0)).unwrap_or(u32::MAX))
    }

    async fn rate_bucket_clear(&self, bucket_key: &str) -> StoreResult<()> {
        sqlx::query("DELETE FROM auth_rate_buckets WHERE bucket_key = $1 AND window_start = 0")
            .bind(bucket_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn ip_ban_remaining(&self, ip: IpAddr, now: DateTime<Utc>) -> StoreResult<Option<u64>> {
        let until: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT banned_until FROM auth_ip_bans WHERE ip = CAST($1 AS inet) AND banned_until > $2",
        )
        .bind(ip.to_string())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(until.map(|u| (u - now).num_seconds().max(1) as u64))
    }

    async fn ban_ip(
        &self,
        ip: IpAddr,
        reason: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO auth_ip_bans (ip, reason, banned_until, created_at)
             VALUES (CAST($1 AS inet), $2, $3, $4)
             ON CONFLICT (ip) DO UPDATE SET
               reason = EXCLUDED.reason,
               banned_until = GREATEST(auth_ip_bans.banned_until, EXCLUDED.banned_until)",
        )
        .bind(ip.to_string())
        .bind(reason)
        .bind(expires_at)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn is_email_domain_blocked(&self, domain: &str) -> StoreResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM blocked_email_domains WHERE domain = $1)",
        )
        .bind(domain.to_ascii_lowercase())
        .fetch_one(&self.pool)
        .await?)
    }

    async fn add_blocked_email_domain(&self, domain: &str, now: DateTime<Utc>) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO blocked_email_domains (domain, created_at) VALUES ($1, $2)
             ON CONFLICT (domain) DO NOTHING",
        )
        .bind(domain.to_ascii_lowercase())
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // --- teams & speech quota ---

    async fn create_team(
        &self,
        slug: &str,
        name: &str,
        speech_daily_minutes: i32,
        speech_monthly_minutes: i32,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<Team>> {
        let row = sqlx::query(
            "INSERT INTO teams
             (id, slug, name, speech_daily_minutes, speech_monthly_minutes, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (slug) DO NOTHING
             RETURNING id, slug, name, speech_daily_minutes, speech_monthly_minutes, created_at, archived_at",
        )
        .bind(Uuid::new_v4())
        .bind(slug)
        .bind(name)
        .bind(speech_daily_minutes)
        .bind(speech_monthly_minutes)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(team_from).transpose()
    }

    async fn get_team(&self, team_id: Uuid) -> StoreResult<Option<Team>> {
        sqlx::query(
            "SELECT id, slug, name, speech_daily_minutes, speech_monthly_minutes, created_at, archived_at
             FROM teams WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(team_id)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(team_from)
        .transpose()
    }

    async fn get_team_by_slug(&self, slug: &str) -> StoreResult<Option<Team>> {
        sqlx::query(
            "SELECT id, slug, name, speech_daily_minutes, speech_monthly_minutes, created_at, archived_at
             FROM teams WHERE slug = $1 AND deleted_at IS NULL",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(team_from)
        .transpose()
    }

    async fn list_teams(&self) -> StoreResult<Vec<Team>> {
        sqlx::query(
            "SELECT id, slug, name, speech_daily_minutes, speech_monthly_minutes, created_at, archived_at
             FROM teams WHERE deleted_at IS NULL ORDER BY created_at, slug",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(team_from)
        .collect()
    }

    async fn create_team_join_code(
        &self,
        team_id: Uuid,
        code_prefix: &str,
        code_hash: &[u8],
        max_uses: Option<i32>,
        note: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> StoreResult<TeamJoinCode> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        let row = sqlx::query(
            "INSERT INTO team_join_codes
             (id, team_id, code_prefix, code_hash, max_uses, note, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id, team_id, code_prefix, max_uses, uses_count, note, expires_at, revoked_at, created_at",
        )
        .bind(Uuid::new_v4())
        .bind(team_id)
        .bind(code_prefix)
        .bind(code_hash)
        .bind(max_uses)
        .bind(note)
        .bind(expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        team_join_code_from(&row)
    }

    async fn list_team_join_codes(&self, team_id: Uuid) -> StoreResult<Vec<TeamJoinCode>> {
        sqlx::query(
            "SELECT id, team_id, code_prefix, max_uses, uses_count, note, expires_at, revoked_at, created_at
             FROM team_join_codes WHERE team_id = $1 ORDER BY created_at DESC",
        )
        .bind(team_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(team_join_code_from)
        .collect()
    }

    async fn revoke_team_join_code(
        &self,
        team_id: Uuid,
        code_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let r = sqlx::query(
            "UPDATE team_join_codes SET revoked_at = $3
             WHERE team_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(team_id)
        .bind(code_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn revoke_all_team_join_codes(
        &self,
        team_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<u64> {
        let r = sqlx::query(
            "UPDATE team_join_codes SET revoked_at = $2
             WHERE team_id = $1 AND revoked_at IS NULL",
        )
        .bind(team_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected())
    }

    async fn join_team_by_code(
        &self,
        user_id: Uuid,
        code_hash: &[u8],
        now: DateTime<Utc>,
    ) -> StoreResult<JoinTeamOutcome> {
        let mut tx = self.pool.begin().await?;
        if sqlx::query("SELECT id FROM teams WHERE id=(SELECT team_id FROM team_join_codes WHERE code_hash=$1) AND archived_at IS NULL FOR SHARE").bind(code_hash).fetch_optional(&mut *tx).await?.is_none(){return Ok(JoinTeamOutcome::InvalidCode)}
        let Some(row) = sqlx::query(
            "SELECT c.id AS code_id, c.team_id, c.max_uses, c.uses_count, c.expires_at, c.revoked_at,
                    t.slug, t.name, t.archived_at
             FROM team_join_codes c
             JOIN teams t ON t.id = c.team_id
             WHERE c.code_hash = $1
             FOR UPDATE OF c",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.rollback().await?;
            return Ok(JoinTeamOutcome::InvalidCode);
        };

        let code_id: Uuid = row.try_get("code_id")?;
        let team_id: Uuid = row.try_get("team_id")?;
        let max_uses: Option<i32> = row.try_get("max_uses")?;
        let uses_count: i32 = row.try_get("uses_count")?;
        let expires_at: Option<DateTime<Utc>> = row.try_get("expires_at")?;
        let revoked_at: Option<DateTime<Utc>> = row.try_get("revoked_at")?;
        let archived_at: Option<DateTime<Utc>> = row.try_get("archived_at")?;
        let slug: String = row.try_get("slug")?;
        let name: String = row.try_get("name")?;

        if archived_at.is_some()
            || revoked_at.is_some()
            || expires_at.is_some_and(|e| e <= now)
            || max_uses.is_some_and(|m| uses_count >= m)
        {
            tx.rollback().await?;
            return Ok(JoinTeamOutcome::InvalidCode);
        }

        let already: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM team_memberships WHERE team_id = $1 AND user_id = $2)",
        )
        .bind(team_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        if already {
            tx.rollback().await?;
            return Ok(JoinTeamOutcome::AlreadyMember);
        }

        sqlx::query("UPDATE team_join_codes SET uses_count = uses_count + 1 WHERE id = $1")
            .bind(code_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO team_memberships (team_id, user_id, role, joined_via_code_id, joined_at)
             VALUES ($1, $2, 'member', $3, $4)",
        )
        .bind(team_id)
        .bind(user_id)
        .bind(code_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(JoinTeamOutcome::Joined(TeamMembershipSummary {
            icon: Default::default(),
            id: team_id,
            slug,
            name,
            role: TeamRole::Member,
            joined_at: now,
        }))
    }

    async fn leave_team(&self, user_id: Uuid, team_id: Uuid) -> StoreResult<LeaveTeamOutcome> {
        let mut tx = self.pool.begin().await?;
        if sqlx::query("SELECT id FROM teams WHERE id=$1 AND archived_at IS NULL FOR SHARE")
            .bind(team_id)
            .fetch_optional(&mut *tx)
            .await?
            .is_none()
        {
            return Ok(LeaveTeamOutcome::NotMember);
        }
        let row: Option<(String, Uuid)> = sqlx::query_as(
            "SELECT role, grant_id FROM team_memberships
             WHERE team_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(team_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((role, grant_id)) = row else {
            tx.rollback().await?;
            return Ok(LeaveTeamOutcome::NotMember);
        };
        if role == "owner" {
            let other_owners: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM team_memberships
                 WHERE team_id = $1 AND user_id <> $2 AND role = 'owner'",
            )
            .bind(team_id)
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
            if other_owners == 0 {
                tx.rollback().await?;
                return Ok(LeaveTeamOutcome::SoleOwner);
            }
        }
        sqlx::query("DELETE FROM team_memberships WHERE team_id = $1 AND user_id = $2")
            .bind(team_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        freeze_bundles_for_grant_tx(&mut tx, grant_id, Some(user_id), "member_left", Utc::now())
            .await?;
        tx.commit().await?;
        Ok(LeaveTeamOutcome::Left)
    }

    async fn list_user_teams(&self, user_id: Uuid) -> StoreResult<Vec<TeamMembershipSummary>> {
        let rows = sqlx::query(
            "SELECT t.id, t.slug, t.name, m.role, m.joined_at,t.icon_mode,t.icon_preset,t.icon_sha256,t.icon_content_type
             FROM team_memberships m
             JOIN teams t ON t.id = m.team_id
             WHERE m.user_id = $1 AND NOT m.gateway_disabled AND t.archived_at IS NULL
             ORDER BY m.joined_at, t.slug",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let role_str: String = r.try_get("role")?;
                Ok(TeamMembershipSummary {
                    icon: crate::icons::Meta::row(r)?,
                    id: r.try_get("id")?,
                    slug: r.try_get("slug")?,
                    name: r.try_get("name")?,
                    role: TeamRole::parse(&role_str)
                        .ok_or_else(|| anyhow::anyhow!("bad team role in db"))?,
                    joined_at: r.try_get("joined_at")?,
                })
            })
            .collect()
    }

    async fn list_team_members(&self, team_id: Uuid) -> StoreResult<Vec<TeamMemberRecord>> {
        sqlx::query(
            "SELECT team_id, user_id, role, joined_via_code_id, joined_at
             FROM team_memberships WHERE team_id = $1 ORDER BY joined_at, user_id",
        )
        .bind(team_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(team_member_from)
        .collect()
    }

    async fn add_team_member(
        &self,
        team_id: Uuid,
        user_id: Uuid,
        role: TeamRole,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let r = sqlx::query(
            "INSERT INTO team_memberships (team_id, user_id, role, joined_at)
             SELECT t.id, u.id, $3, $4 FROM teams t, users u
             WHERE t.id = $1 AND u.id = $2 AND t.archived_at IS NULL FOR SHARE OF t
             ON CONFLICT (team_id, user_id) DO UPDATE SET role = EXCLUDED.role",
        )
        .bind(team_id)
        .bind(user_id)
        .bind(role.as_str())
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn remove_team_member(&self, team_id: Uuid, user_id: Uuid) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        if !remove_team_member_tx(&mut tx, team_id, user_id).await? {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn is_team_member(&self, user_id: Uuid, team_id: Uuid) -> StoreResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM team_memberships m
                JOIN teams t ON t.id = m.team_id
                WHERE m.user_id = $1 AND m.team_id = $2 AND t.archived_at IS NULL
            )",
        )
        .bind(user_id)
        .bind(team_id)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn effective_speech_limits(&self, user_id: Uuid) -> StoreResult<Limits> {
        let row: Option<(i32, i32)> = sqlx::query_as(
            "SELECT
                COALESCE(
                    u.speech_daily_override_minutes,
                    (SELECT MAX(t.speech_daily_minutes)
                     FROM team_memberships m
                     JOIN teams t ON t.id = m.team_id
                     WHERE m.user_id = u.id AND t.archived_at IS NULL),
                    0
                )::int,
                COALESCE(
                    u.speech_monthly_override_minutes,
                    (SELECT MAX(t.speech_monthly_minutes)
                     FROM team_memberships m
                     JOIN teams t ON t.id = m.team_id
                     WHERE m.user_id = u.id AND t.archived_at IS NULL),
                    0
                )::int
             FROM users u WHERE u.id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        let (daily_min, monthly_min) = row.unwrap_or((0, 0));
        Ok(Limits {
            daily_ms: i64::from(daily_min.max(0)) * 60_000,
            monthly_ms: i64::from(monthly_min.max(0)) * 60_000,
        })
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        let a = sqlx::query("DELETE FROM email_codes WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let b = sqlx::query("DELETE FROM sessions WHERE refresh_expires_at < $1")
            .bind(now - chrono::Duration::days(7))
            .execute(&self.pool)
            .await?
            .rows_affected();
        let c = sqlx::query("DELETE FROM auth_challenges WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let d = sqlx::query("DELETE FROM auth_rate_buckets WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let e = sqlx::query("DELETE FROM auth_ip_bans WHERE banned_until < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let f = sqlx::query("DELETE FROM deleted_identity_tombstones WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let g = sqlx::query("DELETE FROM team_bundle_pop_nonces WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let h = sqlx::query("DELETE FROM team_bundle_idempotency WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let i = sqlx::query("DELETE FROM desktop_update_pop_nonces WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(a + b + c + d + e + f + g + h + i)
    }
}

const VERSION_COLS: &str = "version, sha256, size, signature, key_id, source_commit, \
                            published_at, yanked_at, yank_reason";
const SKILL_COLS: &str =
    "name, display_name, description, icon_url, policy, visibility, team_id, created_at";

fn version_from(row: &PgRow) -> StoreResult<VersionRecord> {
    Ok(VersionRecord {
        version: row.try_get("version")?,
        sha256: row.try_get("sha256")?,
        size: row.try_get("size")?,
        signature: row.try_get("signature")?,
        key_id: row.try_get("key_id")?,
        commit: row.try_get("source_commit")?,
        published_at: row.try_get("published_at")?,
        yanked_at: row.try_get("yanked_at")?,
        yank_reason: row.try_get("yank_reason")?,
    })
}

fn skill_from(row: &PgRow) -> StoreResult<SkillRecord> {
    let p: String = row.try_get("policy")?;
    let v: String = row.try_get("visibility")?;
    Ok(SkillRecord {
        name: row.try_get("name")?,
        display_name: row.try_get("display_name")?,
        description: row.try_get("description")?,
        icon_url: row.try_get("icon_url")?,
        policy: Policy::parse(&p).ok_or_else(|| anyhow::anyhow!("bad skill policy in db"))?,
        visibility: Visibility::parse(&v)
            .ok_or_else(|| anyhow::anyhow!("bad skill visibility in db"))?,
        team_id: row.try_get("team_id")?,
        created_at: row.try_get("created_at")?,
    })
}

fn publisher_token_from(row: &PgRow) -> StoreResult<PublisherToken> {
    Ok(PublisherToken {
        id: row.try_get("id")?,
        note: row.try_get("note")?,
        allowed_team_id: row.try_get("allowed_team_id")?,
        allow_public: row.try_get("allow_public")?,
        created_at: row.try_get("created_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

#[async_trait]
impl SkillStore for PgStore {
    async fn user_role(&self, user_id: Uuid) -> StoreResult<Role> {
        let role: Option<String> = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(role
            .as_deref()
            .and_then(Role::parse)
            .unwrap_or(Role::Member))
    }

    async fn set_role(&self, id: &Identifier, role: Role) -> StoreResult<bool> {
        let r = sqlx::query(
            "UPDATE users SET role = $3 WHERE id = \
             (SELECT user_id FROM identities WHERE kind = $1 AND value = $2)",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .bind(role.as_str())
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn create_publisher_token_scoped(
        &self,
        token_hash: &[u8],
        note: &str,
        allowed_team_id: Option<Uuid>,
        allow_public: bool,
        now: DateTime<Utc>,
    ) -> StoreResult<PublisherToken> {
        let mut tx = self.pool.begin().await?;
        if let Some(t) = allowed_team_id {
            lock_active(&mut tx, t).await?;
        }
        let row = sqlx::query(
            "INSERT INTO publisher_tokens
             (id, token_hash, note, allowed_team_id, allow_public, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id, note, allowed_team_id, allow_public, created_at, revoked_at",
        )
        .bind(Uuid::new_v4())
        .bind(token_hash)
        .bind(note)
        .bind(allowed_team_id)
        .bind(allow_public)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        publisher_token_from(&row)
    }

    async fn find_active_publisher_token(
        &self,
        token_hash: &[u8],
    ) -> StoreResult<Option<PublisherToken>> {
        sqlx::query(
            "SELECT id, note, allowed_team_id, allow_public, created_at, revoked_at
             FROM publisher_tokens WHERE token_hash = $1 AND revoked_at IS NULL AND (allowed_team_id IS NULL OR EXISTS(SELECT FROM teams WHERE id=allowed_team_id AND archived_at IS NULL))",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(publisher_token_from)
        .transpose()
    }

    async fn list_publisher_tokens(&self) -> StoreResult<Vec<PublisherToken>> {
        sqlx::query(
            "SELECT id, note, allowed_team_id, allow_public, created_at, revoked_at
             FROM publisher_tokens ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(publisher_token_from)
        .collect()
    }

    async fn revoke_publisher_token(&self, id: Uuid, now: DateTime<Utc>) -> StoreResult<bool> {
        let r = sqlx::query(
            "UPDATE publisher_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn publish_version(
        &self,
        v: NewVersion,
        now: DateTime<Utc>,
    ) -> StoreResult<PublishOutcome> {
        let mut tx = self.pool.begin().await?;
        if let Some(t) = v.team_id {
            lock_active(&mut tx, t).await?;
        }
        if let Some((id, scope)) = v.publisher {
            if let Some(t) = scope {
                lock_active(&mut tx, t).await?;
            }
            sqlx::query(
                "SELECT id FROM publisher_tokens WHERE id=$1 AND revoked_at IS NULL FOR SHARE",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO skills (name, display_name, description, icon_url, visibility, team_id, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(&v.name)
        .bind(&v.display_name)
        .bind(&v.description)
        .bind(&v.icon_url)
        .bind(v.visibility.as_str())
        .bind(v.team_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let skill_row =
            sqlx::query("SELECT visibility, team_id FROM skills WHERE name = $1 FOR UPDATE")
                .bind(&v.name)
                .fetch_one(&mut *tx)
                .await?;
        let existing_vis: String = skill_row.try_get("visibility")?;
        let existing_team: Option<Uuid> = skill_row.try_get("team_id")?;
        if existing_vis != v.visibility.as_str() || existing_team != v.team_id {
            tx.rollback().await?;
            return Ok(PublishOutcome::OwnershipConflict);
        }

        let existing: Option<String> = sqlx::query_scalar(
            "SELECT sha256 FROM skill_versions WHERE skill_name = $1 AND version = $2",
        )
        .bind(&v.name)
        .bind(&v.version.version)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(sha) = existing {
            tx.rollback().await?;
            return Ok(if sha == v.version.sha256 {
                PublishOutcome::Unchanged
            } else {
                PublishOutcome::Conflict
            });
        }
        let current: Option<String> = sqlx::query_scalar(
            "SELECT sha256 FROM skill_versions WHERE skill_name = $1 AND yanked_at IS NULL \
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(&v.name)
        .fetch_optional(&mut *tx)
        .await?;
        if current.as_deref() == Some(v.version.sha256.as_str()) {
            tx.rollback().await?;
            return Ok(PublishOutcome::Unchanged);
        }
        let r = &v.version;
        sqlx::query(
            "INSERT INTO skill_versions (skill_name, version, sha256, size, signature, key_id, \
             source_commit, bundle, published_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&v.name)
        .bind(&r.version)
        .bind(&r.sha256)
        .bind(r.size)
        .bind(&r.signature)
        .bind(&r.key_id)
        .bind(&r.commit)
        .bind(&v.bundle)
        .bind(r.published_at)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE skills
             SET description = $2,
                 display_name = COALESCE($3, display_name),
                 icon_url = COALESCE($4, icon_url)
             WHERE name = $1",
        )
        .bind(&v.name)
        .bind(&v.description)
        .bind(&v.display_name)
        .bind(&v.icon_url)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(PublishOutcome::Created)
    }

    async fn list_skills(&self) -> StoreResult<Vec<SkillRecord>> {
        sqlx::query(&format!("SELECT {SKILL_COLS} FROM skills WHERE (visibility='public' OR EXISTS(SELECT FROM teams WHERE id=skills.team_id AND archived_at IS NULL)) ORDER BY name"))
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(skill_from)
            .collect()
    }

    async fn list_skills_for_user(&self, user_id: Uuid) -> StoreResult<Vec<SkillRecord>> {
        sqlx::query(
            "SELECT s.name, s.display_name, s.description, s.icon_url, s.policy, s.visibility, \
                    s.team_id, s.created_at
             FROM skills s
             WHERE s.visibility = 'public'
                OR (s.visibility = 'team' AND EXISTS (
                    SELECT 1 FROM team_memberships m
                    JOIN teams t ON t.id = m.team_id
                    WHERE m.user_id = $1 AND m.team_id = s.team_id AND t.archived_at IS NULL
                ))
             ORDER BY s.name",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(skill_from)
        .collect()
    }

    async fn get_skill(&self, name: &str) -> StoreResult<Option<SkillRecord>> {
        sqlx::query(&format!("SELECT {SKILL_COLS} FROM skills WHERE name = $1 AND (visibility='public' OR EXISTS(SELECT FROM teams WHERE id=skills.team_id AND archived_at IS NULL))"))
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(skill_from)
            .transpose()
    }

    async fn get_skill_for_user(
        &self,
        user_id: Uuid,
        name: &str,
    ) -> StoreResult<Option<SkillRecord>> {
        sqlx::query(
            "SELECT s.name, s.display_name, s.description, s.icon_url, s.policy, s.visibility, \
                    s.team_id, s.created_at
             FROM skills s
             WHERE s.name = $2
               AND (s.visibility = 'public'
                 OR (s.visibility = 'team' AND EXISTS (
                     SELECT 1 FROM team_memberships m
                     JOIN teams t ON t.id = m.team_id
                     WHERE m.user_id = $1 AND m.team_id = s.team_id AND t.archived_at IS NULL
                 )))",
        )
        .bind(user_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(skill_from)
        .transpose()
    }

    async fn resolve_team_id_by_slug(&self, slug: &str) -> StoreResult<Option<Uuid>> {
        Ok(
            sqlx::query_scalar("SELECT id FROM teams WHERE slug = $1 AND archived_at IS NULL")
                .bind(slug)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn resolve_team_ref(&self, team_id: Uuid) -> StoreResult<Option<TeamRef>> {
        let row =
            sqlx::query("SELECT id, slug, name FROM teams WHERE id = $1 AND deleted_at IS NULL")
                .bind(team_id)
                .fetch_optional(&self.pool)
                .await?;
        row.map(|r| {
            Ok(TeamRef {
                id: r.try_get("id")?,
                slug: r.try_get("slug")?,
                name: r.try_get("name")?,
            })
        })
        .transpose()
    }

    async fn list_versions(&self, name: &str) -> StoreResult<Vec<VersionRecord>> {
        sqlx::query(&format!(
            "SELECT {VERSION_COLS} FROM skill_versions WHERE skill_name = $1 AND EXISTS(SELECT FROM skills WHERE name=$1 AND (visibility='public' OR EXISTS(SELECT FROM teams WHERE id=skills.team_id AND archived_at IS NULL))) ORDER BY seq DESC"
        ))
        .bind(name)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(version_from)
        .collect()
    }

    async fn get_bundle(
        &self,
        name: &str,
        version: &str,
    ) -> StoreResult<Option<(VersionRecord, Vec<u8>)>> {
        let Some(row) = sqlx::query(&format!(
            "SELECT {VERSION_COLS}, bundle FROM skill_versions \
             WHERE skill_name = $1 AND EXISTS(SELECT FROM skills WHERE name=$1 AND (visibility='public' OR EXISTS(SELECT FROM teams WHERE id=skills.team_id AND archived_at IS NULL))) AND version = $2"
        ))
        .bind(name)
        .bind(version)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some((version_from(&row)?, row.try_get("bundle")?)))
    }

    async fn set_policy(&self, name: &str, policy: Policy) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        if let Some(t) = sqlx::query_scalar::<_, Uuid>(
            "SELECT team_id FROM skills WHERE name=$1 AND visibility='team'",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        {
            lock_active(&mut tx, t).await?;
        }
        let r = sqlx::query("UPDATE skills SET policy = $2 WHERE name = $1")
            .bind(name)
            .bind(policy.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(r.rows_affected() == 1)
    }

    async fn set_skill_visibility(
        &self,
        name: &str,
        visibility: Visibility,
        team_id: Option<Uuid>,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        if let Some(t) = team_id {
            lock_active(&mut tx, t).await?;
        }
        if let Some(t) = sqlx::query_scalar::<_, Uuid>(
            "SELECT team_id FROM skills WHERE name=$1 AND visibility='team'",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        {
            lock_active(&mut tx, t).await?;
        }
        let r = sqlx::query("UPDATE skills SET visibility = $2, team_id = $3 WHERE name = $1")
            .bind(name)
            .bind(visibility.as_str())
            .bind(team_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(r.rows_affected() == 1)
    }

    async fn set_yanked(
        &self,
        name: &str,
        version: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        if let Some(t) = sqlx::query_scalar::<_, Uuid>(
            "SELECT team_id FROM skills WHERE name=$1 AND visibility='team'",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        {
            lock_active(&mut tx, t).await?;
        }
        let r = match reason {
            Some(reason) => {
                sqlx::query(
                    "UPDATE skill_versions SET yanked_at = COALESCE(yanked_at, $3), \
                     yank_reason = $4 WHERE skill_name = $1 AND version = $2",
                )
                .bind(name)
                .bind(version)
                .bind(now)
                .bind(reason)
                .execute(&mut *tx)
                .await?
            }
            None => {
                sqlx::query(
                    "UPDATE skill_versions SET yanked_at = NULL, yank_reason = NULL \
                     WHERE skill_name = $1 AND version = $2",
                )
                .bind(name)
                .bind(version)
                .execute(&mut *tx)
                .await?
            }
        };
        tx.commit().await?;
        Ok(r.rows_affected() == 1)
    }

    async fn replace_device_skills(
        &self,
        device_id: Uuid,
        installed: &[(String, String)],
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM device_skills WHERE device_id = $1")
            .bind(device_id)
            .execute(&mut *tx)
            .await?;
        let names: Vec<&str> = installed.iter().map(|(n, _)| n.as_str()).collect();
        let versions: Vec<&str> = installed.iter().map(|(_, v)| v.as_str()).collect();
        sqlx::query(
            "INSERT INTO device_skills (device_id, skill_name, version, reported_at) \
             SELECT $1, r.name, r.version, $4 \
             FROM UNNEST($2::text[], $3::text[]) AS r(name, version) \
             JOIN skills s ON s.name = r.name WHERE s.visibility='public' OR EXISTS(SELECT FROM teams WHERE id=s.team_id AND archived_at IS NULL FOR SHARE)",
        )
        .bind(device_id)
        .bind(&names)
        .bind(&versions)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn install_counts(&self, name: &str) -> StoreResult<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT ds.version, COUNT(*) AS devices FROM device_skills ds \
             JOIN devices d ON d.id = ds.device_id \
             WHERE ds.skill_name = $1 AND EXISTS(SELECT FROM skills WHERE name=$1 AND (visibility='public' OR EXISTS(SELECT FROM teams WHERE id=skills.team_id AND archived_at IS NULL))) AND d.revoked_at IS NULL \
             GROUP BY ds.version ORDER BY ds.version",
        )
        .bind(name)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| Ok((r.try_get("version")?, r.try_get("devices")?)))
            .collect()
    }
}

// Serialize admission and settlement per member, including their first intent.
async fn lock_quota_member(tx: &mut sqlx::PgConnection, user: Uuid) -> StoreResult<()> {
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(user)
        .fetch_one(tx)
        .await?;
    Ok(())
}

async fn usage(
    db: &mut sqlx::PgConnection,
    user: Uuid,
    day: NaiveDate,
    include_reserved: bool,
) -> StoreResult<Usage> {
    let (daily_ms, monthly_ms): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(duration_ms) FILTER (WHERE admitted_day=$2),0)::bigint, COALESCE(SUM(duration_ms),0)::bigint
        FROM speech_usage WHERE user_id=$1 AND admitted_day >= $3 AND admitted_day < ($3::date + INTERVAL '1 month')
        AND (state IN ('confirmed','collected') OR ($4 AND state='reserved'))",
    )
    .bind(user)
    .bind(day)
    .bind(month(day))
    .bind(include_reserved)
    .fetch_one(db)
    .await?;
    Ok(Usage {
        daily_ms,
        monthly_ms,
    })
}

async fn global_usage(
    db: &mut sqlx::PgConnection,
    day: NaiveDate,
    include_reserved: bool,
) -> StoreResult<Usage> {
    let (daily_ms, monthly_ms): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(duration_ms) FILTER (WHERE admitted_day=$1),0)::bigint, COALESCE(SUM(duration_ms),0)::bigint
        FROM speech_usage WHERE admitted_day >= $2 AND admitted_day < ($2::date + INTERVAL '1 month')
        AND (state IN ('confirmed','collected') OR ($3 AND state='reserved'))",
    )
    .bind(day)
    .bind(month(day))
    .bind(include_reserved)
    .fetch_one(db)
    .await?;
    Ok(Usage {
        daily_ms,
        monthly_ms,
    })
}

#[async_trait]
impl QuotaStore for PgStore {
    async fn has_upload_intent(&self, user: Uuid, key: Uuid) -> StoreResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM speech_usage WHERE user_id=$1 AND intent=$2)",
        )
        .bind(user)
        .bind(key)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn admit_job_guarded(
        &self,
        r: &Reservation,
        limits: Limits,
        global_limits: Option<Limits>,
        max_active_jobs: Option<u32>,
        payload: Option<&[u8]>,
    ) -> StoreResult<Admission> {
        let mut tx = self.pool.begin().await?;
        if global_limits.is_some() {
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(GLOBAL_SPEECH_LOCK_KEY)
                .execute(&mut *tx)
                .await?;
        }
        lock_quota_member(&mut tx, r.user).await?;
        let existing: Option<(Uuid, Vec<u8>)> = sqlx::query_as(
            "SELECT job_id,fingerprint FROM speech_usage WHERE user_id=$1 AND intent=$2",
        )
        .bind(r.user)
        .bind(r.key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((job, fingerprint)) = existing {
            return Ok(if fingerprint == r.fingerprint {
                Admission::Existing(job)
            } else {
                Admission::Conflict
            });
        }
        if let Some(cap) = max_active_jobs {
            let active: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM speech_usage WHERE user_id=$1 AND state='reserved'",
            )
            .bind(r.user)
            .fetch_one(&mut *tx)
            .await?;
            if active >= i64::from(cap) {
                return Ok(Admission::TooManyActiveJobs);
            }
        }
        if !limits.permits(usage(&mut tx, r.user, r.day, true).await?, r.estimated_ms)? {
            return Ok(Admission::Exceeded);
        }
        if let Some(gl) = global_limits {
            if !gl.permits(global_usage(&mut tx, r.day, true).await?, r.estimated_ms)? {
                return Ok(Admission::GlobalExceeded);
            }
        }
        sqlx::query("INSERT INTO speech_usage (user_id,intent,job_id,fingerprint,admitted_day,state,duration_ms) VALUES ($1,$2,$3,$4,$5,'reserved',$6)")
            .bind(r.user)
            .bind(r.key)
            .bind(r.job)
            .bind(r.fingerprint.as_slice())
            .bind(r.day)
            .bind(r.estimated_ms)
            .execute(&mut *tx)
            .await?;
        if let Some(bytes) = payload {
            sqlx::query("INSERT INTO speech_jobs(user_id,job_id,payload) VALUES($1,$2,$3)")
                .bind(r.user)
                .bind(r.job)
                .bind(bytes)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(Admission::Created(r.job))
    }

    async fn resize_hold(
        &self,
        user: Uuid,
        job: Uuid,
        amount: i64,
        limits: Limits,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        lock_quota_member(&mut tx, user).await?;
        let row: Option<(NaiveDate, i64)> = sqlx::query_as(
            "SELECT admitted_day,duration_ms FROM speech_usage WHERE user_id=$1 AND job_id=$2 AND state='reserved'",
        )
        .bind(user)
        .bind(job)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((day, old)) = row else {
            return Ok(false);
        };
        let mut available = usage(&mut tx, user, day, true).await?;
        available.daily_ms -= old;
        available.monthly_ms -= old;
        if !limits.permits(available, amount)? {
            return Ok(false);
        }
        sqlx::query("UPDATE speech_usage SET duration_ms=$3 WHERE user_id=$1 AND job_id=$2")
            .bind(user)
            .bind(job)
            .bind(amount)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn job_keys(&self) -> StoreResult<Vec<(Uuid, Uuid)>> {
        Ok(sqlx::query_as("SELECT user_id,job_id FROM speech_jobs")
            .fetch_all(&self.pool)
            .await?)
    }

    async fn job_checkpoint(&self, user: Uuid, job: Uuid) -> StoreResult<Option<Checkpoint>> {
        let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT revision,payload FROM speech_jobs WHERE user_id=$1 AND job_id=$2",
        )
        .bind(user)
        .bind(job)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(revision, payload)| Checkpoint { revision, payload }))
    }

    async fn change_job(
        &self,
        user: Uuid,
        job: Uuid,
        revision: i64,
        payload: Option<&[u8]>,
        event: Option<QuotaEvent>,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        lock_quota_member(&mut tx, user).await?;
        let changed = match payload {
            Some(bytes) => sqlx::query(
                "UPDATE speech_jobs SET revision=revision+1,payload=$4 WHERE user_id=$1 AND job_id=$2 AND revision=$3",
            )
            .bind(user)
            .bind(job)
            .bind(revision)
            .bind(bytes)
            .execute(&mut *tx)
            .await?,
            None => sqlx::query(
                "DELETE FROM speech_jobs WHERE user_id=$1 AND job_id=$2 AND revision=$3",
            )
            .bind(user)
            .bind(job)
            .bind(revision)
            .execute(&mut *tx)
            .await?,
        };
        if changed.rows_affected() == 0 {
            return Ok(false);
        }
        if payload.is_none() {
            sqlx::query(
                "UPDATE speech_usage SET intent=$3,fingerprint=$4 WHERE user_id=$1 AND job_id=$2",
            )
            .bind(user)
            .bind(job)
            .bind(Uuid::new_v4())
            .bind([0u8; 32].as_slice())
            .execute(&mut *tx)
            .await?;
        }
        if let Some(event) = event {
            apply_quota_event(&mut tx, user, job, event).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn quota_event(&self, user: Uuid, job: Uuid, event: QuotaEvent) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        lock_quota_member(&mut tx, user).await?;
        apply_quota_event(&mut tx, user, job, event).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn admission_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage> {
        usage(&mut *self.pool.acquire().await?, user, day, true).await
    }

    async fn confirmed_usage(&self, user: Uuid, day: NaiveDate) -> StoreResult<Usage> {
        usage(&mut *self.pool.acquire().await?, user, day, false).await
    }

    async fn global_admission_usage(&self, day: NaiveDate) -> StoreResult<Usage> {
        global_usage(&mut *self.pool.acquire().await?, day, true).await
    }

    async fn active_job_count(&self, user: Uuid) -> StoreResult<u32> {
        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM speech_usage WHERE user_id=$1 AND state='reserved'",
        )
        .bind(user)
        .fetch_one(&self.pool)
        .await?;
        Ok(u32::try_from(active.max(0)).unwrap_or(u32::MAX))
    }
}

async fn apply_quota_event(
    db: &mut sqlx::PgConnection,
    user: Uuid,
    job: Uuid,
    event: QuotaEvent,
) -> StoreResult<()> {
    let (state, amount): (String, i64) =
        sqlx::query_as("SELECT state,duration_ms FROM speech_usage WHERE user_id=$1 AND job_id=$2")
            .bind(user)
            .bind(job)
            .fetch_one(&mut *db)
            .await?;
    let (next_state, next_amount) = transition(&state, amount, event)?;
    if next_state != state || next_amount != amount {
        sqlx::query(
            "UPDATE speech_usage SET state=$3,duration_ms=$4 WHERE user_id=$1 AND job_id=$2",
        )
        .bind(user)
        .bind(job)
        .bind(next_state)
        .bind(next_amount)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

// ------------------------------------------------------- organization LLM gateway

/// Columns shared by every query that returns a joined model row.
const LLM_MODEL_COLUMNS: &str = "m.team_id, m.model_id, m.upstream_id, m.display_name, m.vendor, \
     u.protocol, u.base_url, m.context_window, m.max_output_tokens, m.supports_vision, \
     m.supports_thinking, m.is_default, m.sort_order, m.price_input_per_1m_micro, \
     m.price_cache_read_per_1m_micro, m.price_cache_write_per_1m_micro, \
     m.price_output_per_1m_micro, m.enabled";

fn llm_model_from(row: &PgRow) -> StoreResult<LlmModelRow> {
    Ok(LlmModelRow {
        team_id: row.try_get("team_id")?,
        model_id: row.try_get("model_id")?,
        upstream_id: row.try_get("upstream_id")?,
        display_name: row.try_get("display_name")?,
        vendor: row.try_get("vendor")?,
        protocol: row.try_get("protocol")?,
        base_url: row.try_get("base_url")?,
        context_window: row.try_get("context_window")?,
        max_output_tokens: row.try_get("max_output_tokens")?,
        supports_vision: row.try_get("supports_vision")?,
        supports_thinking: row.try_get("supports_thinking")?,
        is_default: row.try_get("is_default")?,
        sort_order: row.try_get("sort_order")?,
        prices: LlmPrices {
            input_per_1m_micro: row.try_get("price_input_per_1m_micro")?,
            cache_read_per_1m_micro: row.try_get("price_cache_read_per_1m_micro")?,
            cache_write_per_1m_micro: row.try_get("price_cache_write_per_1m_micro")?,
            output_per_1m_micro: row.try_get("price_output_per_1m_micro")?,
        },
        enabled: row.try_get("enabled")?,
        priority_rank: row.try_get::<i32, _>("priority_rank").unwrap_or(0),
        hide_reasoning_effort: row
            .try_get::<Option<bool>, _>("hide_reasoning_effort")
            .unwrap_or(None),
        allowed_reasoning_efforts: row
            .try_get::<Option<Vec<String>>, _>("allowed_reasoning_efforts")
            .unwrap_or(None),
        default_reasoning_effort: row
            .try_get::<Option<String>, _>("default_reasoning_effort")
            .unwrap_or(None),
    })
}

fn llm_upstream_from(row: &PgRow) -> StoreResult<LlmUpstreamRow> {
    Ok(LlmUpstreamRow {
        id: row.try_get("id")?,
        team_id: row.try_get("team_id")?,
        vendor: row.try_get("vendor")?,
        protocol: row.try_get("protocol")?,
        base_url: row.try_get("base_url")?,
        key_version: row.try_get("key_version")?,
        key_nonce: row.try_get("key_nonce")?,
        encrypted_api_key: row.try_get("encrypted_api_key")?,
        key_hint: row.try_get("key_hint")?,
        enabled: row.try_get("enabled")?,
    })
}

fn llm_route_from(row: &PgRow) -> StoreResult<super::gateway::Route> {
    let m = llm_model_from(row)?;
    let (owner, aad) = match row.try_get::<Option<Uuid>, _>("credential_id")? {
        Some(id) => (
            id,
            format!(
                "route-v2:{}:{}",
                row.try_get::<Uuid, _>("endpoint_id")?,
                m.base_url
            ),
        ),
        None => (m.team_id, m.vendor.clone()),
    };
    let upstream = LlmUpstreamRow {
        id: m.upstream_id,
        team_id: owner,
        vendor: aad,
        protocol: m.protocol.clone(),
        base_url: m.base_url.clone(),
        key_version: row.try_get("key_version")?,
        key_nonce: row.try_get("key_nonce")?,
        encrypted_api_key: row.try_get("encrypted_api_key")?,
        key_hint: String::new(),
        enabled: true,
    };
    Ok(super::gateway::Route {
        model: m,
        upstream,
        target: row.try_get("upstream_model_id")?,
        group: row.try_get("group_key")?,
        cost: super::gateway::prices(row.try_get("cost_rates")?)?,
        currency: row.try_get("currency")?,
        cost_version: row.try_get("cost_version")?,
        billing_version: row.try_get("billing_version")?,
    })
}

fn llm_totals_from(row: &PgRow) -> StoreResult<LlmUsageTotals> {
    Ok(LlmUsageTotals {
        request_count: row.try_get("request_count")?,
        input_tokens: row.try_get("input_tokens")?,
        cache_read_tokens: row.try_get("cache_read_tokens")?,
        cache_write_tokens: row.try_get("cache_write_tokens")?,
        output_tokens: row.try_get("output_tokens")?,
        cost_micro_cny: row.try_get("cost_micro_cny")?,
    })
}

#[async_trait]
impl LlmStore for PgStore {
    async fn llm_reserve(
        &self,
        r: &super::gateway::Admission<'_>,
    ) -> StoreResult<Result<super::gateway::Hold, &'static str>> {
        super::gateway::reserve(&self.pool, r).await
    }
    async fn llm_route(
        &self,
        team: Uuid,
        model: &str,
    ) -> StoreResult<Option<super::gateway::Route>> {
        let mut routes = self.llm_routes(team, model).await?;
        if routes.is_empty() {
            Ok(None)
        } else {
            Ok(Some(routes.remove(0)))
        }
    }

    async fn llm_routes(&self, team: Uuid, model: &str) -> StoreResult<Vec<super::gateway::Route>> {
        const ROUTE_COLUMNS: &str =
            "b.team_id, b.model_id, b.upstream_id, b.display_name, b.vendor, \
            'anthropic'::text AS protocol, b.base_url, b.context_window, b.max_output_tokens, \
            false AS supports_vision, b.supports_thinking, false AS is_default, \
            0::smallint AS sort_order, b.billing_rates[1] AS price_input_per_1m_micro, \
            b.billing_rates[2] AS price_cache_read_per_1m_micro, \
            b.billing_rates[3] AS price_cache_write_per_1m_micro, \
            b.billing_rates[4] AS price_output_per_1m_micro, true AS enabled, \
            b.upstream_model_id, b.group_key, b.cost_version, b.billing_version, b.currency, \
            b.cost_rates, b.billing_rates, b.endpoint_id, b.credential_id, b.priority_rank, \
            b.hide_reasoning_effort, b.allowed_reasoning_efforts, b.default_reasoning_effort";
        let sql = format!(
            "SELECT {ROUTE_COLUMNS}, coalesce(c.key_version,u.key_version) AS key_version,
 coalesce(c.key_nonce,u.key_nonce) AS key_nonce,
 coalesce(c.encrypted_api_key,u.encrypted_api_key) AS encrypted_api_key
 FROM llm_bound b LEFT JOIN llm_credentials c ON c.id=b.credential_id
 LEFT JOIN team_llm_upstreams u ON b.credential_id IS NULL AND u.id=b.upstream_id AND u.team_id=b.team_id
 WHERE b.team_id=$1 AND b.model_id=$2 AND b.active
 AND EXISTS (SELECT 1 FROM llm_bound top WHERE top.team_id=$1 AND top.model_id=$2
             AND top.priority=1 AND top.active)
 ORDER BY b.priority, b.priority_rank, b.upstream_id"
        );
        let rows = sqlx::query(&sql)
            .bind(team)
            .bind(model)
            .fetch_all(&self.pool)
            .await?;
        if !rows.is_empty() {
            return rows.iter().map(llm_route_from).collect();
        }
        let legacy = sqlx::query(
            "SELECT m.*, coalesce(c.key_version,u.key_version) AS key_version,
 coalesce(c.key_nonce,u.key_nonce) AS key_nonce,
 coalesce(c.encrypted_api_key,u.encrypted_api_key) AS encrypted_api_key
 FROM llm_effective m LEFT JOIN llm_credentials c ON c.id=m.credential_id
 LEFT JOIN team_llm_upstreams u ON m.credential_id IS NULL AND u.id=m.upstream_id AND u.team_id=m.team_id
 WHERE m.team_id=$1 AND m.model_id=$2",
        )
        .bind(team)
        .bind(model)
        .fetch_optional(&self.pool)
        .await?;
        legacy
            .as_ref()
            .map(llm_route_from)
            .transpose()
            .map(|r| r.into_iter().collect())
    }

    async fn llm_put_upstream(&self, upstream: &NewLlmUpstream<'_>) -> StoreResult<Uuid> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, upstream.team_id).await?;
        let row = sqlx::query(
            "INSERT INTO team_llm_upstreams
             (id, team_id, vendor, protocol, base_url, key_version, key_nonce,
              encrypted_api_key, key_hint, enabled, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, NOW(), NOW())
             ON CONFLICT (team_id, vendor, protocol) DO UPDATE SET
                 base_url = EXCLUDED.base_url,
                 key_version = EXCLUDED.key_version,
                 key_nonce = EXCLUDED.key_nonce,
                 encrypted_api_key = EXCLUDED.encrypted_api_key,
                 key_hint = EXCLUDED.key_hint,
                 enabled = TRUE,
                 updated_at = NOW()
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(upstream.team_id)
        .bind(upstream.vendor)
        .bind(upstream.protocol)
        .bind(upstream.base_url)
        .bind(upstream.key_version)
        .bind(upstream.key_nonce)
        .bind(upstream.encrypted_api_key)
        .bind(upstream.key_hint)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.try_get("id")?)
    }

    async fn llm_get_upstream(
        &self,
        team_id: Uuid,
        vendor: &str,
        protocol: &str,
    ) -> StoreResult<Option<LlmUpstreamRow>> {
        sqlx::query(
            "SELECT id, team_id, vendor, protocol, base_url, key_version, key_nonce,
                    encrypted_api_key, key_hint, enabled
             FROM team_llm_upstreams
             WHERE team_id = $1 AND vendor = $2 AND protocol = $3",
        )
        .bind(team_id)
        .bind(vendor)
        .bind(protocol)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(llm_upstream_from)
        .transpose()
    }

    async fn llm_list_upstreams(&self, team_id: Uuid) -> StoreResult<Vec<LlmUpstreamRow>> {
        sqlx::query(
            "SELECT id, team_id, vendor, protocol, base_url, key_version, key_nonce,
                    encrypted_api_key, key_hint, enabled
             FROM team_llm_upstreams WHERE team_id = $1 ORDER BY vendor, protocol",
        )
        .bind(team_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(llm_upstream_from)
        .collect()
    }

    async fn llm_put_model(&self, model: &NewLlmModel<'_>) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, model.team_id).await?;
        let upstream_belongs: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM team_llm_upstreams WHERE id = $1 AND team_id = $2)",
        )
        .bind(model.upstream_id)
        .bind(model.team_id)
        .fetch_one(&mut *tx)
        .await?;
        anyhow::ensure!(upstream_belongs, "upstream does not belong to this team");
        if model.is_default && model.enabled {
            // Only one default per team (partial unique index); demote the rest.
            sqlx::query(
                "UPDATE team_llm_models SET is_default = FALSE
                 WHERE team_id = $1 AND is_default AND enabled AND model_id <> $2",
            )
            .bind(model.team_id)
            .bind(model.model_id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO team_llm_models
             (team_id, model_id, upstream_id, display_name, vendor, context_window,
              max_output_tokens, supports_vision, supports_thinking, is_default,
              price_input_per_1m_micro, price_cache_read_per_1m_micro,
              price_cache_write_per_1m_micro, price_output_per_1m_micro,
              sort_order, enabled)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
             ON CONFLICT (team_id, model_id) DO UPDATE SET
                 upstream_id = EXCLUDED.upstream_id,
                 display_name = EXCLUDED.display_name,
                 vendor = EXCLUDED.vendor,
                 context_window = EXCLUDED.context_window,
                 max_output_tokens = EXCLUDED.max_output_tokens,
                 supports_vision = EXCLUDED.supports_vision,
                 supports_thinking = EXCLUDED.supports_thinking,
                 is_default = EXCLUDED.is_default,
                 price_input_per_1m_micro = EXCLUDED.price_input_per_1m_micro,
                 price_cache_read_per_1m_micro = EXCLUDED.price_cache_read_per_1m_micro,
                 price_cache_write_per_1m_micro = EXCLUDED.price_cache_write_per_1m_micro,
                 price_output_per_1m_micro = EXCLUDED.price_output_per_1m_micro,
                 sort_order = EXCLUDED.sort_order,
                 enabled = EXCLUDED.enabled",
        )
        .bind(model.team_id)
        .bind(model.model_id)
        .bind(model.upstream_id)
        .bind(model.display_name)
        .bind(model.vendor)
        .bind(model.context_window)
        .bind(model.max_output_tokens)
        .bind(model.supports_vision)
        .bind(model.supports_thinking)
        .bind(model.is_default)
        .bind(model.prices.input_per_1m_micro)
        .bind(model.prices.cache_read_per_1m_micro)
        .bind(model.prices.cache_write_per_1m_micro)
        .bind(model.prices.output_per_1m_micro)
        .bind(model.sort_order)
        .bind(model.enabled)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn llm_list_models(&self, team_id: Uuid) -> StoreResult<Vec<LlmModelRow>> {
        let sql = format!(
            "SELECT {LLM_MODEL_COLUMNS}
             FROM team_llm_models m
             JOIN team_llm_upstreams u ON u.id = m.upstream_id
             WHERE m.team_id = $1
             ORDER BY m.sort_order, m.model_id"
        );
        sqlx::query(&sql)
            .bind(team_id)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(llm_model_from)
            .collect()
    }

    async fn llm_get_model(
        &self,
        team_id: Uuid,
        model_id: &str,
    ) -> StoreResult<Option<LlmModelRow>> {
        let sql = format!(
            "SELECT {LLM_MODEL_COLUMNS}
             FROM team_llm_models m
             JOIN team_llm_upstreams u ON u.id = m.upstream_id
             WHERE m.team_id = $1 AND m.model_id = $2 AND m.enabled AND u.enabled"
        );
        sqlx::query(&sql)
            .bind(team_id)
            .bind(model_id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(llm_model_from)
            .transpose()
    }

    async fn llm_put_policy(
        &self,
        team_id: Uuid,
        policy: &LlmPolicy,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        policy.validate()?;
        let allowed = policy
            .allowed_reasoning_efforts
            .as_deref()
            .and_then(crate::llm::effort::canonical_subset);
        sqlx::query(
            "INSERT INTO team_llm_policies
             (team_id, member_daily_cap_micro, member_monthly_cap_micro, team_daily_cap_micro,
              team_monthly_cap_micro, member_max_concurrent, member_rpm_limit,
              require_device_pop, hide_reasoning_effort, allowed_reasoning_efforts,
              default_reasoning_effort, hybrid_failover_mode, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (team_id) DO UPDATE SET
                 member_daily_cap_micro = EXCLUDED.member_daily_cap_micro,
                 member_monthly_cap_micro = EXCLUDED.member_monthly_cap_micro,
                 team_daily_cap_micro = EXCLUDED.team_daily_cap_micro,
                 team_monthly_cap_micro = EXCLUDED.team_monthly_cap_micro,
                 member_max_concurrent = EXCLUDED.member_max_concurrent,
                 member_rpm_limit = EXCLUDED.member_rpm_limit,
                 require_device_pop = EXCLUDED.require_device_pop,
                 hide_reasoning_effort = EXCLUDED.hide_reasoning_effort,
                 allowed_reasoning_efforts = EXCLUDED.allowed_reasoning_efforts,
                 default_reasoning_effort = EXCLUDED.default_reasoning_effort,
                 hybrid_failover_mode = EXCLUDED.hybrid_failover_mode,
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(team_id)
        .bind(policy.member_daily_cap_micro)
        .bind(policy.member_monthly_cap_micro)
        .bind(policy.team_daily_cap_micro)
        .bind(policy.team_monthly_cap_micro)
        .bind(policy.member_max_concurrent)
        .bind(policy.member_rpm_limit)
        .bind(policy.require_device_pop)
        .bind(policy.hide_reasoning_effort)
        .bind(allowed)
        .bind(policy.default_reasoning_effort.clone())
        .bind(policy.hybrid_failover_mode.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn llm_get_policy(&self, team_id: Uuid) -> StoreResult<LlmPolicy> {
        let row = sqlx::query(
            "SELECT member_daily_cap_micro, member_monthly_cap_micro, team_daily_cap_micro,
                    team_monthly_cap_micro, member_max_concurrent, member_rpm_limit,
                    require_device_pop, hide_reasoning_effort, allowed_reasoning_efforts,
                    default_reasoning_effort, hybrid_failover_mode
             FROM team_llm_policies WHERE team_id = $1",
        )
        .bind(team_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(LlmPolicy::default());
        };
        Ok(LlmPolicy {
            member_daily_cap_micro: row.try_get("member_daily_cap_micro")?,
            member_monthly_cap_micro: row.try_get("member_monthly_cap_micro")?,
            team_daily_cap_micro: row.try_get("team_daily_cap_micro")?,
            team_monthly_cap_micro: row.try_get("team_monthly_cap_micro")?,
            member_max_concurrent: row.try_get("member_max_concurrent")?,
            member_rpm_limit: row.try_get("member_rpm_limit")?,
            require_device_pop: row.try_get("require_device_pop")?,
            hide_reasoning_effort: row.try_get("hide_reasoning_effort")?,
            allowed_reasoning_efforts: row.try_get("allowed_reasoning_efforts")?,
            default_reasoning_effort: row.try_get("default_reasoning_effort")?,
            hybrid_failover_mode: super::llm::HybridFailoverMode::parse(
                &row.try_get::<String, _>("hybrid_failover_mode")?,
            )
            .unwrap_or_default(),
        })
    }

    async fn llm_member_org(&self, user_id: Uuid, slug: &str) -> StoreResult<Option<LlmOrgRef>> {
        let row = sqlx::query(
            "SELECT t.id AS team_id, t.slug, t.name, ms.joined_at
             FROM team_memberships ms
             JOIN teams t ON t.id = ms.team_id
             WHERE NOT ms.gateway_disabled AND ms.user_id = $1 AND t.slug = $2 AND t.archived_at IS NULL",
        )
        .bind(user_id)
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref()
            .map(|r| {
                Ok(LlmOrgRef {
                    icon: Default::default(),
                    team_id: r.try_get("team_id")?,
                    slug: r.try_get("slug")?,
                    name: r.try_get("name")?,
                    joined_at: r.try_get("joined_at")?,
                })
            })
            .transpose()
    }

    async fn llm_user_catalog(&self, user_id: Uuid) -> StoreResult<Vec<LlmOrgCatalog>> {
        let sql = "SELECT t.slug,t.name,ms.joined_at,t.icon_mode,t.icon_preset,t.icon_sha256,t.icon_content_type,m.* FROM team_memberships ms
 JOIN teams t ON t.id=ms.team_id JOIN llm_effective m ON m.team_id=t.id
 WHERE NOT ms.gateway_disabled AND ms.user_id=$1 AND t.archived_at IS NULL ORDER BY ms.joined_at,t.slug,m.sort_order,m.model_id";
        let rows = sqlx::query(sql).bind(user_id).fetch_all(&self.pool).await?;
        let mut catalogs: Vec<LlmOrgCatalog> = Vec::new();
        for row in &rows {
            let team_id: Uuid = row.try_get("team_id")?;
            if catalogs.last().map(|c| c.org.team_id) != Some(team_id) {
                catalogs.push(LlmOrgCatalog {
                    org: LlmOrgRef {
                        icon: crate::icons::Meta::row(row)?,
                        team_id,
                        slug: row.try_get("slug")?,
                        name: row.try_get("name")?,
                        joined_at: row.try_get("joined_at")?,
                    },
                    models: Vec::new(),
                });
            }
            if let Some(catalog) = catalogs.last_mut() {
                catalog.models.push(llm_model_from(row)?);
            }
        }
        Ok(catalogs)
    }

    async fn llm_usage_totals(
        &self,
        team_id: Uuid,
        user_id: Option<Uuid>,
        from: NaiveDate,
        to: NaiveDate,
    ) -> StoreResult<LlmUsageTotals> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(request_count), 0)::BIGINT AS request_count,
                    COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                    COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
                    COALESCE(SUM(cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
                    COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
                    COALESCE(SUM(cost_micro_cny), 0)::BIGINT AS cost_micro_cny
             FROM llm_usage_daily
             WHERE team_id = $1 AND usage_day BETWEEN $3 AND $4
               AND ($2::UUID IS NULL OR user_id = $2)",
        )
        .bind(team_id)
        .bind(user_id)
        .bind(from)
        .bind(to)
        .fetch_one(&self.pool)
        .await?;
        llm_totals_from(&row)
    }

    async fn llm_usage_breakdown(
        &self,
        team_id: Uuid,
        day: NaiveDate,
    ) -> StoreResult<Vec<LlmUsageBreakdownRow>> {
        let rows = sqlx::query(
            "SELECT user_id, model_id,
                    COALESCE(SUM(request_count), 0)::BIGINT AS request_count,
                    COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                    COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
                    COALESCE(SUM(cache_write_tokens), 0)::BIGINT AS cache_write_tokens,
                    COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
                    COALESCE(SUM(cost_micro_cny), 0)::BIGINT AS cost_micro_cny
             FROM llm_usage_daily
             WHERE team_id = $1 AND usage_day = $2
             GROUP BY user_id, model_id
             ORDER BY SUM(cost_micro_cny) DESC, user_id, model_id",
        )
        .bind(team_id)
        .bind(day)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(LlmUsageBreakdownRow {
                    user_id: row.try_get("user_id")?,
                    model_id: row.try_get("model_id")?,
                    totals: llm_totals_from(row)?,
                })
            })
            .collect()
    }

    async fn llm_record_usage(&self, record: &LlmUsageRecord) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        record_in(&mut tx, record).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn llm_device_pubkey(
        &self,
        user_id: Uuid,
        device_id: Uuid,
    ) -> StoreResult<Option<Vec<u8>>> {
        let row = sqlx::query(
            "SELECT device_pubkey FROM devices
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(row.try_get::<Option<Vec<u8>>, _>("device_pubkey")?)
    }
}

/// Keep grant-owned bundle revocation atomic with console audit or CLI removal.
pub(crate) async fn remove_team_member_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    team_id: Uuid,
    user_id: Uuid,
) -> StoreResult<bool> {
    let grant_id: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM team_memberships
             WHERE team_id = $1 AND user_id = $2
             RETURNING grant_id",
    )
    .bind(team_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(grant_id) = grant_id else {
        return Ok(false);
    };
    freeze_bundles_for_grant_tx(tx, grant_id, None, "member_removed", Utc::now()).await?;
    Ok(true)
}

async fn freeze_bundles_for_grant_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    grant_id: Uuid,
    actor_user_id: Option<Uuid>,
    reason: &str,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    let frozen_rows: Vec<(Uuid, Uuid, i32)> = sqlx::query_as(
        "UPDATE org_team_bundles
         SET status = 'frozen', revision = revision + 1, updated_at = $2
         WHERE owner_grant_id = $1 AND status = 'active'
         RETURNING id, team_id, current_version",
    )
    .bind(grant_id)
    .bind(now)
    .fetch_all(&mut **tx)
    .await?;

    for (bundle_id, team_id, version) in frozen_rows {
        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'freeze', $5, $6, $7)",
        )
        .bind(team_id)
        .bind(bundle_id)
        .bind(actor_user_id)
        .bind(grant_id)
        .bind(version)
        .bind(reason)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => db_err.code().as_deref() == Some("23505"),
        _ => false,
    }
}

#[async_trait]
impl TeamBundleStore for PgStore {
    async fn consume_team_bundle_pop_nonce(
        &self,
        device_id: Uuid,
        nonce: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let res = sqlx::query(
            "INSERT INTO team_bundle_pop_nonces (device_id, nonce, expires_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (device_id, nonce) DO UPDATE
               SET expires_at = EXCLUDED.expires_at
               WHERE team_bundle_pop_nonces.expires_at <= $4",
        )
        .bind(device_id)
        .bind(nonce)
        .bind(expires_at)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn resolve_team_membership_by_slug(
        &self,
        slug: &str,
        user_id: Uuid,
    ) -> StoreResult<Option<TeamMemberContext>> {
        let row = sqlx::query(
            "SELECT t.id AS team_id, t.slug AS team_slug, m.role, m.grant_id
             FROM teams t
             JOIN team_memberships m ON m.team_id = t.id
             WHERE t.slug = $1 AND t.archived_at IS NULL AND m.user_id = $2",
        )
        .bind(slug)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let role_str: String = row.try_get("role")?;
        let role = TeamRole::parse(&role_str)
            .ok_or_else(|| anyhow::anyhow!("bad team role in db: {role_str}"))?;
        Ok(Some(TeamMemberContext {
            team_id: row.try_get("team_id")?,
            team_slug: row.try_get("team_slug")?,
            user_id,
            role,
            grant_id: row.try_get("grant_id")?,
        }))
    }

    async fn list_team_bundles(
        &self,
        team_id: Uuid,
        limit: i64,
        offset: i64,
    ) -> StoreResult<(Vec<TeamBundleSummary>, i64)> {
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM org_team_bundles
             WHERE team_id = $1 AND EXISTS(SELECT FROM teams WHERE id=$1 AND archived_at IS NULL) AND status <> 'deleted'",
        )
        .bind(team_id)
        .fetch_one(&self.pool)
        .await?;

        let rows = sqlx::query(
            "SELECT b.id, b.slug, b.title, b.description, b.icon_key,
                    b.owner_user_id, u.display_name AS owner_name,
                    b.status, b.current_version, b.revision, b.updated_at
             FROM org_team_bundles b
             LEFT JOIN users u ON u.id = b.owner_user_id
             WHERE b.team_id = $1 AND EXISTS(SELECT FROM teams WHERE id=$1 AND archived_at IS NULL) AND b.status <> 'deleted'
             ORDER BY b.updated_at DESC, b.id ASC
             LIMIT $2 OFFSET $3",
        )
        .bind(team_id)
        .bind(limit.max(0))
        .bind(offset.max(0))
        .fetch_all(&self.pool)
        .await?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let status_str: String = row.try_get("status")?;
            let status = BundleStatus::parse(&status_str)
                .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
            items.push(TeamBundleSummary {
                id: row.try_get("id")?,
                slug: row.try_get("slug")?,
                title: row.try_get("title")?,
                description: row.try_get("description")?,
                icon_key: row.try_get("icon_key")?,
                owner_user_id: row.try_get("owner_user_id")?,
                owner_name: row.try_get("owner_name")?,
                status,
                current_version: row.try_get("current_version")?,
                revision: row.try_get("revision")?,
                updated_at: row.try_get("updated_at")?,
            });
        }
        Ok((items, total))
    }

    async fn get_team_bundle_detail(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
    ) -> StoreResult<Option<TeamBundleDetail>> {
        let row = sqlx::query(
            "SELECT b.id, b.slug, b.title, b.description, b.icon_key,
                    b.owner_user_id, b.owner_grant_id, u.display_name AS owner_name,
                    b.status, b.current_version, b.revision, b.created_at, b.updated_at,
                    v.manifest_json, v.manifest_sha256, v.archive_sha256,
                    v.archive_size, v.unpacked_size, v.file_count,
                    (v.yanked_at IS NOT NULL) AS current_version_yanked
             FROM org_team_bundles b
             JOIN org_team_bundle_versions v
               ON v.bundle_id = b.id AND v.version = b.current_version
             LEFT JOIN users u ON u.id = b.owner_user_id
             WHERE b.team_id = $1 AND EXISTS(SELECT FROM teams WHERE id=$1 AND archived_at IS NULL) AND b.id = $2 AND b.status <> 'deleted'",
        )
        .bind(team_id)
        .bind(bundle_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let status_str: String = row.try_get("status")?;
        let status = BundleStatus::parse(&status_str)
            .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
        Ok(Some(TeamBundleDetail {
            summary: TeamBundleSummary {
                id: row.try_get("id")?,
                slug: row.try_get("slug")?,
                title: row.try_get("title")?,
                description: row.try_get("description")?,
                icon_key: row.try_get("icon_key")?,
                owner_user_id: row.try_get("owner_user_id")?,
                owner_name: row.try_get("owner_name")?,
                status,
                current_version: row.try_get("current_version")?,
                revision: row.try_get("revision")?,
                updated_at: row.try_get("updated_at")?,
            },
            owner_grant_id: row.try_get("owner_grant_id")?,
            created_at: row.try_get("created_at")?,
            manifest_json: row.try_get("manifest_json")?,
            manifest_sha256: row.try_get("manifest_sha256")?,
            archive_sha256: row.try_get("archive_sha256")?,
            archive_size: row.try_get("archive_size")?,
            unpacked_size: row.try_get("unpacked_size")?,
            file_count: row.try_get("file_count")?,
            current_version_yanked: row.try_get("current_version_yanked")?,
        }))
    }

    async fn get_team_bundle_archive(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
    ) -> StoreResult<Option<TeamBundleArchive>> {
        let row = sqlx::query(
            "SELECT b.id AS bundle_id, b.status, v.version,
                    v.manifest_sha256, v.archive_sha256,
                    (v.yanked_at IS NOT NULL) AS yanked,
                    p.archive_bytes
             FROM org_team_bundles b
             JOIN org_team_bundle_versions v
               ON v.bundle_id = b.id AND v.version = $3
             JOIN org_team_bundle_payloads p
               ON p.version_id = v.id
             WHERE b.team_id = $1 AND EXISTS(SELECT FROM teams WHERE id=$1 AND archived_at IS NULL) AND b.id = $2",
        )
        .bind(team_id)
        .bind(bundle_id)
        .bind(version)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let status_str: String = row.try_get("status")?;
        let bundle_status = BundleStatus::parse(&status_str)
            .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
        Ok(Some(TeamBundleArchive {
            bundle_id: row.try_get("bundle_id")?,
            version: row.try_get("version")?,
            archive_bytes: row.try_get("archive_bytes")?,
            manifest_sha256: row.try_get("manifest_sha256")?,
            archive_sha256: row.try_get("archive_sha256")?,
            yanked: row.try_get("yanked")?,
            bundle_status,
        }))
    }

    async fn create_team_bundle(&self, input: NewTeamBundle) -> StoreResult<CreateBundleOutcome> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, input.team_id).await?;
        let existing_idem = sqlx::query(
            "SELECT request_sha256, status_code, response_json, expires_at
             FROM team_bundle_idempotency
             WHERE team_id = $1 AND actor_user_id = $2
               AND operation = 'create_bundle' AND idempotency_key = $3
             FOR UPDATE",
        )
        .bind(input.team_id)
        .bind(input.owner_user_id)
        .bind(&input.idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing_idem {
            let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
            if expires_at > input.now {
                let req_hash: String = row.try_get("request_sha256")?;
                let status_code: i32 = row.try_get("status_code")?;
                let response_json: serde_json::Value = row.try_get("response_json")?;
                tx.rollback().await?;
                if req_hash == input.idempotency_request_sha256 {
                    return Ok(CreateBundleOutcome::IdempotencyReplay {
                        status_code,
                        response_json,
                    });
                }
                return Ok(CreateBundleOutcome::IdempotencyConflict);
            }
        }

        let bundle_id = Uuid::new_v4();
        let insert_bundle = sqlx::query(
            "INSERT INTO org_team_bundles
             (id, team_id, slug, title, description, icon_key,
              owner_user_id, owner_grant_id, status, current_version, revision,
              created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', 1, 1, $9, $9)",
        )
        .bind(bundle_id)
        .bind(input.team_id)
        .bind(&input.slug)
        .bind(&input.title)
        .bind(&input.description)
        .bind(&input.icon_key)
        .bind(input.owner_user_id)
        .bind(input.owner_grant_id)
        .bind(input.now)
        .execute(&mut *tx)
        .await;
        if let Err(err) = insert_bundle {
            if is_unique_violation(&err) {
                tx.rollback().await?;
                return Ok(CreateBundleOutcome::SlugConflict);
            }
            return Err(err.into());
        }

        let version_id = Uuid::new_v4();
        let archive_size = input.archive_bytes.len() as i64;
        sqlx::query(
            "INSERT INTO org_team_bundle_versions
             (id, bundle_id, version, manifest_json, manifest_sha256, archive_sha256,
              archive_size, unpacked_size, file_count, published_by, published_grant_id,
              created_at)
             VALUES ($1, $2, 1, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(version_id)
        .bind(bundle_id)
        .bind(&input.manifest_json)
        .bind(&input.manifest_sha256)
        .bind(&input.archive_sha256)
        .bind(archive_size)
        .bind(input.unpacked_size)
        .bind(input.file_count)
        .bind(input.owner_user_id)
        .bind(input.owner_grant_id)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_payloads (version_id, archive_bytes)
             VALUES ($1, $2)",
        )
        .bind(version_id)
        .bind(&input.archive_bytes)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'publish', 1, NULL, $5)",
        )
        .bind(input.team_id)
        .bind(bundle_id)
        .bind(input.owner_user_id)
        .bind(input.owner_grant_id)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        let created = CreatedTeamBundle {
            bundle_id,
            slug: input.slug,
            title: input.title,
            version: 1,
            revision: 1,
            manifest_sha256: input.manifest_sha256,
            archive_sha256: input.archive_sha256,
        };
        let response_json = serde_json::json!({
            "bundleId": created.bundle_id,
            "slug": created.slug,
            "title": created.title,
            "version": created.version,
            "revision": created.revision,
            "manifestSha256": created.manifest_sha256,
            "archiveSha256": created.archive_sha256,
        });
        sqlx::query(
            "INSERT INTO team_bundle_idempotency
             (team_id, actor_user_id, operation, idempotency_key,
              request_sha256, status_code, response_json, expires_at, created_at)
             VALUES ($1, $2, 'create_bundle', $3, $4, 201, $5, $6, $7)
             ON CONFLICT (team_id, actor_user_id, operation, idempotency_key) DO UPDATE
               SET request_sha256 = EXCLUDED.request_sha256,
                   status_code = EXCLUDED.status_code,
                   response_json = EXCLUDED.response_json,
                   expires_at = EXCLUDED.expires_at,
                   created_at = EXCLUDED.created_at",
        )
        .bind(input.team_id)
        .bind(input.owner_user_id)
        .bind(&input.idempotency_key)
        .bind(&input.idempotency_request_sha256)
        .bind(&response_json)
        .bind(input.idempotency_expires_at)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(CreateBundleOutcome::Created(created))
    }

    async fn publish_team_bundle_version(
        &self,
        input: NewTeamBundleVersion,
    ) -> StoreResult<PublishVersionOutcome> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, input.team_id).await?;
        let op = format!("publish_version:{}", input.bundle_id);
        let existing_idem = sqlx::query(
            "SELECT request_sha256, status_code, response_json, expires_at
             FROM team_bundle_idempotency
             WHERE team_id = $1 AND actor_user_id = $2
               AND operation = $3 AND idempotency_key = $4
             FOR UPDATE",
        )
        .bind(input.team_id)
        .bind(input.actor_user_id)
        .bind(&op)
        .bind(&input.idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing_idem {
            let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
            if expires_at > input.now {
                let req_hash: String = row.try_get("request_sha256")?;
                let status_code: i32 = row.try_get("status_code")?;
                let response_json: serde_json::Value = row.try_get("response_json")?;
                tx.rollback().await?;
                if req_hash == input.idempotency_request_sha256 {
                    return Ok(PublishVersionOutcome::IdempotencyReplay {
                        status_code,
                        response_json,
                    });
                }
                return Ok(PublishVersionOutcome::IdempotencyConflict);
            }
        }

        let row = sqlx::query(
            "SELECT owner_user_id, owner_grant_id, status, current_version, revision
             FROM org_team_bundles
             WHERE team_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(input.team_id)
        .bind(input.bundle_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(PublishVersionOutcome::NotFound);
        };
        let status_str: String = row.try_get("status")?;
        let status = BundleStatus::parse(&status_str)
            .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
        if status == BundleStatus::Deleted {
            tx.rollback().await?;
            return Ok(PublishVersionOutcome::NotFound);
        }
        let owner_user_id: Uuid = row.try_get("owner_user_id")?;
        let owner_grant_id: Uuid = row.try_get("owner_grant_id")?;
        if status != BundleStatus::Active
            || owner_user_id != input.actor_user_id
            || owner_grant_id != input.actor_grant_id
        {
            tx.rollback().await?;
            return Ok(PublishVersionOutcome::Forbidden);
        }
        let current_version: i32 = row.try_get("current_version")?;
        let revision: i64 = row.try_get("revision")?;
        if revision != input.expected_revision {
            tx.rollback().await?;
            return Ok(PublishVersionOutcome::RevisionMismatch);
        }

        let next_version = current_version + 1;
        let next_revision = revision + 1;
        sqlx::query(
            "UPDATE org_team_bundles
             SET title = $3, description = $4, icon_key = $5,
                 current_version = $6, revision = $7, updated_at = $8
             WHERE id = $1 AND team_id = $2",
        )
        .bind(input.bundle_id)
        .bind(input.team_id)
        .bind(&input.title)
        .bind(&input.description)
        .bind(&input.icon_key)
        .bind(next_version)
        .bind(next_revision)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        let version_id = Uuid::new_v4();
        let archive_size = input.archive_bytes.len() as i64;
        sqlx::query(
            "INSERT INTO org_team_bundle_versions
             (id, bundle_id, version, manifest_json, manifest_sha256, archive_sha256,
              archive_size, unpacked_size, file_count, published_by, published_grant_id,
              created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(version_id)
        .bind(input.bundle_id)
        .bind(next_version)
        .bind(&input.manifest_json)
        .bind(&input.manifest_sha256)
        .bind(&input.archive_sha256)
        .bind(archive_size)
        .bind(input.unpacked_size)
        .bind(input.file_count)
        .bind(input.actor_user_id)
        .bind(input.actor_grant_id)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_payloads (version_id, archive_bytes)
             VALUES ($1, $2)",
        )
        .bind(version_id)
        .bind(&input.archive_bytes)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'publish_version', $5, NULL, $6)",
        )
        .bind(input.team_id)
        .bind(input.bundle_id)
        .bind(input.actor_user_id)
        .bind(input.actor_grant_id)
        .bind(next_version)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        let created = CreatedTeamBundleVersion {
            bundle_id: input.bundle_id,
            version: next_version,
            revision: next_revision,
            manifest_sha256: input.manifest_sha256,
            archive_sha256: input.archive_sha256,
        };
        let response_json = serde_json::json!({
            "bundleId": created.bundle_id,
            "version": created.version,
            "revision": created.revision,
            "manifestSha256": created.manifest_sha256,
            "archiveSha256": created.archive_sha256,
        });
        sqlx::query(
            "INSERT INTO team_bundle_idempotency
             (team_id, actor_user_id, operation, idempotency_key,
              request_sha256, status_code, response_json, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, 201, $6, $7, $8)
             ON CONFLICT (team_id, actor_user_id, operation, idempotency_key) DO UPDATE
               SET request_sha256 = EXCLUDED.request_sha256,
                   status_code = EXCLUDED.status_code,
                   response_json = EXCLUDED.response_json,
                   expires_at = EXCLUDED.expires_at,
                   created_at = EXCLUDED.created_at",
        )
        .bind(input.team_id)
        .bind(input.actor_user_id)
        .bind(&op)
        .bind(&input.idempotency_key)
        .bind(&input.idempotency_request_sha256)
        .bind(&response_json)
        .bind(input.idempotency_expires_at)
        .bind(input.now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(PublishVersionOutcome::Published(created))
    }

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
    ) -> StoreResult<YankVersionOutcome> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        let row = sqlx::query(
            "SELECT owner_user_id, owner_grant_id, status, revision
             FROM org_team_bundles
             WHERE team_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(team_id)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(YankVersionOutcome::NotFound);
        };
        let status_str: String = row.try_get("status")?;
        let status = BundleStatus::parse(&status_str)
            .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
        if status == BundleStatus::Deleted {
            tx.rollback().await?;
            return Ok(YankVersionOutcome::NotFound);
        }
        let owner_user_id: Uuid = row.try_get("owner_user_id")?;
        let owner_grant_id: Uuid = row.try_get("owner_grant_id")?;
        let is_owner = status == BundleStatus::Active
            && owner_user_id == actor_user_id
            && owner_grant_id == actor_grant_id;
        if !is_admin && !is_owner {
            tx.rollback().await?;
            return Ok(YankVersionOutcome::Forbidden);
        }
        let revision: i64 = row.try_get("revision")?;

        let ver_row = sqlx::query(
            "SELECT yanked_at FROM org_team_bundle_versions
             WHERE bundle_id = $1 AND version = $2
             FOR UPDATE",
        )
        .bind(bundle_id)
        .bind(version)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(ver_row) = ver_row else {
            tx.rollback().await?;
            return Ok(YankVersionOutcome::NotFound);
        };
        let already_yanked: Option<DateTime<Utc>> = ver_row.try_get("yanked_at")?;
        if already_yanked.is_some() {
            tx.commit().await?;
            return Ok(YankVersionOutcome::Yanked {
                bundle_id,
                version,
                revision,
            });
        }

        let next_revision = revision + 1;
        sqlx::query(
            "UPDATE org_team_bundle_versions
             SET yanked_at = $3, yank_reason = $4
             WHERE bundle_id = $1 AND version = $2",
        )
        .bind(bundle_id)
        .bind(version)
        .bind(now)
        .bind(reason)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE org_team_bundles
             SET revision = $3, updated_at = $4
             WHERE id = $1 AND team_id = $2",
        )
        .bind(bundle_id)
        .bind(team_id)
        .bind(next_revision)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'yank', $5, $6, $7)",
        )
        .bind(team_id)
        .bind(bundle_id)
        .bind(actor_user_id)
        .bind(actor_grant_id)
        .bind(version)
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(YankVersionOutcome::Yanked {
            bundle_id,
            version,
            revision: next_revision,
        })
    }

    async fn delete_team_bundle(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        is_admin: bool,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<DeleteBundleOutcome> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        let row = sqlx::query(
            "SELECT owner_user_id, owner_grant_id, status, current_version, revision
             FROM org_team_bundles
             WHERE team_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(team_id)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(DeleteBundleOutcome::NotFound);
        };
        let status_str: String = row.try_get("status")?;
        let status = BundleStatus::parse(&status_str)
            .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
        if status == BundleStatus::Deleted {
            tx.rollback().await?;
            return Ok(DeleteBundleOutcome::NotFound);
        }
        let owner_user_id: Uuid = row.try_get("owner_user_id")?;
        let owner_grant_id: Uuid = row.try_get("owner_grant_id")?;
        let is_owner = status == BundleStatus::Active
            && owner_user_id == actor_user_id
            && owner_grant_id == actor_grant_id;
        if !is_admin && !is_owner {
            tx.rollback().await?;
            return Ok(DeleteBundleOutcome::Forbidden);
        }
        let current_version: i32 = row.try_get("current_version")?;
        let next_revision = row.try_get::<i64, _>("revision")? + 1;

        sqlx::query(
            "UPDATE org_team_bundles
             SET status = 'deleted', revision = $3, updated_at = $4
             WHERE id = $1 AND team_id = $2",
        )
        .bind(bundle_id)
        .bind(team_id)
        .bind(next_revision)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'delete', $5, $6, $7)",
        )
        .bind(team_id)
        .bind(bundle_id)
        .bind(actor_user_id)
        .bind(actor_grant_id)
        .bind(current_version)
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(DeleteBundleOutcome::Deleted {
            bundle_id,
            revision: next_revision,
        })
    }

    async fn claim_team_bundle(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<ClaimBundleOutcome> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        let row = sqlx::query(
            "SELECT status, current_version, revision
             FROM org_team_bundles
             WHERE team_id = $1 AND id = $2
             FOR UPDATE",
        )
        .bind(team_id)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(ClaimBundleOutcome::NotFound);
        };
        let status_str: String = row.try_get("status")?;
        let status = BundleStatus::parse(&status_str)
            .ok_or_else(|| anyhow::anyhow!("bad bundle status in db: {status_str}"))?;
        if status == BundleStatus::Deleted {
            tx.rollback().await?;
            return Ok(ClaimBundleOutcome::NotFound);
        }
        if status != BundleStatus::Frozen {
            tx.rollback().await?;
            return Ok(ClaimBundleOutcome::NotFrozen);
        }
        let current_version: i32 = row.try_get("current_version")?;
        let next_revision = row.try_get::<i64, _>("revision")? + 1;

        sqlx::query(
            "UPDATE org_team_bundles
             SET owner_user_id = $3, owner_grant_id = $4, status = 'active',
                 revision = $5, updated_at = $6
             WHERE id = $1 AND team_id = $2",
        )
        .bind(bundle_id)
        .bind(team_id)
        .bind(actor_user_id)
        .bind(actor_grant_id)
        .bind(next_revision)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'claim', $5, $6, $7)",
        )
        .bind(team_id)
        .bind(bundle_id)
        .bind(actor_user_id)
        .bind(actor_grant_id)
        .bind(current_version)
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(ClaimBundleOutcome::Claimed {
            bundle_id,
            owner_user_id: actor_user_id,
            revision: next_revision,
        })
    }

    async fn record_team_bundle_download_event(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
        version: i32,
        actor_user_id: Uuid,
        actor_grant_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut tx = self.pool.begin().await?;
        lock_active(&mut tx, team_id).await?;
        sqlx::query(
            "INSERT INTO org_team_bundle_events
             (team_id, bundle_id, actor_user_id, actor_grant_id, action, version, reason, created_at)
             VALUES ($1, $2, $3, $4, 'download', $5, NULL, $6)",
        )
        .bind(team_id)
        .bind(bundle_id)
        .bind(actor_user_id)
        .bind(actor_grant_id)
        .bind(version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn list_team_bundle_events(
        &self,
        team_id: Uuid,
        bundle_id: Uuid,
    ) -> StoreResult<Vec<TeamBundleEventRecord>> {
        let rows = sqlx::query(
            "SELECT team_id, bundle_id, actor_user_id, actor_grant_id,
                    action, version, reason, created_at
             FROM org_team_bundle_events
             WHERE team_id = $1 AND EXISTS(SELECT FROM teams WHERE id=$1 AND archived_at IS NULL) AND bundle_id = $2
             ORDER BY id ASC",
        )
        .bind(team_id)
        .bind(bundle_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let action_str: String = row.try_get("action")?;
            let action = BundleEventAction::parse(&action_str)
                .ok_or_else(|| anyhow::anyhow!("bad bundle event action in db: {action_str}"))?;
            out.push(TeamBundleEventRecord {
                team_id: row.try_get("team_id")?,
                bundle_id: row.try_get("bundle_id")?,
                actor_user_id: row.try_get("actor_user_id")?,
                actor_grant_id: row.try_get("actor_grant_id")?,
                action,
                version: row.try_get("version")?,
                reason: row.try_get("reason")?,
                created_at: row.try_get("created_at")?,
            });
        }
        Ok(out)
    }
}

const BETA_RELEASE_COLS: &str = "release_id, version, target, artifact_key, sha256, size_bytes, \
                                 signature, notes, pub_date, source_sha, status, created_at, \
                                 updated_at, revoked_at, revoked_reason, promoted_at, promoted_by";

fn beta_release_from(row: &PgRow) -> StoreResult<BetaRelease> {
    let status_str: String = row.try_get("status")?;
    let status = BetaReleaseStatus::parse(&status_str)
        .ok_or_else(|| anyhow::anyhow!("bad beta release status in db: {status_str}"))?;
    Ok(BetaRelease {
        release_id: row.try_get("release_id")?,
        version: row.try_get("version")?,
        target: row.try_get("target")?,
        artifact_key: row.try_get("artifact_key")?,
        sha256: row.try_get("sha256")?,
        size_bytes: row.try_get("size_bytes")?,
        signature: row.try_get("signature")?,
        notes: row.try_get("notes")?,
        pub_date: row.try_get("pub_date")?,
        source_sha: row.try_get("source_sha")?,
        status,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        revoked_at: row.try_get("revoked_at")?,
        revoked_reason: row.try_get("revoked_reason")?,
        promoted_at: row.try_get("promoted_at")?,
        promoted_by: row.try_get("promoted_by")?,
    })
}

#[async_trait]
impl DesktopUpdateStore for PgStore {
    async fn consume_desktop_update_pop_nonce(
        &self,
        device_id: Uuid,
        nonce: &str,
        expires_at: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let res = sqlx::query(
            "INSERT INTO desktop_update_pop_nonces (device_id, nonce, expires_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (device_id, nonce) DO NOTHING",
        )
        .bind(device_id)
        .bind(nonce)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn insert_beta_release(
        &self,
        release: BetaRelease,
    ) -> StoreResult<InsertBetaReleaseOutcome> {
        let res = sqlx::query(
            "INSERT INTO beta_releases
             (release_id, version, target, artifact_key, sha256, size_bytes, signature,
              notes, pub_date, source_sha, status, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT DO NOTHING",
        )
        .bind(&release.release_id)
        .bind(&release.version)
        .bind(&release.target)
        .bind(&release.artifact_key)
        .bind(&release.sha256)
        .bind(release.size_bytes)
        .bind(&release.signature)
        .bind(&release.notes)
        .bind(release.pub_date)
        .bind(&release.source_sha)
        .bind(release.status.as_str())
        .bind(release.created_at)
        .bind(release.updated_at)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 1 {
            return Ok(InsertBetaReleaseOutcome::Inserted);
        }
        let existing_status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM beta_releases WHERE target = $1 AND version = $2",
        )
        .bind(&release.target)
        .bind(&release.version)
        .fetch_optional(&self.pool)
        .await?;
        if existing_status.as_deref() == Some("REVOKED") {
            Ok(InsertBetaReleaseOutcome::TombstoneConflict)
        } else {
            Ok(InsertBetaReleaseOutcome::VersionConflict)
        }
    }

    async fn get_beta_release(&self, release_id: &str) -> StoreResult<Option<BetaRelease>> {
        let row = sqlx::query(&format!(
            "SELECT {BETA_RELEASE_COLS} FROM beta_releases WHERE release_id = $1"
        ))
        .bind(release_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(beta_release_from).transpose()
    }

    async fn get_beta_head(&self, target: &str) -> StoreResult<Option<BetaChannelHead>> {
        let Some(row) = sqlx::query(
            "SELECT target, active_release_id, generation, updated_at
             FROM beta_channel_heads WHERE target = $1",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(BetaChannelHead {
            target: row.try_get("target")?,
            active_release_id: row.try_get("active_release_id")?,
            generation: row.try_get("generation")?,
            updated_at: row.try_get("updated_at")?,
        }))
    }

    async fn activate_beta_release(
        &self,
        release_id: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<ActivateReleaseOutcome> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {BETA_RELEASE_COLS} FROM beta_releases WHERE release_id = $1 FOR UPDATE"
        ))
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.rollback().await?;
            return Ok(ActivateReleaseOutcome::NotFound);
        };
        let mut release = beta_release_from(&row)?;
        if release.status == BetaReleaseStatus::Revoked {
            tx.rollback().await?;
            return Ok(ActivateReleaseOutcome::Revoked);
        }
        sqlx::query(
            "UPDATE beta_releases SET status = 'ACTIVE', updated_at = $2 WHERE release_id = $1",
        )
        .bind(release_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let head_row = sqlx::query(
            "INSERT INTO beta_channel_heads (target, active_release_id, generation, updated_at)
             VALUES ($1, $2, 1, $3)
             ON CONFLICT (target) DO UPDATE
               SET active_release_id = EXCLUDED.active_release_id,
                   generation = beta_channel_heads.generation + 1,
                   updated_at = EXCLUDED.updated_at
             RETURNING generation",
        )
        .bind(&release.target)
        .bind(release_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        let generation: i64 = head_row.try_get("generation")?;
        tx.commit().await?;
        release.status = BetaReleaseStatus::Active;
        release.updated_at = now;
        Ok(ActivateReleaseOutcome::Activated {
            release: Box::new(release),
            generation,
        })
    }

    async fn revoke_beta_release(
        &self,
        release_id: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<RevokeReleaseOutcome> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {BETA_RELEASE_COLS} FROM beta_releases WHERE release_id = $1 FOR UPDATE"
        ))
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.rollback().await?;
            return Ok(RevokeReleaseOutcome::NotFound);
        };
        let mut release = beta_release_from(&row)?;
        if release.status != BetaReleaseStatus::Revoked {
            sqlx::query(
                "UPDATE beta_releases
                 SET status = 'REVOKED',
                     revoked_at = COALESCE(revoked_at, $2),
                     revoked_reason = COALESCE(revoked_reason, $3),
                     updated_at = $2
                 WHERE release_id = $1",
            )
            .bind(release_id)
            .bind(now)
            .bind(reason)
            .execute(&mut *tx)
            .await?;
            release.status = BetaReleaseStatus::Revoked;
            if release.revoked_at.is_none() {
                release.revoked_at = Some(now);
            }
            if release.revoked_reason.is_none() {
                release.revoked_reason = reason.map(str::to_string);
            }
            release.updated_at = now;
        }
        let cleared = sqlx::query(
            "UPDATE beta_channel_heads
             SET active_release_id = NULL,
                 generation = generation + 1,
                 updated_at = $2
             WHERE target = $1 AND active_release_id = $3
             RETURNING generation",
        )
        .bind(&release.target)
        .bind(now)
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (generation, active_release_id): (i64, Option<String>) = match cleared {
            Some(head_row) => (head_row.try_get("generation")?, None),
            None => {
                let row = sqlx::query(
                    "SELECT generation, active_release_id
                     FROM beta_channel_heads WHERE target = $1",
                )
                .bind(&release.target)
                .fetch_optional(&mut *tx)
                .await?;
                match row {
                    Some(head_row) => (
                        head_row.try_get("generation")?,
                        head_row.try_get("active_release_id")?,
                    ),
                    None => (1, None),
                }
            }
        };
        tx.commit().await?;
        Ok(RevokeReleaseOutcome::Revoked {
            release: Box::new(release),
            generation,
            active_release_id,
        })
    }

    async fn promote_beta_release(
        &self,
        release_id: &str,
        promoted_by: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<PromoteReleaseOutcome> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {BETA_RELEASE_COLS} FROM beta_releases WHERE release_id = $1 FOR UPDATE"
        ))
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.rollback().await?;
            return Ok(PromoteReleaseOutcome::NotFound);
        };
        let mut release = beta_release_from(&row)?;
        if release.status == BetaReleaseStatus::Revoked {
            tx.rollback().await?;
            return Ok(PromoteReleaseOutcome::Revoked);
        }
        if release.status == BetaReleaseStatus::Promoted {
            tx.commit().await?;
            return Ok(PromoteReleaseOutcome::Promoted {
                release: Box::new(release),
            });
        }
        // Serialize promotions per target so monotonicity cannot race.
        sqlx::query("SELECT pg_advisory_xact_lock(31337, hashtext($1))")
            .bind(&release.target)
            .fetch_one(&mut *tx)
            .await?;
        let existing_rows = sqlx::query(
            "SELECT version FROM beta_releases
             WHERE target = $1 AND status = 'PROMOTED' AND release_id <> $2",
        )
        .bind(&release.target)
        .bind(release_id)
        .fetch_all(&mut *tx)
        .await?;
        let candidate_version = parse_strict_version(&release.version)
            .ok_or_else(|| anyhow::anyhow!("stored beta release has invalid version"))?;
        let mut existing_max: Option<(StrictVersion, String)> = None;
        for existing_row in existing_rows {
            let version_str: String = existing_row.try_get("version")?;
            let parsed = parse_strict_version(&version_str)
                .ok_or_else(|| anyhow::anyhow!("stored promoted release has invalid version"))?;
            if existing_max.as_ref().is_none_or(|(max, _)| parsed > *max) {
                existing_max = Some((parsed, version_str));
            }
        }
        if let Some((max_version, max_str)) = &existing_max {
            if *max_version >= candidate_version {
                tx.rollback().await?;
                return Ok(PromoteReleaseOutcome::VersionNotMonotonic {
                    existing_max: Some(max_str.clone()),
                });
            }
        }
        sqlx::query(
            "UPDATE beta_releases
             SET status = 'PROMOTED', promoted_at = $2, promoted_by = $3, updated_at = $2
             WHERE release_id = $1",
        )
        .bind(release_id)
        .bind(now)
        .bind(promoted_by)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        release.status = BetaReleaseStatus::Promoted;
        release.promoted_at = Some(now);
        release.promoted_by = Some(promoted_by.to_string());
        release.updated_at = now;
        Ok(PromoteReleaseOutcome::Promoted {
            release: Box::new(release),
        })
    }
}

pub(crate) async fn record_in(
    tx: &mut sqlx::PgConnection,
    record: &LlmUsageRecord,
) -> StoreResult<()> {
    if let Some(id) = record.intent_id {
        super::gateway::settle(tx, id, record).await?;
    }
    sqlx::query(
            "INSERT INTO llm_usage_daily
             (team_id, user_id, usage_day, model_id, request_count, input_tokens,
              cache_read_tokens, cache_write_tokens, output_tokens, cost_micro_cny, updated_at)
             VALUES ($1, $2, $3, $4, 1, $5, $6, $7, $8, $9, NOW())
             ON CONFLICT (team_id, user_id, usage_day, model_id) DO UPDATE SET
                 request_count = llm_usage_daily.request_count + 1,
                 input_tokens = llm_usage_daily.input_tokens + EXCLUDED.input_tokens,
                 cache_read_tokens = llm_usage_daily.cache_read_tokens + EXCLUDED.cache_read_tokens,
                 cache_write_tokens = llm_usage_daily.cache_write_tokens + EXCLUDED.cache_write_tokens,
                 output_tokens = llm_usage_daily.output_tokens + EXCLUDED.output_tokens,
                 cost_micro_cny = llm_usage_daily.cost_micro_cny + EXCLUDED.cost_micro_cny,
                 updated_at = NOW()",
        )
        .bind(record.team_id)
        .bind(record.user_id)
        .bind(record.usage_day)
        .bind(&record.model_id)
        .bind(record.totals.input_tokens)
        .bind(record.totals.cache_read_tokens)
        .bind(record.totals.cache_write_tokens)
        .bind(record.totals.output_tokens)
        .bind(record.totals.cost_micro_cny)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
            "INSERT INTO llm_usage_events
             (id, team_id, user_id, device_id, model_id, settlement_kind, status_code,
              input_tokens, cache_read_tokens, cache_write_tokens, output_tokens,
              cost_micro_cny, latency_ms, stream, created_at,intent_id,usage_day,cost_original_micro,cost_currency,procurement_micro_cny)
             SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,NOW(),$15,$16,i.cost_original_micro,i.currency,i.cost_cny_micro
 FROM (SELECT 1) x LEFT JOIN llm_intents i ON i.id=$15",
        )
        .bind(Uuid::new_v4())
        .bind(record.team_id)
        .bind(record.user_id)
        .bind(record.device_id)
        .bind(&record.model_id)
        .bind(record.settlement.as_str())
        .bind(record.status_code)
        .bind(record.totals.input_tokens)
        .bind(record.totals.cache_read_tokens)
        .bind(record.totals.cache_write_tokens)
        .bind(record.totals.output_tokens)
        .bind(record.totals.cost_micro_cny)
        .bind(record.latency_ms)
        .bind(record.stream).bind(record.intent_id).bind(record.usage_day)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

async fn lock_active(tx: &mut sqlx::PgConnection, t: Uuid) -> StoreResult<()> {
    sqlx::query("SELECT id FROM teams WHERE id=$1 AND archived_at IS NULL FOR SHARE")
        .bind(t)
        .fetch_one(tx)
        .await?;
    Ok(())
}
