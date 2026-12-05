//! PostgreSQL store (sqlx, runtime-checked queries so builds need no database).

use std::str::FromStr;

use anyhow::Context as _;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{
    AvatarMeta, Device, EmailCode, IdentityRecord, Invite, LoginOutcome, NewAvatar, NewTokens,
    Platform, Profile, RotateOutcome, SessionRecord, Store, StoreResult, User,
};
use crate::identity::{Identifier, IdentityKind};
use crate::skills::{
    NewVersion, Policy, PublishOutcome, PublisherToken, Role, SkillRecord, SkillStore,
    VersionRecord,
};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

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
        MIGRATOR.run(&self.pool).await.context("running migrations")
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn kind_of(row: &PgRow) -> StoreResult<IdentityKind> {
    let k: String = row.try_get("kind")?;
    IdentityKind::parse(&k).ok_or_else(|| anyhow::anyhow!("bad identity kind in db"))
}

fn invite_from(row: &PgRow) -> StoreResult<Invite> {
    Ok(Invite {
        identifier: Identifier::from_stored(kind_of(row)?, row.try_get("value")?),
        note: row.try_get("note")?,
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
        created_at: row.try_get("created_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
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

const SESSION_COLS: &str = "id, user_id, device_id, access_hash, access_expires_at, refresh_hash, \
     refresh_expires_at, created_at, rotated_at, revoked_at";
const DEVICE_COLS: &str =
    "id, user_id, name, platform, client_id, created_at, last_seen_at, revoked_at";

#[async_trait]
impl Store for PgStore {
    async fn add_invite(
        &self,
        id: &Identifier,
        note: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<Invite> {
        let row = sqlx::query(
            "INSERT INTO invites (kind, value, note, created_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (kind, value) DO UPDATE SET
               note = COALESCE(EXCLUDED.note, invites.note),
               created_at = CASE WHEN invites.revoked_at IS NOT NULL
                                 THEN EXCLUDED.created_at ELSE invites.created_at END,
               revoked_at = NULL
             RETURNING kind, value, note, created_at, revoked_at, used_at, used_by",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .bind(note)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        invite_from(&row)
    }

    async fn list_invites(&self) -> StoreResult<Vec<Invite>> {
        sqlx::query(
            "SELECT kind, value, note, created_at, revoked_at, used_at, used_by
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
                            AND revoked_at IS NULL AND used_at IS NULL) AS ok",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("ok")?)
    }

    async fn login_identity(
        &self,
        id: &Identifier,
        now: DateTime<Utc>,
    ) -> StoreResult<LoginOutcome> {
        let mut tx = self.pool.begin().await?;
        let existing = sqlx::query(
            "SELECT u.id, u.created_at FROM identities i JOIN users u ON u.id = i.user_id
             WHERE i.kind = $1 AND i.value = $2",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing {
            tx.commit().await?;
            return Ok(LoginOutcome::Existing(User {
                id: row.try_get("id")?,
                created_at: row.try_get("created_at")?,
            }));
        }
        // Lock the invite row so two concurrent first logins cannot both consume it.
        let invite = sqlx::query(
            "SELECT 1 FROM invites WHERE kind = $1 AND value = $2
             AND revoked_at IS NULL AND used_at IS NULL FOR UPDATE",
        )
        .bind(id.kind().as_str())
        .bind(id.value())
        .fetch_optional(&mut *tx)
        .await?;
        if invite.is_none() {
            tx.rollback().await?;
            return Ok(LoginOutcome::NotInvited);
        }
        let user = User {
            id: Uuid::new_v4(),
            created_at: now,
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
        sqlx::query("UPDATE invites SET used_at = $3, used_by = $4 WHERE kind = $1 AND value = $2")
            .bind(id.kind().as_str())
            .bind(id.value())
            .bind(now)
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(LoginOutcome::Created(user))
    }

    async fn get_user(&self, user_id: Uuid) -> StoreResult<Option<User>> {
        let row = sqlx::query("SELECT id, created_at FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| {
            Ok(User {
                id: r.try_get("id")?,
                created_at: r.try_get("created_at")?,
            })
        })
        .transpose()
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

    async fn create_device(
        &self,
        user_id: Uuid,
        name: &str,
        platform: Platform,
        client_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> StoreResult<Device> {
        let mut tx = self.pool.begin().await?;
        if let Some(client) = client_id {
            // Serialize concurrent logins of the same user so two racing logins
            // from one installation cannot both stay active.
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
            "INSERT INTO devices (id, user_id, name, platform, client_id, created_at, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $6) RETURNING {DEVICE_COLS}"
        ))
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(name)
        .bind(platform.as_str())
        .bind(client_id)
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
    ) -> StoreResult<RotateOutcome> {
        let mut tx = self.pool.begin().await?;
        // Row lock serializes concurrent presentations of the same refresh token:
        // exactly one rotates, every later one sees rotated_at and triggers reuse.
        let Some(row) = sqlx::query(&format!(
            "SELECT {SESSION_COLS} FROM sessions WHERE refresh_hash = $1 FOR UPDATE"
        ))
        .bind(refresh_hash)
        .fetch_optional(&mut *tx)
        .await?
        else {
            tx.rollback().await?;
            return Ok(RotateOutcome::Invalid);
        };
        let old = session_from(&row)?;
        if old.rotated_at.is_some() {
            sqlx::query(
                "UPDATE sessions SET revoked_at = $2 WHERE device_id = $1 AND revoked_at IS NULL",
            )
            .bind(old.device_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok(RotateOutcome::Reused {
                device_id: old.device_id,
            });
        }
        if old.revoked_at.is_some() || old.refresh_expires_at <= now {
            tx.rollback().await?;
            return Ok(RotateOutcome::Invalid);
        }
        sqlx::query("UPDATE sessions SET rotated_at = $2 WHERE id = $1")
            .bind(old.id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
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
        Ok(a + b)
    }
}

const VERSION_COLS: &str = "version, sha256, size, signature, key_id, source_commit, \
                            published_at, yanked_at, yank_reason";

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
    Ok(SkillRecord {
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        policy: Policy::parse(&p).ok_or_else(|| anyhow::anyhow!("bad skill policy in db"))?,
        created_at: row.try_get("created_at")?,
    })
}

fn publisher_token_from(row: &PgRow) -> StoreResult<PublisherToken> {
    Ok(PublisherToken {
        id: row.try_get("id")?,
        note: row.try_get("note")?,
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

    async fn create_publisher_token(
        &self,
        token_hash: &[u8],
        note: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<PublisherToken> {
        let row = sqlx::query(
            "INSERT INTO publisher_tokens (id, token_hash, note, created_at) \
             VALUES ($1, $2, $3, $4) RETURNING id, note, created_at, revoked_at",
        )
        .bind(Uuid::new_v4())
        .bind(token_hash)
        .bind(note)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        publisher_token_from(&row)
    }

    async fn publisher_token_active(&self, token_hash: &[u8]) -> StoreResult<bool> {
        Ok(sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM publisher_tokens \
             WHERE token_hash = $1 AND revoked_at IS NULL)",
        )
        .bind(token_hash)
        .fetch_one(&self.pool)
        .await?)
    }

    async fn list_publisher_tokens(&self) -> StoreResult<Vec<PublisherToken>> {
        sqlx::query(
            "SELECT id, note, created_at, revoked_at FROM publisher_tokens ORDER BY created_at",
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
        // Ensure the Skill row exists, then lock it: concurrent publishes of the same
        // Skill serialize here, so the current-version comparison below is stable.
        sqlx::query(
            "INSERT INTO skills (name, description, created_at) VALUES ($1, $2, $3) \
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(&v.name)
        .bind(&v.description)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT name FROM skills WHERE name = $1 FOR UPDATE")
            .bind(&v.name)
            .execute(&mut *tx)
            .await?;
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
            // A brand-new Skill row is only kept together with its first version.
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
        sqlx::query("UPDATE skills SET description = $2 WHERE name = $1")
            .bind(&v.name)
            .bind(&v.description)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(PublishOutcome::Created)
    }

    async fn list_skills(&self) -> StoreResult<Vec<SkillRecord>> {
        sqlx::query("SELECT name, description, policy, created_at FROM skills ORDER BY name")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(skill_from)
            .collect()
    }

    async fn get_skill(&self, name: &str) -> StoreResult<Option<SkillRecord>> {
        sqlx::query("SELECT name, description, policy, created_at FROM skills WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(skill_from)
            .transpose()
    }

    async fn list_versions(&self, name: &str) -> StoreResult<Vec<VersionRecord>> {
        sqlx::query(&format!(
            "SELECT {VERSION_COLS} FROM skill_versions WHERE skill_name = $1 ORDER BY seq DESC"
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
             WHERE skill_name = $1 AND version = $2"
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
        let r = sqlx::query("UPDATE skills SET policy = $2 WHERE name = $1")
            .bind(name)
            .bind(policy.as_str())
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn set_yanked(
        &self,
        name: &str,
        version: &str,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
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
                .execute(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "UPDATE skill_versions SET yanked_at = NULL, yank_reason = NULL \
                     WHERE skill_name = $1 AND version = $2",
                )
                .bind(name)
                .bind(version)
                .execute(&self.pool)
                .await?
            }
        };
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
        // Unknown names are dropped by the join instead of failing the whole report.
        sqlx::query(
            "INSERT INTO device_skills (device_id, skill_name, version, reported_at) \
             SELECT $1, r.name, r.version, $4 \
             FROM UNNEST($2::text[], $3::text[]) AS r(name, version) \
             JOIN skills s ON s.name = r.name",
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
             WHERE ds.skill_name = $1 AND d.revoked_at IS NULL \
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

use super::quota::{
    month, transition, Admission, Limits, QuotaEvent, QuotaStore, Reservation, Usage,
};
use chrono::NaiveDate;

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
    let (daily_ms, monthly_ms): (i64,i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(duration_ms) FILTER (WHERE admitted_day=$2),0)::bigint, COALESCE(SUM(duration_ms),0)::bigint
        FROM speech_usage WHERE user_id=$1 AND admitted_day >= $3 AND admitted_day < ($3::date + INTERVAL '1 month')
        AND (state IN ('confirmed','collected') OR ($4 AND state='reserved'))")
        .bind(user).bind(day).bind(month(day)).bind(include_reserved).fetch_one(db).await?;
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

    async fn admit_job(
        &self,
        r: &Reservation,
        limits: Limits,
        payload: Option<&[u8]>,
    ) -> StoreResult<Admission> {
        let mut tx = self.pool.begin().await?;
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
        if !limits.permits(usage(&mut tx, r.user, r.day, true).await?, r.estimated_ms)? {
            return Ok(Admission::Exceeded);
        }
        sqlx::query("INSERT INTO speech_usage (user_id,intent,job_id,fingerprint,admitted_day,state,duration_ms) VALUES ($1,$2,$3,$4,$5,'reserved',$6)")
            .bind(r.user).bind(r.key).bind(r.job).bind(r.fingerprint.as_slice()).bind(r.day).bind(r.estimated_ms).execute(&mut *tx).await?;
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
        let row:Option<(NaiveDate,i64)>=sqlx::query_as("SELECT admitted_day,duration_ms FROM speech_usage WHERE user_id=$1 AND job_id=$2 AND state='reserved'")
            .bind(user).bind(job).fetch_optional(&mut *tx).await?;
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
    async fn job_checkpoint(
        &self,
        user: Uuid,
        job: Uuid,
    ) -> StoreResult<Option<super::quota::Checkpoint>> {
        let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT revision,payload FROM speech_jobs WHERE user_id=$1 AND job_id=$2",
        )
        .bind(user)
        .bind(job)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(revision, payload)| super::quota::Checkpoint { revision, payload }))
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
        let changed=match payload {
            Some(bytes)=>sqlx::query("UPDATE speech_jobs SET revision=revision+1,payload=$4 WHERE user_id=$1 AND job_id=$2 AND revision=$3")
                .bind(user).bind(job).bind(revision).bind(bytes).execute(&mut *tx).await?,
            None=>sqlx::query("DELETE FROM speech_jobs WHERE user_id=$1 AND job_id=$2 AND revision=$3")
                .bind(user).bind(job).bind(revision).execute(&mut *tx).await?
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
