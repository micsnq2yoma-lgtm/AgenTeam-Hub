//! Single-use vendor download grants. Only the digest reaches either store.
use super::{MemoryStore, PgStore, StoreResult};
use crate::crypto::{random_token, token_digest};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobBinding {
    pub job: Uuid,
    pub attempt: Uuid,
    pub start_ms: i64,
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn issue_blob(&self, binding: BlobBinding, now: DateTime<Utc>) -> StoreResult<String>;
    async fn claim_blob(&self, token: &str, now: DateTime<Utc>)
        -> StoreResult<Option<BlobBinding>>;
    async fn revoke_blobs(&self, job: Uuid) -> StoreResult<()>;
}

fn grant(
    binding: BlobBinding,
    now: DateTime<Utc>,
) -> StoreResult<(String, Vec<u8>, DateTime<Utc>)> {
    anyhow::ensure!(binding.start_ms >= 0, "invalid chunk offset");
    let token = random_token("");
    let digest = token_digest(&token);
    let expiry = now
        .checked_add_signed(Duration::minutes(10))
        .ok_or_else(|| anyhow::anyhow!("invalid grant expiry"))?;
    Ok((token, digest, expiry))
}

#[async_trait]
impl BlobStore for MemoryStore {
    async fn issue_blob(&self, binding: BlobBinding, now: DateTime<Utc>) -> StoreResult<String> {
        let (token, digest, expires) = grant(binding, now)?;
        let mut grants = self.blob_grants.lock().expect("blob grants poisoned");
        grants.retain(|_, (prior, expiry)| prior.job != binding.job && *expiry > now);
        grants.insert(digest, (binding, expires));
        Ok(token)
    }

    async fn claim_blob(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<BlobBinding>> {
        if token.len() != 43 {
            return Ok(None);
        }
        Ok(self
            .blob_grants
            .lock()
            .expect("blob grants poisoned")
            .remove(&token_digest(token))
            .filter(|(_, expiry)| *expiry > now)
            .map(|(binding, _)| binding))
    }

    async fn revoke_blobs(&self, job: Uuid) -> StoreResult<()> {
        self.blob_grants
            .lock()
            .expect("blob grants poisoned")
            .retain(|_, (b, _)| b.job != job);
        Ok(())
    }
}

#[async_trait]
impl BlobStore for PgStore {
    async fn issue_blob(&self, binding: BlobBinding, now: DateTime<Utc>) -> StoreResult<String> {
        let (token, digest, expires) = grant(binding, now)?;
        sqlx::query(
            "INSERT INTO speech_blob_grants(job_id,attempt_id,start_ms,token_hash,expires_at)
            VALUES ($1,$2,$3,$4,$5) ON CONFLICT (job_id) DO UPDATE SET
            attempt_id=EXCLUDED.attempt_id, start_ms=EXCLUDED.start_ms,
            token_hash=EXCLUDED.token_hash, expires_at=EXCLUDED.expires_at",
        )
        .bind(binding.job)
        .bind(binding.attempt)
        .bind(binding.start_ms)
        .bind(digest)
        .bind(expires)
        .execute(self.pool())
        .await?;
        Ok(token)
    }

    async fn claim_blob(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<BlobBinding>> {
        if token.len() != 43 {
            return Ok(None);
        }
        let row: Option<(Uuid, Uuid, i64, DateTime<Utc>)> = sqlx::query_as(
            "DELETE FROM speech_blob_grants WHERE token_hash=$1 RETURNING job_id,attempt_id,start_ms,expires_at")
            .bind(token_digest(token)).fetch_optional(self.pool()).await?;
        Ok(row
            .filter(|(_, _, _, expiry)| *expiry > now)
            .map(|(job, attempt, start_ms, _)| BlobBinding {
                job,
                attempt,
                start_ms,
            }))
    }

    async fn revoke_blobs(&self, job: Uuid) -> StoreResult<()> {
        sqlx::query("DELETE FROM speech_blob_grants WHERE job_id=$1")
            .bind(job)
            .execute(self.pool())
            .await?;
        Ok(())
    }
}
