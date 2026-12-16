-- Metadata only. Fail fast instead of queuing behind long transactions.
SET LOCAL lock_timeout = '2s';
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS app_version TEXT,
    ADD COLUMN IF NOT EXISTS app_version_updated_at TIMESTAMPTZ;
