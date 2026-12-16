-- Track the desktop client version observed from the HTTP User-Agent header.
-- Nullable metadata-only columns: instant in PostgreSQL with no table rewrite
-- and full backward compatibility for existing devices.

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS app_version TEXT,
    ADD COLUMN IF NOT EXISTS app_version_updated_at TIMESTAMPTZ;
