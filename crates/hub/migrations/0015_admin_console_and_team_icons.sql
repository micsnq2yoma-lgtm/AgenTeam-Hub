CREATE TABLE console_accounts (
 id uuid PRIMARY KEY, username text UNIQUE NOT NULL CHECK(length(username) BETWEEN 3 AND 64),
 role text NOT NULL CHECK(role IN ('super_admin','org_viewer')),
 password_hash text NOT NULL CHECK(password_hash LIKE '$argon2id$%'),
 totp_secret_enc bytea NOT NULL, key_version smallint NOT NULL, nonce bytea NOT NULL,
 totp_enabled boolean NOT NULL DEFAULT true CHECK(totp_enabled), last_step bigint NOT NULL DEFAULT -1,
 team_id uuid REFERENCES teams ON DELETE CASCADE, CHECK((role='org_viewer')=(team_id IS NOT NULL)),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
 failed_attempts int NOT NULL DEFAULT 0, locked_until timestamptz
);
CREATE TABLE console_passkeys (
 id bytea PRIMARY KEY, account_id uuid NOT NULL REFERENCES console_accounts ON DELETE CASCADE,
 credential jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE console_sessions (
 digest bytea PRIMARY KEY,account_id uuid NOT NULL REFERENCES console_accounts ON DELETE CASCADE,
 expires_at timestamptz NOT NULL
);
CREATE TABLE console_audit_log (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,actor uuid, action text NOT NULL,
 target jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION console_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'console audit is append-only'; END $$;
CREATE TRIGGER console_no_edit BEFORE UPDATE OR DELETE OR TRUNCATE ON console_audit_log
 FOR EACH STATEMENT EXECUTE FUNCTION console_append_only();
ALTER TABLE team_memberships ADD COLUMN gateway_disabled boolean NOT NULL DEFAULT false, ADD COLUMN member_note text CHECK(length(member_note)<=128);
ALTER TABLE teams ADD COLUMN icon_mode text NOT NULL DEFAULT 'none',
 ADD COLUMN icon_preset text, ADD COLUMN icon_sha256 text, ADD COLUMN icon_content_type text,
 ADD CHECK (CASE icon_mode
 WHEN 'none' THEN icon_preset IS NULL AND icon_sha256 IS NULL AND icon_content_type IS NULL
 WHEN 'preset' THEN icon_preset IS NOT NULL AND icon_preset IN ('building','hospital','flask','graduation','briefcase','shield','globe','cpu','stethoscope','sparkles') AND icon_sha256 IS NULL AND icon_content_type IS NULL
 WHEN 'uploaded' THEN icon_preset IS NULL AND icon_sha256 IS NOT NULL AND icon_sha256 ~ '^[0-9a-f]{64}$' AND icon_content_type IS NOT NULL AND icon_content_type IN ('image/png','image/webp')
 ELSE false END);
CREATE TABLE team_icon_assets (
 team_id uuid PRIMARY KEY REFERENCES teams ON DELETE CASCADE,sha256 text NOT NULL,
 content_type text NOT NULL CHECK(content_type IN ('image/png','image/webp')),
 bytes bytea NOT NULL CHECK(octet_length(bytes) BETWEEN 1 AND 65536)
);
CREATE TRIGGER console_stop_member AFTER UPDATE OF gateway_disabled ON team_memberships
 FOR EACH ROW WHEN (NEW.gateway_disabled AND NOT OLD.gateway_disabled)
 EXECUTE FUNCTION hub_llm_revoke();
