-- Keep the non-null historical billing dimension, including after account deletion.
ALTER TABLE llm_usage_daily DROP CONSTRAINT llm_usage_daily_user_id_fkey;

ALTER TABLE sessions ADD COLUMN refresh_key_hash BYTEA,
                     ADD COLUMN refresh_successor UUID;

-- Shared replay barrier across workers and restarts. No raw token, nonce or key.
CREATE TABLE refresh_proofs (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    nonce_hash BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, nonce_hash)
);
CREATE INDEX refresh_proofs_expiry ON refresh_proofs(expires_at);

-- NOTIFY is delivered after commit, including mutations by the admin CLI.
CREATE FUNCTION hub_llm_revoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'team_memberships' THEN
        PERFORM pg_notify('hub_llm_revoke', OLD.team_id::text || ':' || OLD.user_id::text);
    ELSIF TG_TABLE_NAME = 'devices' THEN
        PERFORM pg_notify('hub_llm_revoke', 'device:' || OLD.id::text);
    ELSE
        PERFORM pg_notify('hub_llm_revoke', 'user:' || OLD.id::text);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER cancel_removed_member AFTER DELETE ON team_memberships
    FOR EACH ROW EXECUTE FUNCTION hub_llm_revoke();
CREATE TRIGGER cancel_demoted_member AFTER UPDATE OF role ON team_memberships
    FOR EACH ROW WHEN (OLD.role = 'owner' AND NEW.role <> 'owner'
                    OR OLD.role = 'admin' AND NEW.role = 'member')
    EXECUTE FUNCTION hub_llm_revoke();
CREATE TRIGGER cancel_disabled_account AFTER UPDATE OF disabled_at ON users
    FOR EACH ROW WHEN (NEW.disabled_at IS NOT NULL) EXECUTE FUNCTION hub_llm_revoke();
CREATE TRIGGER cancel_revoked_device AFTER UPDATE OF revoked_at ON devices
    FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION hub_llm_revoke();
