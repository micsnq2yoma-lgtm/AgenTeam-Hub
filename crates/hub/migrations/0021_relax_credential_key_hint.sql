-- Relax llm_credentials.key_hint so hints keep the real key prefix (sk-, pk-,
-- sk-or-, or none) instead of forcing every stored hint to look like sk-.
-- Existing rows (sk-...xxxx and ***) remain valid; the migration is idempotent.
DO $$
DECLARE
    constraint_name text;
BEGIN
    FOR constraint_name IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'llm_credentials'::regclass
          AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) ILIKE '%key_hint%'
    LOOP
        EXECUTE format('ALTER TABLE llm_credentials DROP CONSTRAINT IF EXISTS %I', constraint_name);
    END LOOP;
END $$;

ALTER TABLE llm_credentials
    ADD CONSTRAINT llm_credentials_key_hint_check
    CHECK (
        key_hint = '***'
        OR key_hint ~ '^([A-Za-z0-9_]{1,12}-)*[.]{3}.{4}$'
    );
