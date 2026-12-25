DO $$
DECLARE c record;
BEGIN
    FOR c IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'teams'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%icon_preset%'
    LOOP
        EXECUTE format('ALTER TABLE teams DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

ALTER TABLE teams ADD CONSTRAINT teams_icon_mode_preset_check CHECK (CASE icon_mode
 WHEN 'none' THEN icon_preset IS NULL AND icon_sha256 IS NULL AND icon_content_type IS NULL
 WHEN 'preset' THEN icon_preset IS NOT NULL AND icon_preset IN ('agenteam','building','hospital','flask','graduation','briefcase','shield','globe','cpu','stethoscope','sparkles') AND icon_sha256 IS NULL AND icon_content_type IS NULL
 WHEN 'uploaded' THEN icon_preset IS NULL AND icon_sha256 IS NOT NULL AND icon_sha256 ~ '^[0-9a-f]{64}$' AND icon_content_type IS NOT NULL AND icon_content_type IN ('image/png','image/webp')
 ELSE false END);
