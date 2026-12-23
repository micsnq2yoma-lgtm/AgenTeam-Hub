SET LOCAL lock_timeout = '5s';

ALTER TABLE teams ADD COLUMN deleted_at timestamptz, ADD COLUMN deleted_by uuid,
 ADD CHECK (deleted_at IS NULL OR archived_at IS NOT NULL),
 ADD CHECK ((deleted_at IS NULL) = (deleted_by IS NULL));

-- A tombstone owns its slug permanently, even for teams without financial rows.
CREATE FUNCTION protect_team_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP <> 'UPDATE' OR OLD.deleted_at IS NOT NULL THEN
   RAISE EXCEPTION 'team history is permanent';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER immutable_team BEFORE UPDATE OR DELETE ON teams
 FOR EACH ROW EXECUTE FUNCTION protect_team_history();
CREATE TRIGGER preserve_teams BEFORE TRUNCATE ON teams
 FOR EACH STATEMENT EXECUTE FUNCTION protect_team_history();

-- Fail closed on schema drift. Resolve both relations in the migration search_path.
DO $$
DECLARE
 rel regclass;
 fk name;
BEGIN
 FOREACH rel IN ARRAY ARRAY['llm_usage_daily'::regclass,'llm_intents'::regclass] LOOP
   SELECT conname INTO STRICT fk FROM pg_constraint
    WHERE conrelid=rel AND confrelid='teams'::regclass AND contype='f' AND confdeltype='c'
      AND conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=rel AND attname='team_id')]
      AND confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid='teams'::regclass AND attname='id')];
   EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I FOREIGN KEY(team_id) REFERENCES teams(id) ON DELETE RESTRICT NOT VALID',rel,fk,fk);
   EXECUTE format('ALTER TABLE %s VALIDATE CONSTRAINT %I',rel,fk);
 END LOOP;
END $$;
