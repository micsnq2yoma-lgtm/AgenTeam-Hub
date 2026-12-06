-- Open registration security foundation, multi-tenant team codes, skill
-- visibility isolation, self-service account deletion tombstones, and
-- team-scoped speech quotas.

-- 1. Anti-abuse: one-time challenges, persistent rate buckets, automatic IP
-- bans, and dynamic disposable-email domain blocklist.
CREATE TABLE auth_challenges (
    id              UUID PRIMARY KEY,
    purpose         TEXT NOT NULL CHECK (purpose IN ('send_code', 'delete_account')),
    kind            TEXT NOT NULL CHECK (kind IN ('sms', 'email')),
    target_hmac     BYTEA NOT NULL,
    subnet_prefix   TEXT NOT NULL,
    device_pubkey   BYTEA CHECK (device_pubkey IS NULL OR octet_length(device_pubkey) = 32),
    difficulty      SMALLINT NOT NULL CHECK (difficulty BETWEEN 8 AND 28),
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ
);
CREATE INDEX auth_challenges_exp_idx ON auth_challenges (expires_at);

CREATE TABLE auth_rate_buckets (
    bucket_key      TEXT NOT NULL,
    window_start    BIGINT NOT NULL,
    hits            BIGINT NOT NULL DEFAULT 1,
    expires_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (bucket_key, window_start)
);
CREATE INDEX auth_rate_buckets_exp_idx ON auth_rate_buckets (expires_at);

CREATE TABLE auth_ip_bans (
    ip              INET PRIMARY KEY,
    reason          TEXT NOT NULL,
    banned_until    TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE blocked_email_domains (
    domain          TEXT PRIMARY KEY,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. User and device extensions + anonymous quota tombstones on self-delete.
ALTER TABLE users
    ADD COLUMN disabled_at TIMESTAMPTZ,
    ADD COLUMN speech_daily_override_minutes INTEGER CHECK (speech_daily_override_minutes >= 0),
    ADD COLUMN speech_monthly_override_minutes INTEGER CHECK (speech_monthly_override_minutes >= 0);

ALTER TABLE devices
    ADD COLUMN device_pubkey BYTEA CHECK (device_pubkey IS NULL OR octet_length(device_pubkey) = 32);
CREATE INDEX devices_pubkey_idx ON devices (device_pubkey) WHERE device_pubkey IS NOT NULL AND revoked_at IS NULL;

CREATE TABLE deleted_identity_tombstones (
    identity_hmac   BYTEA PRIMARY KEY CHECK (octet_length(identity_hmac) = 32),
    speech_month    TEXT NOT NULL,
    speech_used_ms  BIGINT NOT NULL DEFAULT 0,
    expires_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX deleted_identity_tombstones_exp_idx ON deleted_identity_tombstones (expires_at);

-- 3. Multi-tenant teams and rotatable HMAC-hashed team join codes.
CREATE TABLE teams (
    id                      UUID PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,31}$'),
    name                    TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 48),
    speech_daily_minutes    INTEGER NOT NULL DEFAULT 0 CHECK (speech_daily_minutes >= 0),
    speech_monthly_minutes  INTEGER NOT NULL DEFAULT 0 CHECK (speech_monthly_minutes >= 0),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    archived_at             TIMESTAMPTZ
);

CREATE TABLE team_join_codes (
    id              UUID PRIMARY KEY,
    team_id         UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    code_prefix     TEXT NOT NULL,
    code_hash       BYTEA NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    max_uses        INTEGER CHECK (max_uses IS NULL OR max_uses > 0),
    uses_count      INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0),
    note            TEXT,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX team_join_codes_team_idx ON team_join_codes (team_id);

CREATE TABLE team_memberships (
    team_id             UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role                TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    joined_via_code_id  UUID REFERENCES team_join_codes(id) ON DELETE SET NULL,
    joined_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX team_memberships_user_idx ON team_memberships (user_id);

ALTER TABLE invites
    ADD COLUMN team_id UUID REFERENCES teams(id) ON DELETE SET NULL;

-- 4. Skill visibility isolation and publisher token scoping.
ALTER TABLE skills
    ADD COLUMN visibility TEXT NOT NULL DEFAULT 'team' CHECK (visibility IN ('public', 'team')),
    ADD COLUMN team_id UUID REFERENCES teams(id) ON DELETE RESTRICT;

ALTER TABLE publisher_tokens
    ADD COLUMN allowed_team_id UUID REFERENCES teams(id) ON DELETE CASCADE,
    ADD COLUMN allow_public BOOLEAN NOT NULL DEFAULT FALSE;

-- 5. Zero-downtime migration of existing users & skills into the founders team.
WITH founder_team AS (
    INSERT INTO teams (id, slug, name, speech_daily_minutes, speech_monthly_minutes)
    VALUES ('00000000-0000-4000-8000-000000000001', 'founders', '核心团队', 120, 1800)
    ON CONFLICT (id) DO NOTHING
    RETURNING id
)
INSERT INTO team_memberships (team_id, user_id, role)
SELECT '00000000-0000-4000-8000-000000000001', u.id,
       CASE WHEN u.role = 'admin' THEN 'owner' ELSE 'member' END
FROM users u
ON CONFLICT (team_id, user_id) DO NOTHING;

UPDATE skills
SET visibility = 'team',
    team_id = '00000000-0000-4000-8000-000000000001'
WHERE team_id IS NULL;

ALTER TABLE skills
    ADD CONSTRAINT skills_team_visibility_chk
    CHECK (visibility = 'public' OR team_id IS NOT NULL);
