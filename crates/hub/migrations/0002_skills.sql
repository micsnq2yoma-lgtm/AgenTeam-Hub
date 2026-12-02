-- Skills center, first slice: team catalog of CI-signed bundles, install policy,
-- yanks, install reports. Roles gate the admin endpoints.

ALTER TABLE users
    ADD COLUMN role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin'));

-- Publisher tokens authenticate AgenTeam-Skills CI. Only SHA-256 digests are stored.
CREATE TABLE publisher_tokens (
    id          UUID PRIMARY KEY,
    token_hash  BYTEA NOT NULL UNIQUE,
    note        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ
);

CREATE TABLE skills (
    name         TEXT PRIMARY KEY,
    description  TEXT NOT NULL,
    policy       TEXT NOT NULL DEFAULT 'optional'
                 CHECK (policy IN ('required', 'recommended', 'optional')),
    created_at   TIMESTAMPTZ NOT NULL
);

-- `seq` orders versions; the current version is the highest seq that is not yanked.
-- Bundles are small (≤10 MiB, typically KBs), so they live in the database and are
-- covered by the same backups.
CREATE TABLE skill_versions (
    seq           BIGSERIAL PRIMARY KEY,
    skill_name    TEXT NOT NULL REFERENCES skills(name) ON DELETE CASCADE,
    version       TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    size          BIGINT NOT NULL,
    signature     TEXT NOT NULL,
    key_id        TEXT NOT NULL,
    source_commit TEXT NOT NULL,
    bundle        BYTEA NOT NULL,
    published_at  TIMESTAMPTZ NOT NULL,
    yanked_at     TIMESTAMPTZ,
    yank_reason   TEXT,
    UNIQUE (skill_name, version)
);

-- Latest report per device; replaced wholesale on every report.
CREATE TABLE device_skills (
    device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    skill_name  TEXT NOT NULL REFERENCES skills(name) ON DELETE CASCADE,
    version     TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, skill_name)
);
CREATE INDEX device_skills_skill_idx ON device_skills (skill_name, version);
