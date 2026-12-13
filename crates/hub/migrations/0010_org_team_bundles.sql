-- Organization team bundles (ISS-020): membership grant_id lifecycle,
-- content-addressed team bundle versions/payloads, non-cascading audit events,
-- independent Ed25519 Device PoP nonce replay guard, and write idempotency.

ALTER TABLE team_memberships
    ADD COLUMN grant_id UUID NOT NULL DEFAULT gen_random_uuid();

CREATE UNIQUE INDEX team_memberships_grant_id_idx
    ON team_memberships (grant_id);

CREATE TABLE org_team_bundles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    team_id         UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    slug            TEXT NOT NULL,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    icon_key        TEXT NOT NULL DEFAULT 'users',
    owner_user_id   UUID NOT NULL,
    owner_grant_id  UUID NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'frozen', 'deleted')),
    current_version INTEGER NOT NULL CHECK (current_version >= 1),
    revision        BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX org_team_bundles_team_slug_live_idx
    ON org_team_bundles (team_id, slug)
    WHERE status <> 'deleted';

CREATE INDEX org_team_bundles_team_updated_idx
    ON org_team_bundles (team_id, updated_at DESC, id)
    WHERE status <> 'deleted';

CREATE INDEX org_team_bundles_owner_grant_active_idx
    ON org_team_bundles (owner_grant_id)
    WHERE status = 'active';

CREATE TABLE org_team_bundle_versions (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bundle_id          UUID NOT NULL REFERENCES org_team_bundles(id) ON DELETE CASCADE,
    version            INTEGER NOT NULL CHECK (version >= 1),
    manifest_json      JSONB NOT NULL,
    manifest_sha256    TEXT NOT NULL,
    archive_sha256     TEXT NOT NULL,
    archive_size       BIGINT NOT NULL CHECK (archive_size >= 0),
    unpacked_size      BIGINT NOT NULL CHECK (unpacked_size >= 0),
    file_count         INTEGER NOT NULL CHECK (file_count >= 0),
    published_by       UUID NOT NULL,
    published_grant_id UUID NOT NULL,
    yanked_at          TIMESTAMPTZ,
    yank_reason        TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (bundle_id, version)
);

CREATE TABLE org_team_bundle_payloads (
    version_id    UUID PRIMARY KEY REFERENCES org_team_bundle_versions(id) ON DELETE CASCADE,
    archive_bytes BYTEA NOT NULL
);

-- Append-only audit log: intentionally has NO foreign keys with ON DELETE CASCADE
-- and never stores sensitive plaintext content.
CREATE TABLE org_team_bundle_events (
    id             BIGSERIAL PRIMARY KEY,
    team_id        UUID NOT NULL,
    bundle_id      UUID NOT NULL,
    actor_user_id  UUID,
    actor_grant_id UUID,
    action         TEXT NOT NULL CHECK (
        action IN ('publish', 'publish_version', 'download', 'yank', 'delete', 'freeze', 'claim')
    ),
    version        INTEGER,
    reason         TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX org_team_bundle_events_team_created_idx
    ON org_team_bundle_events (team_id, created_at DESC);

CREATE INDEX org_team_bundle_events_bundle_created_idx
    ON org_team_bundle_events (bundle_id, created_at DESC);

CREATE TABLE team_bundle_pop_nonces (
    device_id  UUID NOT NULL,
    nonce      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, nonce)
);

CREATE INDEX team_bundle_pop_nonces_expires_idx
    ON team_bundle_pop_nonces (expires_at);

CREATE TABLE team_bundle_idempotency (
    team_id         UUID NOT NULL,
    actor_user_id   UUID NOT NULL,
    operation       TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_sha256  TEXT NOT NULL,
    status_code     INTEGER NOT NULL,
    response_json   JSONB NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, actor_user_id, operation, idempotency_key)
);

CREATE INDEX team_bundle_idempotency_expires_idx
    ON team_bundle_idempotency (expires_at);
