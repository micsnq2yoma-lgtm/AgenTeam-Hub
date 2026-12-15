-- Developer-only desktop beta update channel (ISS-023) and lightweight
-- release control plane (beta_releases / beta_channel_heads) plus the
-- independent Device PoP replay guard for desktop update endpoints.

CREATE TABLE beta_releases (
    release_id      TEXT PRIMARY KEY,
    version         TEXT NOT NULL CHECK (
        version ~ '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
    ),
    target          TEXT NOT NULL CHECK (target IN ('windows-x86_64', 'darwin-aarch64')),
    artifact_key    TEXT NOT NULL CHECK (length(artifact_key) > 0),
    sha256          TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes      BIGINT NOT NULL CHECK (size_bytes > 0),
    signature       TEXT NOT NULL CHECK (length(signature) > 0),
    notes           TEXT NOT NULL DEFAULT '',
    pub_date        TIMESTAMPTZ NOT NULL,
    source_sha      TEXT NOT NULL CHECK (length(source_sha) > 0),
    status          TEXT NOT NULL DEFAULT 'STAGED' CHECK (
        status IN ('STAGED', 'ACTIVE', 'PROMOTED', 'REVOKED')
    ),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    revoked_reason  TEXT,
    promoted_at     TIMESTAMPTZ,
    promoted_by     TEXT,
    UNIQUE (target, version)
);

CREATE INDEX beta_releases_target_status_idx
    ON beta_releases (target, status);

CREATE INDEX beta_releases_status_idx
    ON beta_releases (status);

CREATE TABLE beta_channel_heads (
    target            TEXT PRIMARY KEY CHECK (target IN ('windows-x86_64', 'darwin-aarch64')),
    active_release_id TEXT REFERENCES beta_releases(release_id),
    generation        BIGINT NOT NULL DEFAULT 1 CHECK (generation >= 1),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE desktop_update_pop_nonces (
    device_id  UUID NOT NULL,
    nonce      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, nonce)
);

CREATE INDEX desktop_update_pop_nonces_expires_idx
    ON desktop_update_pop_nonces (expires_at);
