-- Hub account service, first slice: invite-only code login, devices, sessions.

CREATE TABLE users (
    id          UUID PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL
);

-- One row per login method. A phone number / email belongs to at most one account.
CREATE TABLE identities (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('phone', 'email')),
    value       TEXT NOT NULL,           -- normalized: E.164 phone / lowercase email
    verified    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (kind, value)
);
CREATE INDEX identities_user_idx ON identities (user_id);

-- Invite allowlist. First login creates an account only for an active invite.
CREATE TABLE invites (
    kind        TEXT NOT NULL CHECK (kind IN ('phone', 'email')),
    value       TEXT NOT NULL,
    note        TEXT,
    created_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    used_at     TIMESTAMPTZ,
    used_by     UUID REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (kind, value)
);

CREATE TABLE devices (
    id            UUID PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    platform      TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    last_seen_at  TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ
);
CREATE INDEX devices_user_idx ON devices (user_id, created_at DESC);

-- Tokens are stored only as SHA-256 digests. All sessions of a device form one
-- rotation family; reuse of a rotated refresh token revokes the family.
CREATE TABLE sessions (
    id                  UUID PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id           UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    access_hash         BYTEA NOT NULL UNIQUE,
    access_expires_at   TIMESTAMPTZ NOT NULL,
    refresh_hash        BYTEA NOT NULL UNIQUE,
    refresh_expires_at  TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    rotated_at          TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ
);
CREATE INDEX sessions_device_idx ON sessions (device_id);

-- Pending email codes: salted HMAC only, never the code itself.
CREATE TABLE email_codes (
    email       TEXT PRIMARY KEY,
    salt        BYTEA NOT NULL,
    code_hash   BYTEA NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL
);
