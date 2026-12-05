-- User profile (display name, avatar) and stable client installation ids.

ALTER TABLE users ADD COLUMN display_name TEXT
    CHECK (display_name IS NULL OR char_length(display_name) BETWEEN 1 AND 32);

-- One avatar per user. Small (<= 256 KiB) and rare, so it lives in the database
-- like Skill bundles; backups cover it with no extra storage.
CREATE TABLE user_avatars (
    user_id     UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    mime        TEXT NOT NULL CHECK (mime IN ('image/webp', 'image/png', 'image/jpeg')),
    bytes       BYTEA NOT NULL CHECK (octet_length(bytes) BETWEEN 1 AND 262144),
    sha256      BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
    updated_at  TIMESTAMPTZ NOT NULL
);

-- Stable id of the client installation that registered the device. A new login
-- with the same (user, client_id) revokes the previous active device(s).
ALTER TABLE devices ADD COLUMN client_id UUID;
CREATE INDEX devices_client_idx ON devices (user_id, client_id) WHERE client_id IS NOT NULL;
