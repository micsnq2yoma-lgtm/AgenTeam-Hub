CREATE TABLE speech_blob_grants (
    job_id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL,
    start_ms bigint NOT NULL CHECK (start_ms >= 0),
    token_hash bytea UNIQUE NOT NULL CHECK (octet_length(token_hash) = 32),
    expires_at timestamptz NOT NULL
);
