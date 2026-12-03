CREATE TABLE speech_usage (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    intent UUID NOT NULL,
    job_id UUID NOT NULL,
    fingerprint BYTEA NOT NULL CHECK (octet_length(fingerprint) = 32),
    admitted_day DATE NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved','confirmed','collected','released')),
    duration_ms BIGINT NOT NULL CHECK (duration_ms >= 0),
    PRIMARY KEY (user_id, intent),
    UNIQUE (user_id, job_id)
);
CREATE INDEX speech_usage_window ON speech_usage(user_id, admitted_day);
