-- Transient job recovery state and private result, excluded from logical backups.
CREATE TABLE speech_jobs (
    user_id UUID NOT NULL,
    job_id UUID NOT NULL,
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    payload BYTEA NOT NULL,
    PRIMARY KEY (user_id,job_id),
    FOREIGN KEY (user_id,job_id) REFERENCES speech_usage(user_id,job_id) ON DELETE CASCADE
);
