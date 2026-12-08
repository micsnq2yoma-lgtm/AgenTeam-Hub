-- Organization-level LLM gateway (ISS-008 MVP: Anthropic-compatible upstreams).
--
-- Zero-payload-retention: no table below stores prompt, completion, message text,
-- client IPs or any other request content. Only token counts, integer micro-CNY
-- amounts and request metadata live here.

-- 1. Encrypted upstream credentials. One row per (team, vendor, protocol); the
-- API key is stored as AES-256-GCM ciphertext bound to
-- AAD = "agenteam-org-llm-v1:{team_id}:{vendor}". `vendor` is validated by a
-- pattern rather than an enum so new vendors (e.g. qwen) need no migration.
CREATE TABLE team_llm_upstreams (
    id                  UUID PRIMARY KEY,
    team_id             UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    vendor              TEXT NOT NULL CHECK (vendor ~ '^[a-z][a-z0-9-]{1,31}$'),
    protocol            TEXT NOT NULL DEFAULT 'anthropic' CHECK (protocol IN ('anthropic', 'openai')),
    base_url            TEXT NOT NULL CHECK (char_length(base_url) BETWEEN 8 AND 512),
    key_version         SMALLINT NOT NULL CHECK (key_version > 0),
    key_nonce           BYTEA NOT NULL CHECK (octet_length(key_nonce) = 12),
    encrypted_api_key   BYTEA NOT NULL CHECK (octet_length(encrypted_api_key) >= 16),
    key_hint            TEXT NOT NULL DEFAULT '',
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, vendor, protocol)
);

-- 2. Model allowlist with the four unit prices used for micro-CNY settlement.
CREATE TABLE team_llm_models (
    team_id                         UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    model_id                        TEXT NOT NULL CHECK (char_length(model_id) BETWEEN 1 AND 128),
    upstream_id                     UUID NOT NULL REFERENCES team_llm_upstreams(id) ON DELETE CASCADE,
    display_name                    TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 96),
    vendor                          TEXT NOT NULL CHECK (vendor ~ '^[a-z][a-z0-9-]{1,31}$'),
    context_window                  INTEGER NOT NULL DEFAULT 131072 CHECK (context_window > 0),
    max_output_tokens               INTEGER NOT NULL DEFAULT 8192 CHECK (max_output_tokens > 0),
    supports_vision                 BOOLEAN NOT NULL DEFAULT FALSE,
    supports_thinking               BOOLEAN NOT NULL DEFAULT FALSE,
    is_default                      BOOLEAN NOT NULL DEFAULT FALSE,
    price_input_per_1m_micro        BIGINT NOT NULL DEFAULT 0 CHECK (price_input_per_1m_micro >= 0),
    price_cache_read_per_1m_micro   BIGINT NOT NULL DEFAULT 0 CHECK (price_cache_read_per_1m_micro >= 0),
    price_cache_write_per_1m_micro  BIGINT NOT NULL DEFAULT 0 CHECK (price_cache_write_per_1m_micro >= 0),
    price_output_per_1m_micro       BIGINT NOT NULL DEFAULT 0 CHECK (price_output_per_1m_micro >= 0),
    sort_order                      SMALLINT NOT NULL DEFAULT 0,
    enabled                         BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (team_id, model_id)
);
CREATE UNIQUE INDEX team_llm_models_one_default_idx
    ON team_llm_models (team_id) WHERE is_default AND enabled;

-- 3. Quota and anti-abuse policy. Defaults: member ¥50/day, team ¥200/day,
-- no monthly ceiling, 3 concurrent streams and 20 RPM per member.
CREATE TABLE team_llm_policies (
    team_id                     UUID PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
    member_daily_cap_micro      BIGINT NOT NULL DEFAULT 50000000 CHECK (member_daily_cap_micro > 0),
    member_monthly_cap_micro    BIGINT DEFAULT NULL CHECK (member_monthly_cap_micro IS NULL OR member_monthly_cap_micro > 0),
    team_daily_cap_micro        BIGINT NOT NULL DEFAULT 200000000 CHECK (team_daily_cap_micro > 0),
    team_monthly_cap_micro      BIGINT DEFAULT NULL CHECK (team_monthly_cap_micro IS NULL OR team_monthly_cap_micro > 0),
    member_max_concurrent       SMALLINT NOT NULL DEFAULT 3 CHECK (member_max_concurrent BETWEEN 1 AND 8),
    member_rpm_limit            SMALLINT NOT NULL DEFAULT 20 CHECK (member_rpm_limit BETWEEN 1 AND 600),
    require_device_pop          BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Hot-path daily ledger (UTC+8 business day). Every column is a number or an
-- identifier; there is no place to put message content by accident.
CREATE TABLE llm_usage_daily (
    team_id             UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    usage_day           DATE NOT NULL,
    model_id            TEXT NOT NULL,
    request_count       BIGINT NOT NULL DEFAULT 0 CHECK (request_count >= 0),
    input_tokens        BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    cache_read_tokens   BIGINT NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
    cache_write_tokens  BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    output_tokens       BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cost_micro_cny      BIGINT NOT NULL DEFAULT 0 CHECK (cost_micro_cny >= 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (team_id, user_id, usage_day, model_id)
);
CREATE INDEX llm_usage_daily_team_day_idx ON llm_usage_daily (team_id, usage_day);
CREATE INDEX llm_usage_daily_user_day_idx ON llm_usage_daily (user_id, usage_day);

-- 5. Metadata-only audit trail (no content columns). Safe to roll off after 90d.
CREATE TABLE llm_usage_events (
    id                  UUID PRIMARY KEY,
    team_id             UUID NOT NULL,
    user_id             UUID NOT NULL,
    device_id           UUID NOT NULL,
    model_id            TEXT NOT NULL,
    settlement_kind     TEXT NOT NULL CHECK (settlement_kind IN ('exact', 'aborted_estimated', 'upstream_error')),
    status_code         SMALLINT NOT NULL,
    input_tokens        BIGINT NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    cache_read_tokens   BIGINT NOT NULL DEFAULT 0 CHECK (cache_read_tokens >= 0),
    cache_write_tokens  BIGINT NOT NULL DEFAULT 0 CHECK (cache_write_tokens >= 0),
    output_tokens       BIGINT NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cost_micro_cny      BIGINT NOT NULL DEFAULT 0 CHECK (cost_micro_cny >= 0),
    latency_ms          INTEGER NOT NULL CHECK (latency_ms >= 0),
    stream              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX llm_usage_events_team_time_idx ON llm_usage_events (team_id, created_at DESC);
CREATE INDEX llm_usage_events_user_time_idx ON llm_usage_events (user_id, created_at DESC);
