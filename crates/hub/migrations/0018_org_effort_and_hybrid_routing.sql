-- Additive only. Organization reasoning-effort policy, per-binding overrides and
-- the global hybrid routing template (overseas ZenMux + domestic SiliconFlow).

ALTER TABLE team_llm_policies
    ADD COLUMN IF NOT EXISTS hide_reasoning_effort BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS allowed_reasoning_efforts TEXT[] CHECK (
        allowed_reasoning_efforts IS NULL OR (
            cardinality(allowed_reasoning_efforts) > 0
            AND allowed_reasoning_efforts <@ ARRAY['low', 'medium', 'high', 'xhigh', 'max']::TEXT[]
        )
    ),
    ADD COLUMN IF NOT EXISTS default_reasoning_effort TEXT CHECK (
        default_reasoning_effort IS NULL
        OR default_reasoning_effort IN ('low', 'medium', 'high', 'xhigh', 'max')
    ),
    ADD COLUMN IF NOT EXISTS hybrid_failover_mode TEXT NOT NULL DEFAULT 'strict_single' CHECK (
        hybrid_failover_mode IN ('strict_single', 'failover_to_backup')
    );

ALTER TABLE llm_model_bindings
    ADD COLUMN IF NOT EXISTS priority_rank INTEGER NOT NULL DEFAULT 0 CHECK (priority_rank >= 0),
    ADD COLUMN IF NOT EXISTS hide_reasoning_effort BOOLEAN,
    ADD COLUMN IF NOT EXISTS allowed_reasoning_efforts TEXT[] CHECK (
        allowed_reasoning_efforts IS NULL OR (
            cardinality(allowed_reasoning_efforts) > 0
            AND allowed_reasoning_efforts <@ ARRAY['low', 'medium', 'high', 'xhigh', 'max']::TEXT[]
        )
    ),
    ADD COLUMN IF NOT EXISTS default_reasoning_effort TEXT CHECK (
        default_reasoning_effort IS NULL
        OR default_reasoning_effort IN ('low', 'medium', 'high', 'xhigh', 'max')
    );

-- Single-row/named preset: overseas route + domestic route + recommended pools.
CREATE TABLE IF NOT EXISTS llm_hybrid_routing_template (
    id TEXT PRIMARY KEY DEFAULT 'default' CHECK (id <> ''),
    overseas_route_id UUID REFERENCES llm_routes(id) ON DELETE SET NULL,
    domestic_route_id UUID REFERENCES llm_routes(id) ON DELETE SET NULL,
    failover_mode TEXT NOT NULL DEFAULT 'strict_single' CHECK (
        failover_mode IN ('strict_single', 'failover_to_backup')
    ),
    overseas_model_ids TEXT[] NOT NULL DEFAULT '{}',
    domestic_model_ids TEXT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO llm_hybrid_routing_template (id) VALUES ('default') ON CONFLICT (id) DO NOTHING;

-- Existing columns keep their order and types; only new columns are appended so
-- CREATE OR REPLACE stays valid. `priority_rank` sorts primary (1) before backup (2).
CREATE OR REPLACE VIEW llm_bound AS
 SELECT b.team_id, m.public_model_id AS model_id, m.upstream_model_id, m.display_name, m.supports_thinking,
    m.context_window, m.max_output_tokens, m.group_key, m.cost_version, m.billing_version, m.currency,
    m.cost_rates::bigint[] AS cost_rates, m.billing_rates::bigint[] AS billing_rates,
    r.id AS upstream_id, e.vendor, e.base_url, e.id AS endpoint_id, c.id AS credential_id,
    b.enabled AND m.enabled AND r.enabled AND e.enabled AND c.enabled AND g.enabled AS active,
    row_number() OVER (PARTITION BY b.team_id, m.public_model_id ORDER BY
        coalesce(g.is_exclusive_override, false) DESC,
        (g.enabled IS TRUE AND b.enabled AND m.enabled AND r.enabled AND e.enabled AND c.enabled) DESC,
        b.priority_rank ASC, r.id, m.id) AS priority,
    b.priority_rank,
    b.hide_reasoning_effort,
    b.allowed_reasoning_efforts,
    b.default_reasoning_effort
 FROM llm_model_bindings b
 JOIN llm_model_registry m ON m.id = b.model
 JOIN llm_routes r ON r.id = b.route_id
 JOIN llm_endpoints e ON e.id = r.endpoint_id
 JOIN llm_credentials c ON c.id = r.credential_id
 LEFT JOIN llm_team_route_grants g ON g.team_id = b.team_id AND g.route_id = r.id;

CREATE OR REPLACE VIEW llm_effective AS
 SELECT team_id, model_id, upstream_id, display_name, vendor, 'anthropic'::text AS protocol, base_url,
    context_window, max_output_tokens, false AS supports_vision, supports_thinking, false AS is_default,
    0::smallint AS sort_order, billing_rates[1] AS price_input_per_1m_micro,
    billing_rates[2] AS price_cache_read_per_1m_micro,
    billing_rates[3] AS price_cache_write_per_1m_micro,
    billing_rates[4] AS price_output_per_1m_micro, true AS enabled,
    upstream_model_id, group_key, cost_version, billing_version, currency, cost_rates, billing_rates,
    endpoint_id, credential_id,
    priority_rank, hide_reasoning_effort, allowed_reasoning_efforts, default_reasoning_effort
 FROM llm_bound WHERE priority = 1 AND active
 UNION ALL
 SELECT m.team_id, m.model_id, u.id, m.display_name, u.vendor, u.protocol, u.base_url, m.context_window,
    m.max_output_tokens, m.supports_vision, m.supports_thinking, m.is_default, m.sort_order,
    m.price_input_per_1m_micro, m.price_cache_read_per_1m_micro, m.price_cache_write_per_1m_micro,
    m.price_output_per_1m_micro, true,
    m.model_id, 'domestic_default', 0, 0, 'CNY', p.rates, p.rates, NULL, NULL,
    0::integer, NULL::boolean, NULL::text[], NULL::text
 FROM team_llm_models m
 JOIN team_llm_upstreams u ON u.id = m.upstream_id AND u.team_id = m.team_id AND u.vendor = m.vendor
 CROSS JOIN LATERAL (SELECT ARRAY[m.price_input_per_1m_micro, m.price_cache_read_per_1m_micro,
    m.price_cache_write_per_1m_micro, m.price_output_per_1m_micro] AS rates) p
 WHERE m.enabled AND u.enabled AND u.vendor <> 'zenmux'
 AND NOT EXISTS (SELECT 1 FROM llm_bound b WHERE b.team_id = m.team_id AND b.model_id = m.model_id);
