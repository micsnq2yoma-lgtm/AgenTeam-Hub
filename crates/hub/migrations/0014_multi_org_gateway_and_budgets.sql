-- Additive only. Existing team keys retain their original ciphertext and AAD.
CREATE TABLE llm_endpoints (
 id uuid PRIMARY KEY, vendor text NOT NULL, base_url text NOT NULL CHECK(base_url LIKE 'https://%'),
 protocol text NOT NULL DEFAULT 'anthropic_messages' CHECK(protocol='anthropic_messages'),
 region text NOT NULL, compliance text NOT NULL, enabled boolean NOT NULL DEFAULT false
);
CREATE TABLE llm_credentials (
 id uuid PRIMARY KEY, endpoint_id uuid NOT NULL REFERENCES llm_endpoints,
 key_version smallint NOT NULL CHECK(key_version>0), key_nonce bytea NOT NULL CHECK(octet_length(key_nonce)=12),
 encrypted_api_key bytea NOT NULL CHECK(octet_length(encrypted_api_key)>16),
 key_hint text NOT NULL DEFAULT '***' CHECK(key_hint='***' OR key_hint ~ '^sk-[.]{3}.{4}$'),
 enabled boolean NOT NULL DEFAULT false, UNIQUE(endpoint_id,id)
);
CREATE TABLE llm_routes (
 id uuid PRIMARY KEY, endpoint_id uuid NOT NULL, credential_id uuid NOT NULL,
 group_key text NOT NULL CHECK(group_key<>''), enabled boolean NOT NULL DEFAULT false,
 FOREIGN KEY(endpoint_id,credential_id) REFERENCES llm_credentials(endpoint_id,id), UNIQUE(id,group_key)
);
CREATE TABLE llm_team_route_grants (
 team_id uuid REFERENCES teams ON DELETE CASCADE, route_id uuid REFERENCES llm_routes,
 is_exclusive_override boolean NOT NULL DEFAULT false, enabled boolean NOT NULL DEFAULT false,
 PRIMARY KEY(team_id,route_id)
);
-- Prices: input, cache read, cache write, output. Micro-units per million tokens.
CREATE DOMAIN llm_rates AS bigint[] CHECK(array_dims(VALUE) IS NOT DISTINCT FROM '[1:4]'
 AND array_position(VALUE,NULL) IS NULL AND 0 <= ALL(VALUE) AND 1000000000000 >= ALL(VALUE));
CREATE TABLE llm_model_registry (
 id uuid PRIMARY KEY, public_model_id text NOT NULL, upstream_model_id text NOT NULL,
 display_name text NOT NULL, supports_thinking boolean NOT NULL DEFAULT false,
 group_key text NOT NULL, context_window int NOT NULL CHECK(context_window>0),
 max_output_tokens int NOT NULL CHECK(max_output_tokens>0),
 cost_version bigint NOT NULL, billing_version bigint NOT NULL,
 currency text NOT NULL CHECK(currency ~ '^[A-Z]{3}$'), cost_rates llm_rates NOT NULL,
 billing_rates llm_rates NOT NULL, enabled boolean NOT NULL DEFAULT false, UNIQUE(id,group_key)
);
CREATE TABLE llm_model_bindings (
 team_id uuid REFERENCES teams ON DELETE CASCADE, route_id uuid, model uuid, group_key text NOT NULL,
 enabled boolean NOT NULL DEFAULT false, PRIMARY KEY(team_id,route_id,model),
 FOREIGN KEY(route_id,group_key) REFERENCES llm_routes(id,group_key),
 FOREIGN KEY(model,group_key) REFERENCES llm_model_registry(id,group_key)
);
-- Rank before checking availability: a disabled exclusive route must never spill to shared.
CREATE VIEW llm_bound AS
 SELECT b.team_id,m.public_model_id AS model_id,m.upstream_model_id,m.display_name,m.supports_thinking,
 m.context_window,m.max_output_tokens,m.group_key,m.cost_version,m.billing_version,m.currency,
 m.cost_rates::bigint[] AS cost_rates,m.billing_rates::bigint[] AS billing_rates,
 r.id AS upstream_id,e.vendor,e.base_url,e.id AS endpoint_id,c.id AS credential_id,
 b.enabled AND m.enabled AND r.enabled AND e.enabled AND c.enabled AND g.enabled AS active,
 row_number() OVER(PARTITION BY b.team_id,m.public_model_id ORDER BY
 coalesce(g.is_exclusive_override,false) DESC, (g.enabled IS TRUE AND b.enabled AND m.enabled AND r.enabled AND e.enabled AND c.enabled) DESC,r.id,m.id) AS priority
 FROM llm_model_bindings b JOIN llm_model_registry m ON m.id=b.model
 JOIN llm_routes r ON r.id=b.route_id JOIN llm_endpoints e ON e.id=r.endpoint_id
 JOIN llm_credentials c ON c.id=r.credential_id
 LEFT JOIN llm_team_route_grants g ON g.team_id=b.team_id AND g.route_id=r.id;
CREATE VIEW llm_effective AS
 SELECT team_id,model_id,upstream_id,display_name,vendor,'anthropic'::text AS protocol,base_url,
 context_window,max_output_tokens,false AS supports_vision,supports_thinking,false AS is_default,
 0::smallint AS sort_order,billing_rates[1] AS price_input_per_1m_micro,billing_rates[2] AS price_cache_read_per_1m_micro,
 billing_rates[3] AS price_cache_write_per_1m_micro,billing_rates[4] AS price_output_per_1m_micro,true AS enabled,
 upstream_model_id,group_key,cost_version,billing_version,currency,cost_rates,billing_rates,endpoint_id,credential_id
 FROM llm_bound WHERE priority=1 AND active
 UNION ALL
 SELECT m.team_id,m.model_id,u.id,m.display_name,u.vendor,u.protocol,u.base_url,m.context_window,m.max_output_tokens,
 m.supports_vision,m.supports_thinking,m.is_default,m.sort_order,m.price_input_per_1m_micro,
 m.price_cache_read_per_1m_micro,m.price_cache_write_per_1m_micro,m.price_output_per_1m_micro,true,
 m.model_id,'domestic_default',0,0,'CNY',p.rates,p.rates,NULL,NULL
 FROM team_llm_models m JOIN team_llm_upstreams u ON u.id=m.upstream_id AND u.team_id=m.team_id AND u.vendor=m.vendor
 CROSS JOIN LATERAL (SELECT ARRAY[m.price_input_per_1m_micro,m.price_cache_read_per_1m_micro,m.price_cache_write_per_1m_micro,m.price_output_per_1m_micro] AS rates) p
 WHERE m.enabled AND u.enabled AND u.vendor<>'zenmux'
 AND NOT EXISTS(SELECT 1 FROM llm_bound b WHERE b.team_id=m.team_id AND b.model_id=m.model_id);
CREATE TABLE llm_pricing_fx (
 month_start date CHECK(extract(day FROM month_start)=1),currency text,
 cny_micro_per_unit bigint NOT NULL CHECK(cny_micro_per_unit BETWEEN 1 AND 1000000000),
 PRIMARY KEY(month_start,currency)
);
CREATE FUNCTION llm_fixed_fx() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'monthly exchange rate already sealed'; END $$;
CREATE TRIGGER immutable_fx BEFORE UPDATE OR DELETE ON llm_pricing_fx FOR EACH ROW EXECUTE FUNCTION llm_fixed_fx();
CREATE TABLE llm_budget_rules (
 team_id uuid REFERENCES teams ON DELETE CASCADE, scope text CHECK(scope IN ('org','group','model','member')),
 subject text NOT NULL, period text CHECK(period IN ('day','month')), cap_micro bigint NOT NULL CHECK(cap_micro>=0),
 PRIMARY KEY(team_id,scope,subject,period), CHECK((scope='org')=(subject=''))
);
CREATE TABLE llm_intents (
 id uuid PRIMARY KEY, team_id uuid NOT NULL REFERENCES teams ON DELETE CASCADE, user_id uuid NOT NULL,
 usage_day date NOT NULL, model_id text NOT NULL, group_key text NOT NULL, route_id uuid NOT NULL,
 cost_version bigint NOT NULL,billing_version bigint NOT NULL,currency text NOT NULL,
 cost_rates llm_rates NOT NULL,billing_rates llm_rates NOT NULL,fx bigint NOT NULL,
 reserved_micro bigint NOT NULL CHECK(reserved_micro>=0), max_tokens int NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), status text NOT NULL DEFAULT 'open'
 CHECK(status IN ('open','pending_reconcile','settled')), billing_micro bigint,
 cost_original_micro bigint,cost_cny_micro bigint
);
CREATE INDEX llm_intents_budget ON llm_intents(team_id,usage_day,group_key);
ALTER TABLE llm_usage_events ADD COLUMN intent_id uuid UNIQUE, ADD COLUMN usage_day date,
 ADD COLUMN cost_original_micro bigint, ADD COLUMN cost_currency text, ADD COLUMN procurement_micro_cny bigint;
-- Existing cost_micro_cny remains the customer billing ledger. Separate currency totals.
CREATE TABLE llm_procurement_daily (
 team_id uuid,user_id uuid,usage_day date,model_id text,currency text,
 original_micro bigint NOT NULL,cny_micro bigint NOT NULL,billing_micro bigint NOT NULL,
 PRIMARY KEY(team_id,user_id,usage_day,model_id,currency)
);
