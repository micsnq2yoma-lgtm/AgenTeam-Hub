-- Additive only. Daily live FX cache for gateway admission and settlement.
-- The sealed monthly table `llm_pricing_fx` and its `immutable_fx` trigger are
-- deliberately untouched: historical bills keep using their snapshotted rates.
CREATE TABLE llm_daily_fx (
 fx_date date NOT NULL,
 currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
 cny_micro_per_unit bigint NOT NULL CHECK (cny_micro_per_unit BETWEEN 4000000 AND 12000000),
 source text NOT NULL CHECK (source <> ''),
 fetched_at timestamptz NOT NULL,
 PRIMARY KEY (fx_date, currency)
);
