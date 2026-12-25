-- Additive only. Optional overseas backup route for cross-provider failover
-- between ZenMux and OpenRouter in the global hybrid routing template.
ALTER TABLE llm_hybrid_routing_template
    ADD COLUMN IF NOT EXISTS overseas_backup_route_id UUID REFERENCES llm_routes(id) ON DELETE SET NULL;
