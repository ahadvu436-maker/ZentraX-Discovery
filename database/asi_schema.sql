-- ZX-ASI tenant-scoped persistence proposal. Apply through migration process only.
-- Set SET LOCAL app.tenant_id inside every authenticated tenant transaction.
CREATE TABLE IF NOT EXISTS asi_memory_records (
 id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, memory_key TEXT NOT NULL,
 memory_value JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE (tenant_id, memory_key)
);
ALTER TABLE asi_memory_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_memory_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_memory_tenant_policy ON asi_memory_records;
CREATE POLICY asi_memory_tenant_policy ON asi_memory_records
 USING (tenant_id = current_setting('app.tenant_id', true))
 WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE TABLE IF NOT EXISTS asi_audit_events (
 id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, event_type TEXT NOT NULL,
 actor TEXT NOT NULL, detail JSONB NOT NULL DEFAULT '{}'::jsonb,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE asi_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_audit_tenant_policy ON asi_audit_events;
CREATE POLICY asi_audit_tenant_policy ON asi_audit_events
 USING (tenant_id = current_setting('app.tenant_id', true))
 WITH CHECK (tenant_id = current_setting('app.tenant_id', true));