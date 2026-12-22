-- Tenant-isolated, append-only ZX-ASI security telemetry.
CREATE TABLE IF NOT EXISTS asi_security_telemetry_events (
 id BIGSERIAL PRIMARY KEY,
 tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
 source TEXT NOT NULL CHECK (source IN ('identity_provider','cloud_control_plane','backup_service','endpoint_security','platform_worker')),
 provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp','identity','endpoint','platform')),
 source_event_id TEXT NOT NULL CHECK (length(source_event_id) BETWEEN 1 AND 500),
 event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 500),
 observed_at TIMESTAMPTZ NOT NULL,
 received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 evidence_ref TEXT NOT NULL CHECK (length(evidence_ref) BETWEEN 1 AND 500),
 scope_id TEXT NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 500),
 authorization_reference TEXT NOT NULL,
 payload JSONB NOT NULL,
 payload_sha256 CHAR(64) NOT NULL,
 UNIQUE (tenant_id, source, source_event_id)
);
CREATE INDEX IF NOT EXISTS idx_asi_telemetry_tenant_time ON asi_security_telemetry_events (tenant_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_asi_telemetry_tenant_type ON asi_security_telemetry_events (tenant_id, event_type, observed_at DESC);
ALTER TABLE asi_security_telemetry_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_security_telemetry_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_security_telemetry_tenant_policy ON asi_security_telemetry_events;
CREATE POLICY asi_security_telemetry_tenant_policy ON asi_security_telemetry_events
 USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
 WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
DO $$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
  GRANT SELECT, INSERT ON asi_security_telemetry_events TO zentrax_app;
  GRANT USAGE, SELECT ON SEQUENCE asi_security_telemetry_events_id_seq TO zentrax_app;
 END IF;
END $$;
