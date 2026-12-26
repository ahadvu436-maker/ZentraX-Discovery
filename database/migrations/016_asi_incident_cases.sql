-- Durable, tenant-isolated ZX-ASI incident correlation cases.
CREATE TABLE IF NOT EXISTS asi_incident_cases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    fingerprint CHAR(64) NOT NULL CHECK (length(fingerprint) = 64),
    scope_id TEXT NOT NULL CHECK (length(scope_id) BETWEEN 1 AND 500),
    severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open','investigating','resolved','false_positive')),
    signal_count INTEGER NOT NULL CHECK (signal_count BETWEEN 1 AND 5000),
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    report JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, fingerprint),
    CHECK (last_seen_at >= first_seen_at)
);

CREATE INDEX IF NOT EXISTS idx_asi_incident_cases_tenant_recent
    ON asi_incident_cases (tenant_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_asi_incident_cases_tenant_status
    ON asi_incident_cases (tenant_id, status, severity);

ALTER TABLE asi_incident_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_incident_cases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_incident_cases_tenant_policy ON asi_incident_cases;
CREATE POLICY asi_incident_cases_tenant_policy ON asi_incident_cases
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT SELECT, INSERT, UPDATE ON asi_incident_cases TO zentrax_app;
    END IF;
END $$;
