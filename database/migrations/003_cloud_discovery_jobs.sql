-- Durable tenant-scoped queue for customer-authorized cloud discovery.
CREATE TABLE IF NOT EXISTS cloud_discovery_jobs (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    grant_id TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
    scope JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','partial','failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at TIMESTAMPTZ,
    worker_id TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    UNIQUE (tenant_id, scan_id)
);
CREATE INDEX IF NOT EXISTS idx_cloud_jobs_tenant_ready
    ON cloud_discovery_jobs (tenant_id, available_at, created_at)
    WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_cloud_jobs_tenant_scan
    ON cloud_discovery_jobs (tenant_id, scan_id, created_at DESC);
ALTER TABLE cloud_discovery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_discovery_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cloud_discovery_jobs_tenant_policy ON cloud_discovery_jobs;
CREATE POLICY cloud_discovery_jobs_tenant_policy
    ON cloud_discovery_jobs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
