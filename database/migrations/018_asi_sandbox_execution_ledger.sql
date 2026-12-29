-- Durable, tenant-scoped ledger for sandbox-only response drills.
-- A lease expiry is NOT permission to replay an action: it becomes
-- needs_reconciliation because the remote side effect may have happened.
CREATE TABLE IF NOT EXISTS asi_sandbox_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    approval_id UUID NOT NULL REFERENCES asi_response_approvals(id) ON DELETE RESTRICT,
    incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 128),
    action_digest CHAR(64) NOT NULL CHECK (action_digest ~ '^[0-9a-f]{64}$'),
    idempotency_key_hash CHAR(64) NOT NULL CHECK (idempotency_key_hash ~ '^[0-9a-f]{64}$'),
    environment_id TEXT NOT NULL CHECK (length(environment_id) BETWEEN 1 AND 128),
    grant_reference_hash CHAR(64) NOT NULL CHECK (grant_reference_hash ~ '^[0-9a-f]{64}$'),
    requested_by TEXT NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 200),
    approved_by TEXT NOT NULL CHECK (length(approved_by) BETWEEN 1 AND 200),
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','running','succeeded','failed','rolled_back','rollback_failed','needs_reconciliation')),
    worker_id TEXT,
    lease_expires_at TIMESTAMPTZ,
    result JSONB,
    error_code TEXT CHECK (error_code IS NULL OR length(error_code) <= 100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (requested_by <> approved_by),
    CHECK (
        (status = 'queued' AND worker_id IS NULL AND lease_expires_at IS NULL AND completed_at IS NULL)
        OR (status = 'running' AND worker_id IS NOT NULL AND lease_expires_at IS NOT NULL AND completed_at IS NULL)
        OR (status IN ('succeeded','failed','rolled_back','rollback_failed','needs_reconciliation')
            AND completed_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_asi_sandbox_execution_idempotency
    ON asi_sandbox_executions (tenant_id, idempotency_key_hash);
CREATE INDEX IF NOT EXISTS idx_asi_sandbox_execution_queue
    ON asi_sandbox_executions (status, created_at)
    WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS idx_asi_sandbox_execution_tenant_recent
    ON asi_sandbox_executions (tenant_id, created_at DESC);

ALTER TABLE asi_sandbox_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_sandbox_executions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_sandbox_executions_tenant_policy ON asi_sandbox_executions;
CREATE POLICY asi_sandbox_executions_tenant_policy ON asi_sandbox_executions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT SELECT, INSERT, UPDATE ON asi_sandbox_executions TO zentrax_app;
    END IF;
END $$;
