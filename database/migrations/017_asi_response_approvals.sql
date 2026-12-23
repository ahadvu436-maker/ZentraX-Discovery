-- Durable approval records for exact-target ZX-ASI response previews.
CREATE TABLE IF NOT EXISTS asi_response_approvals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 128),
    action_digest CHAR(64) NOT NULL CHECK (length(action_digest) = 64),
    requested_by TEXT NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 200),
    approved_by TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected','expired')),
    preview JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    CHECK (expires_at > created_at),
    CHECK (
        (status = 'pending' AND approved_by IS NULL AND decided_at IS NULL)
        OR
        (status IN ('approved','rejected') AND approved_by IS NOT NULL AND decided_at IS NOT NULL)
        OR
        (status = 'expired' AND decided_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_asi_response_approvals_pending_digest
    ON asi_response_approvals (tenant_id, action_digest, requested_by)
    WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_asi_response_approvals_tenant_recent
    ON asi_response_approvals (tenant_id, created_at DESC);

ALTER TABLE asi_response_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_response_approvals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_response_approvals_tenant_policy ON asi_response_approvals;
CREATE POLICY asi_response_approvals_tenant_policy ON asi_response_approvals
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT SELECT, INSERT, UPDATE ON asi_response_approvals TO zentrax_app;
    END IF;
END $$;
