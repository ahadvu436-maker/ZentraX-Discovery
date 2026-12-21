-- Durable, tenant-scoped customer authorization grants.
-- Credentials are represented only by opaque references; never store cloud secrets here.
CREATE TABLE IF NOT EXISTS cloud_authorization_grants (
    grant_id TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    authorization_reference TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
    credential_reference TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    account_id TEXT,
    regions TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    subscription_ids TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    project_ids TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    allowed_actions TEXT[] NOT NULL DEFAULT ARRAY['inventory.read']::TEXT[],
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > approved_at),
    CHECK (cardinality(allowed_actions) > 0)
);

CREATE INDEX IF NOT EXISTS idx_cloud_grants_tenant_expiry
    ON cloud_authorization_grants (tenant_id, expires_at)
    WHERE revoked_at IS NULL;

ALTER TABLE cloud_authorization_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_authorization_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cloud_authorization_grants_tenant_policy
    ON cloud_authorization_grants;
CREATE POLICY cloud_authorization_grants_tenant_policy
    ON cloud_authorization_grants
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
