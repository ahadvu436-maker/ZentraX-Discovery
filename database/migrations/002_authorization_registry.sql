-- Tenant-scoped registry of independently approved customer scan authorizations.
-- This records approval evidence; it does not itself prove the underlying document is genuine.
CREATE TABLE IF NOT EXISTS authorization_records (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  reference TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp')),
  scope JSONB NOT NULL CHECK (jsonb_typeof(scope) = 'array' AND jsonb_array_length(scope) > 0),
  status TEXT NOT NULL CHECK (status IN ('approved','revoked','expired')),
  approved_by TEXT NOT NULL,
  valid_from TIMESTAMPTZ NOT NULL,
  valid_until TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, reference),
  CHECK (valid_until > valid_from),
  CHECK ((status <> 'revoked') OR revoked_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_authorization_tenant_status
  ON authorization_records(tenant_id, status, valid_until);
ALTER TABLE authorization_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE authorization_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON authorization_records;
CREATE POLICY tenant_isolation ON authorization_records
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
