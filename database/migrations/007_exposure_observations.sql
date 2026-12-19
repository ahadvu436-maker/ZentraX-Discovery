-- Durable, tenant-isolated evidence ledger for Internet and Historical Exposure Intelligence.
CREATE TABLE IF NOT EXISTS exposure_observations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  authorization_reference TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp')),
  asset_id TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL,
  exposure_state TEXT NOT NULL CHECK (exposure_state IN ('exposed','not_exposed','unknown')),
  domain TEXT,
  ip TEXT,
  port INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
  evidence_source TEXT NOT NULL,
  evidence_reference TEXT,
  confidence TEXT NOT NULL DEFAULT 'unrated',
  evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  evidence_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, evidence_hash),
  FOREIGN KEY (tenant_id, authorization_reference)
    REFERENCES authorization_records(tenant_id, reference) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_exposure_tenant_asset_observed
  ON exposure_observations(tenant_id, asset_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_exposure_tenant_auth_observed
  ON exposure_observations(tenant_id, authorization_reference, observed_at DESC);
ALTER TABLE exposure_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE exposure_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON exposure_observations;
CREATE POLICY tenant_isolation ON exposure_observations
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
