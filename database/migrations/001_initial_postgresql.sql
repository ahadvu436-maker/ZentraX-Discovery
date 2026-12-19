-- PostgreSQL baseline schema. Apply only after configuring a dedicated database.
-- Every tenant-owned table uses tenant_id and row-level security.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  identity_provider TEXT,
  identity_subject TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(identity_provider, identity_subject)
);
CREATE TABLE IF NOT EXISTS tenant_memberships (
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','analyst','viewer')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id)
);
CREATE TABLE IF NOT EXISTS cloud_connections (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('aws','azure','gcp')),
  external_scope JSONB NOT NULL,
  credential_reference TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, provider, external_scope),
  UNIQUE (tenant_id, id)
);
CREATE TABLE IF NOT EXISTS scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  connection_id UUID,
  status TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','partial','failed','cancelled')),
  authorization_reference TEXT NOT NULL,
  scope JSONB NOT NULL,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, connection_id)
    REFERENCES cloud_connections(tenant_id, id)
);
CREATE TABLE IF NOT EXISTS assets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL,
  provider TEXT NOT NULL,
  external_id TEXT NOT NULL,
  asset_type TEXT NOT NULL,
  name TEXT,
  region TEXT,
  evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, scan_id, provider, external_id),
  UNIQUE (tenant_id, scan_id, id),
  FOREIGN KEY (tenant_id, scan_id)
    REFERENCES scans(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS dependencies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL,
  source_asset_id UUID NOT NULL,
  target_asset_id UUID NOT NULL,
  relation TEXT NOT NULL,
  evidence JSONB NOT NULL,
  UNIQUE (tenant_id, scan_id, source_asset_id, target_asset_id, relation),
  FOREIGN KEY (tenant_id, scan_id)
    REFERENCES scans(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, scan_id, source_asset_id)
    REFERENCES assets(tenant_id, scan_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, scan_id, target_asset_id)
    REFERENCES assets(tenant_id, scan_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id UUID NOT NULL,
  asset_id UUID,
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  code TEXT NOT NULL,
  message TEXT NOT NULL,
  evidence JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, scan_id)
    REFERENCES scans(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, scan_id, asset_id)
    REFERENCES assets(tenant_id, scan_id, id)
);
CREATE TABLE IF NOT EXISTS audit_events (
  id BIGSERIAL PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  authorization_reference TEXT,
  event_data JSONB NOT NULL DEFAULT '{}'::jsonb,
  previous_hash TEXT,
  event_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scans_tenant_created ON scans(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assets_tenant_scan ON assets(tenant_id, scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_tenant_scan_severity ON findings(tenant_id, scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_events(tenant_id, created_at DESC);

-- Application must execute SET LOCAL app.tenant_id = '<uuid>' inside each transaction.
-- Use a non-owner runtime DB role; table owners bypass RLS unless FORCE ROW LEVEL SECURITY is set.
DO $$ DECLARE t TEXT; BEGIN
  FOREACH t IN ARRAY ARRAY['cloud_connections','scans','assets','dependencies','findings','audit_events'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', t);
  END LOOP;
END $$;
