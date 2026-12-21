-- PostgreSQL runtime storage for the read-only demo API.
-- FORCE RLS makes tenant context mandatory even for the application role.
CREATE TABLE IF NOT EXISTS demo_scans (
 id TEXT PRIMARY KEY, tenant_id UUID NOT NULL, status TEXT NOT NULL,
 scope_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS demo_assets (
 id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, tenant_id UUID NOT NULL,
 name TEXT NOT NULL, asset_type TEXT NOT NULL, provider TEXT NOT NULL,
 region TEXT, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS demo_dependencies (
 id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, tenant_id UUID NOT NULL,
 source_asset_id TEXT NOT NULL, target_asset_id TEXT NOT NULL, relationship TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS demo_findings (
 id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, tenant_id UUID NOT NULL,
 severity TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
 evidence_json TEXT NOT NULL, recommendation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS demo_audit_events (
 id TEXT PRIMARY KEY, tenant_id UUID NOT NULL, action TEXT NOT NULL,
 resource_id TEXT, created_at TEXT NOT NULL, details_json TEXT NOT NULL
);

DO $$
DECLARE t TEXT;
BEGIN
 FOREACH t IN ARRAY ARRAY['demo_scans','demo_assets','demo_dependencies','demo_findings','demo_audit_events'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_tenant_policy', t);
  EXECUTE format(
   'CREATE POLICY %I ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)',
   t || '_tenant_policy', t
  );
 END LOOP;
END $$;

REVOKE ALL ON demo_scans, demo_assets, demo_dependencies, demo_findings, demo_audit_events FROM PUBLIC;
DO $$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
  GRANT SELECT, INSERT ON demo_scans, demo_assets, demo_dependencies, demo_findings, demo_audit_events TO zentrax_app;
 END IF;
END $$;
