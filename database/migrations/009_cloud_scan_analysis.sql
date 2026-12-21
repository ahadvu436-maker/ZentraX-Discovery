-- Runtime privileges for persisted cloud scan service outputs.
-- Apply with the migration role after creating the restricted zentrax_app role.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT SELECT, INSERT, UPDATE ON scans, assets TO zentrax_app;
        GRANT SELECT, INSERT, UPDATE ON dependencies, findings TO zentrax_app;
    END IF;
END
$$;

COMMENT ON TABLE dependencies IS
    'Tenant-scoped, evidence-backed dependency edges produced from explicit cloud resource references.';
COMMENT ON TABLE findings IS
    'Tenant-scoped deterministic risk and backup findings, each linked to collected evidence.';
