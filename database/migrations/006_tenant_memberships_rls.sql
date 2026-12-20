-- Enforce tenant isolation on membership records.
-- Memberships already exist in the baseline schema; this migration closes the
-- gap where a runtime role could read membership rows across tenants.
ALTER TABLE tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_memberships FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_memberships_tenant_policy ON tenant_memberships;
CREATE POLICY tenant_memberships_tenant_policy
    ON tenant_memberships
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    );

REVOKE ALL ON TABLE tenant_memberships FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT SELECT ON TABLE tenant_memberships TO zentrax_app;
        -- Permit identity matching without exposing email or display-name fields.
        GRANT SELECT (id, identity_provider, identity_subject)
            ON TABLE users TO zentrax_app;
    END IF;
END
$$;

COMMENT ON TABLE tenant_memberships IS
    'Tenant-scoped user membership and role assignments; access requires app.tenant_id transaction context.';
