-- Explicit tenant membership lifecycle state and atomic session revocation.
ALTER TABLE tenant_memberships
    ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;

CREATE OR REPLACE FUNCTION set_tenant_membership_active(
    p_tenant_id UUID,
    p_user_id UUID,
    p_is_active BOOLEAN
) RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    current_role TEXT;
    current_active BOOLEAN;
BEGIN
    IF NULLIF(current_setting('app.tenant_id', true), '') IS DISTINCT FROM p_tenant_id::text THEN
        RAISE EXCEPTION 'tenant context mismatch' USING ERRCODE = '42501';
    END IF;

    -- Serialize membership lifecycle changes for this tenant so concurrent
    -- owner deactivations cannot both observe the same active-owner count.
    PERFORM 1 FROM tenants WHERE id = p_tenant_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant does not exist' USING ERRCODE = '23503';
    END IF;

    SELECT role, is_active INTO current_role, current_active
      FROM tenant_memberships
     WHERE tenant_id = p_tenant_id AND user_id = p_user_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant membership does not exist' USING ERRCODE = 'P0002';
    END IF;

    IF NOT p_is_active AND current_role = 'owner' AND current_active THEN
        IF (SELECT count(*) FROM tenant_memberships
             WHERE tenant_id = p_tenant_id AND role = 'owner' AND is_active = TRUE) <= 1 THEN
            RAISE EXCEPTION 'tenant must retain at least one active owner' USING ERRCODE = '23514';
        END IF;
    END IF;

    UPDATE tenant_memberships
       SET is_active = p_is_active
     WHERE tenant_id = p_tenant_id AND user_id = p_user_id;

    IF NOT p_is_active THEN
        DELETE FROM auth_sessions
         WHERE tenant_id = p_tenant_id AND user_id = p_user_id;
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION set_tenant_membership_active(UUID, UUID, BOOLEAN) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT EXECUTE ON FUNCTION set_tenant_membership_active(UUID, UUID, BOOLEAN) TO zentrax_app;
    END IF;
END
$$;

COMMENT ON COLUMN tenant_memberships.is_active IS
    'Tenant-scoped membership activation state; deactivation revokes all tenant sessions.';
