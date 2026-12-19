-- Enable tenant RLS on memberships and make audit rows append-only.
-- Existing users are global OIDC identities; membership rows are tenant-owned.
ALTER TABLE tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_membership_isolation ON tenant_memberships;
CREATE POLICY tenant_membership_isolation ON tenant_memberships
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE audit_events
  ADD CONSTRAINT audit_event_hash_format
  CHECK (event_hash ~ '^[0-9a-f]{64}$');
ALTER TABLE audit_events
  ADD CONSTRAINT audit_previous_hash_format
  CHECK (previous_hash IS NULL OR previous_hash ~ '^[0-9a-f]{64}$');

CREATE OR REPLACE FUNCTION reject_audit_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events are append-only';
END;
$$;

DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation();

CREATE INDEX IF NOT EXISTS idx_membership_user_tenant
  ON tenant_memberships(user_id, tenant_id);
