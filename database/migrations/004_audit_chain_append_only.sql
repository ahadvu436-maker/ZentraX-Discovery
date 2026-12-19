-- Append-only, per-tenant hash-chained audit ledger.
CREATE OR REPLACE FUNCTION reject_audit_event_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;
DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION reject_audit_event_mutation();

-- Runtime role must not mutate historical evidence. INSERT and SELECT are granted
-- explicitly by deployment/CI configuration; no UPDATE/DELETE privileges are given.
CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_id
    ON audit_events (tenant_id, id DESC);
