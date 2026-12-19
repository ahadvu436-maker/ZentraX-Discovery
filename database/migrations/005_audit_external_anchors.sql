-- External immutable audit anchors stored outside the PostgreSQL trust boundary.
CREATE TABLE IF NOT EXISTS audit_external_anchors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    through_event_id BIGINT NOT NULL,
    event_hash TEXT NOT NULL CHECK (event_hash ~ '^[0-9a-f]{64}$'),
    object_bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    object_version_id TEXT NOT NULL,
    object_etag TEXT,
    retention_until TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, through_event_id, event_hash),
    UNIQUE (object_bucket, object_key, object_version_id)
);
CREATE INDEX IF NOT EXISTS idx_audit_external_anchors_tenant_created
    ON audit_external_anchors (tenant_id, created_at DESC);
ALTER TABLE audit_external_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_external_anchors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON audit_external_anchors;
CREATE POLICY tenant_isolation ON audit_external_anchors
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
