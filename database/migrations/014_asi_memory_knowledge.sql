-- Durable tenant-isolated ZX-ASI memory and knowledge retrieval.
-- Apply through the repository migration runner; never run this ad hoc in production.

CREATE TABLE IF NOT EXISTS asi_memory_records (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    memory_key TEXT NOT NULL CHECK (length(memory_key) BETWEEN 1 AND 256),
    memory_value JSONB NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, memory_key)
);
ALTER TABLE asi_memory_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_memory_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_memory_records_tenant_policy ON asi_memory_records;
CREATE POLICY asi_memory_records_tenant_policy ON asi_memory_records
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

CREATE INDEX IF NOT EXISTS idx_asi_memory_expiry
    ON asi_memory_records (tenant_id, expires_at)
    WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS asi_knowledge_documents (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 500),
    content TEXT NOT NULL CHECK (length(content) BETWEEN 1 AND 50000),
    content_sha256 CHAR(64) NOT NULL,
    search_vector TSVECTOR GENERATED ALWAYS AS (to_tsvector('simple', content)) STORED,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, content_sha256)
);
CREATE INDEX IF NOT EXISTS idx_asi_knowledge_search
    ON asi_knowledge_documents USING GIN (search_vector);
CREATE INDEX IF NOT EXISTS idx_asi_knowledge_tenant_created
    ON asi_knowledge_documents (tenant_id, created_at DESC);
ALTER TABLE asi_knowledge_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE asi_knowledge_documents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS asi_knowledge_documents_tenant_policy ON asi_knowledge_documents;
CREATE POLICY asi_knowledge_documents_tenant_policy ON asi_knowledge_documents
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON asi_memory_records TO zentrax_app;
        GRANT USAGE, SELECT ON SEQUENCE asi_memory_records_id_seq TO zentrax_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON asi_knowledge_documents TO zentrax_app;
    END IF;
END $$;
