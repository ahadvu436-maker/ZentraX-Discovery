-- Persist all five MVP service outputs and provider coverage evidence per scan.
-- Existing scans already have tenant RLS; these columns inherit the same policy.
ALTER TABLE scans
    ADD COLUMN IF NOT EXISTS dependency_analysis JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS backup_analysis JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS risk_analysis JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS collection_errors JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS limitations JSONB NOT NULL DEFAULT '[]'::jsonb;

COMMENT ON COLUMN scans.dependency_analysis IS
    'Persisted evidence-backed dependency nodes, edges, unresolved references and blast radius.';
COMMENT ON COLUMN scans.backup_analysis IS
    'Persisted backup posture findings and explicit restore/RPO/RTO evidence limitations.';
COMMENT ON COLUMN scans.risk_analysis IS
    'Persisted deterministic risk findings derived from collected scan evidence.';
COMMENT ON COLUMN scans.collection_errors IS
    'Provider collection errors retained so missing inventory is not mistaken for absence.';
COMMENT ON COLUMN scans.limitations IS
    'Provider coverage and assessment limitations attached to this scan.';
