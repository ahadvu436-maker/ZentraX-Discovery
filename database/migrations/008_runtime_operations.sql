-- Runtime operations: shared API rate limiting and explicit cloud-job cancellation.
CREATE TABLE IF NOT EXISTS api_rate_limit_windows (
    bucket_key TEXT PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    hits INTEGER NOT NULL CHECK (hits >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_api_rate_limit_updated
    ON api_rate_limit_windows (updated_at);

-- Migration 003 originally omitted cancelled from the job state constraint.
ALTER TABLE cloud_discovery_jobs
    DROP CONSTRAINT IF EXISTS cloud_discovery_jobs_status_check;
ALTER TABLE cloud_discovery_jobs
    ADD CONSTRAINT cloud_discovery_jobs_status_check
    CHECK (status IN ('queued','running','succeeded','partial','failed','cancelled'));

DO $$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zentrax_app') THEN
   GRANT SELECT, INSERT, UPDATE, DELETE ON api_rate_limit_windows TO zentrax_app;
 END IF;
END $$;
