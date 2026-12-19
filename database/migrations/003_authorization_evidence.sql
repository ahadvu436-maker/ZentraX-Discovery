-- Add immutable provenance metadata for the trusted authorization onboarding workflow.
ALTER TABLE authorization_records
  ADD COLUMN IF NOT EXISTS approval_evidence JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE authorization_records
  ADD COLUMN IF NOT EXISTS recorded_by TEXT NOT NULL DEFAULT 'legacy-migration';
