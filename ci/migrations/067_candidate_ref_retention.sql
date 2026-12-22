-- Keep abandoned candidate refs for seven days after retirement. Existing
-- obsolete refs start their retention window when this migration first runs.
ALTER TABLE ci_submission_candidate ADD COLUMN IF NOT EXISTS retired_at TIMESTAMPTZ;
ALTER TABLE ci_submission_candidate ADD COLUMN IF NOT EXISTS ref_cleanup_started_at TIMESTAMPTZ;
ALTER TABLE ci_submission_candidate ADD COLUMN IF NOT EXISTS ref_checked_at TIMESTAMPTZ;
ALTER TABLE ci_submission_candidate ADD COLUMN IF NOT EXISTS ref_deleted_at TIMESTAMPTZ;
UPDATE ci_submission_candidate SET retired_at=now() WHERE obsolete AND retired_at IS NULL;
CREATE INDEX IF NOT EXISTS ci_submission_candidate_ref_cleanup
    ON ci_submission_candidate(retired_at) WHERE obsolete AND ref_deleted_at IS NULL;
