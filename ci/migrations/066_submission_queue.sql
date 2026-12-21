-- Original requests remain distinct from immutable speculative executions.
CREATE TABLE IF NOT EXISTS ci_submission_lane (
    repository TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    sha TEXT NOT NULL,
    PRIMARY KEY(repository,target_ref)
);

CREATE TABLE IF NOT EXISTS ci_submission_queue (
    id TEXT PRIMARY KEY REFERENCES ci_run(id) ON DELETE CASCADE,
    position BIGSERIAL UNIQUE NOT NULL,
    repository TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    request JSONB NOT NULL,
    policy JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending','success','failure','cancelled')),
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ci_submission_queue_pending ON ci_submission_queue(repository,target_ref,position)
    WHERE status='pending';

CREATE TABLE IF NOT EXISTS ci_submission_candidate (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL REFERENCES ci_submission_queue(id) ON DELETE CASCADE,
    base_sha TEXT NOT NULL,
    sha TEXT,
    release_run_id TEXT UNIQUE REFERENCES ci_run(id),
    error TEXT,
    obsolete BOOLEAN NOT NULL DEFAULT false
);
CREATE UNIQUE INDEX IF NOT EXISTS ci_submission_candidate_active
    ON ci_submission_candidate(request_id,base_sha) WHERE NOT obsolete;
