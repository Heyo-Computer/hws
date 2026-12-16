-- Coalesce identical, still-active submissions across controller instances.
-- The fingerprint covers authenticated scope, source and every frozen plan.
-- Completed submissions and explicit reruns remain independent executions.
CREATE TABLE IF NOT EXISTS ci_active_submission (
    fingerprint TEXT PRIMARY KEY,
    first_run_id TEXT NOT NULL REFERENCES ci_run(id) ON DELETE CASCADE,
    run_ids TEXT[] NOT NULL,
    release_run_id TEXT
);
