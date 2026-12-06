-- Successful probes are evidence only for this exact persisted promotion step.
CREATE TABLE IF NOT EXISTS ci_release_verification (
    step_id TEXT PRIMARY KEY REFERENCES ci_step(id),
    run_id TEXT NOT NULL REFERENCES ci_run(id),
    revision TEXT NOT NULL,
    suite JSONB NOT NULL,
    results JSONB NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
