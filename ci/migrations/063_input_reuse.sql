-- `reuse: inputs`: a job whose inputs match an earlier successful job takes
-- that job's result instead of running (see src/reuse.rs).
--
-- input_key is computed by the orchestrator from the submitted source when an
-- opted-in job is scheduled, whether it then runs or is reused; a job that ran
-- and succeeded is what a later job can reuse. reused_from names that job.
-- Distinct from carried_from (a re-run copying its own earlier run's results),
-- which release gates refuse: a reuse is admitted only after the gate re-checks
-- that the two keys match and the source job is fresh, complete evidence.
ALTER TABLE ci_job ADD COLUMN IF NOT EXISTS input_key TEXT;
ALTER TABLE ci_job ADD COLUMN IF NOT EXISTS reused_from TEXT;
CREATE INDEX IF NOT EXISTS ci_job_input_key_idx ON ci_job (input_key)
    WHERE input_key IS NOT NULL AND reused_from IS NULL AND carried_from IS NULL AND status = 'success';

-- The digest of a run's source under one set of path globs. Computing it
-- fetches the base commit, so it is done once per run and workflow.
CREATE TABLE IF NOT EXISTS ci_run_inputs (
    run_id       TEXT NOT NULL REFERENCES ci_run(id) ON DELETE CASCADE,
    paths_sha256 TEXT NOT NULL,
    digest       TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, paths_sha256)
);
