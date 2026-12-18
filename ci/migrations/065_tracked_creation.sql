-- Request and ownership must survive a controller disappearing before POST returns.
CREATE TABLE IF NOT EXISTS ci_vm_creation (
    operation_id text PRIMARY KEY,
    job_id text NOT NULL REFERENCES ci_job(id) ON DELETE CASCADE,
    attempt integer NOT NULL,
    executor_boot uuid NOT NULL,
    runner_hd_id text NOT NULL,
    request jsonb NOT NULL,
    fingerprint text NOT NULL,
    workflow_id text NOT NULL,
    phase text NOT NULL DEFAULT 'pending' CHECK (phase IN ('pending','attached','executing','cleanup')),
    created_at timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error text,
    UNIQUE(job_id, attempt)
);
CREATE INDEX IF NOT EXISTS ci_vm_creation_pending ON ci_vm_creation(next_attempt_at) WHERE phase IN ('pending','attached');
