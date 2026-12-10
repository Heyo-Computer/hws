-- A job whose VM or checkout failed for infrastructure reasons before its first
-- step goes back to pending instead of failing the run: bounded per job by
-- CI_INFRA_RETRIES, counted here. The cleanup intent records why it requeues,
-- so the pending event says so and only a capacity wait backs off the runner.
ALTER TABLE ci_job ADD COLUMN IF NOT EXISTS infra_retries INT NOT NULL DEFAULT 0;
ALTER TABLE ci_vm_cleanup ADD COLUMN IF NOT EXISTS requeue_reason TEXT;
