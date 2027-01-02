-- Context is metadata, never part of RunRequest, a plan, or submission identity.
-- Existing rows and old controllers remain valid; replay reads it from Postgres.
ALTER TABLE ci_run ADD COLUMN IF NOT EXISTS trace_context jsonb NOT NULL DEFAULT '{}';
ALTER TABLE ci_job ADD COLUMN IF NOT EXISTS trace_context jsonb NOT NULL DEFAULT '{}';
