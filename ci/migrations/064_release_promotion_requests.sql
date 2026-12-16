-- A promotion asked for by revision whose service had no retained candidate
-- at that revision yet. Admission builds it; reconciliation admits the
-- ordinary promotion once the build is ready, or records why it never will.
-- (environment, service, request_id) is the client's idempotency key, the
-- same scope a bundle promotion uses.
CREATE TABLE IF NOT EXISTS ci_release_promotion_request (
    environment TEXT NOT NULL,
    service TEXT NOT NULL,
    request_id TEXT NOT NULL,
    revision TEXT NOT NULL,
    build_id TEXT NOT NULL REFERENCES ci_release_build(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'building'
        CHECK (status IN ('building', 'admitted', 'failed')),
    run_id TEXT,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (environment, service, request_id)
);

CREATE INDEX IF NOT EXISTS ci_release_promotion_request_building_idx
    ON ci_release_promotion_request(created_at) WHERE status = 'building';
