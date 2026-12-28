-- A revision request can be cancelled while its release build is running.
-- Distinct from 'failed': somebody chose this, nothing went wrong.
ALTER TABLE ci_release_promotion_request
    DROP CONSTRAINT IF EXISTS ci_release_promotion_request_status_check;
ALTER TABLE ci_release_promotion_request
    ADD CONSTRAINT ci_release_promotion_request_status_check
    CHECK (status IN ('building', 'admitted', 'failed', 'cancelled'));
