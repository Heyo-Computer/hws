-- Enrollment reserves the ordinary regional lifecycle owner before preparing
-- remote routes. Its one-time boot attestation may fill only the fleet fields,
-- at the preparation boundary, before any policy publication exists.
CREATE OR REPLACE FUNCTION record_regional_rollout_progress() RETURNS TRIGGER AS $$
DECLARE
    current_step TEXT;
    previous_step TEXT;
    binding_fleet BOOLEAN := FALSE;
BEGIN
    current_step := NEW.region_index || ':' || NEW.phase || ':' || NEW.slot_index;
    IF TG_OP = 'UPDATE' THEN
        binding_fleet := CASE WHEN OLD.plan->>'version' = '2'
            AND OLD.baseline_state ? 'enrollment'
            AND OLD.phase = 'prepare_routes' AND NEW.phase = 'publish_policy'
            THEN
            OLD.status = 'running' AND NEW.status = 'running'
            AND OLD.region_index = 0 AND NEW.region_index = 0 AND OLD.slot_index = 0 AND NEW.slot_index = 0
            AND OLD.observer_topology = '[]' AND NOT (OLD.baseline_state ? 'regionalFleet')
            AND NEW.baseline_state - 'regionalFleet' = OLD.baseline_state
            AND jsonb_typeof(NEW.baseline_state->'regionalFleet') = 'array'
            AND jsonb_array_length(NEW.baseline_state->'regionalFleet') > 0
            AND NEW.observer_topology::jsonb = (SELECT jsonb_agg(g->'participant') FROM jsonb_array_elements(NEW.baseline_state->'regionalFleet') g)
            AND NOT EXISTS (SELECT 1 FROM regional_policy_proposals WHERE operation_id=OLD.operation_id)
            ELSE FALSE END;
        IF ROW(NEW.operation_id,NEW.service_id,NEW.request_hash,NEW.deployment_request,
            NEW.target_revision,NEW.regions,NEW.slots,NEW.plan,NEW.minimum_serving_replicas,NEW.bake_seconds,NEW.drain_timeout_seconds)
            IS DISTINCT FROM
            ROW(OLD.operation_id,OLD.service_id,OLD.request_hash,OLD.deployment_request,
            OLD.target_revision,OLD.regions,OLD.slots,OLD.plan,OLD.minimum_serving_replicas,OLD.bake_seconds,OLD.drain_timeout_seconds)
            OR (ROW(NEW.observer_topology,NEW.baseline_state) IS DISTINCT FROM ROW(OLD.observer_topology,OLD.baseline_state)
                AND binding_fleet IS NOT TRUE)
        THEN
            RAISE EXCEPTION 'An admitted regional rollout plan cannot be rewritten';
        END IF;
        IF ROW(NEW.phase,NEW.region_index,NEW.slot_index,NEW.status,NEW.discovery_version,NEW.deadline_at,NEW.error_message)
            IS NOT DISTINCT FROM
            ROW(OLD.phase,OLD.region_index,OLD.slot_index,OLD.status,OLD.discovery_version,OLD.deadline_at,OLD.error_message)
        THEN
            RETURN NEW;
        END IF;
        previous_step := OLD.region_index || ':' || OLD.phase || ':' || OLD.slot_index;
        IF previous_step <> current_step THEN
            IF NEW.phase NOT LIKE 'rollback_%' AND NEW.phase <> 'rolled_back' AND NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements(NEW.plan->'steps') item
                WHERE item->>'id' = current_step AND item->>'dependsOn' = previous_step
            ) THEN
                RAISE EXCEPTION 'Forward transition skips a persisted plan dependency';
            END IF;
            UPDATE regional_rollout_items SET
                status = CASE WHEN NEW.phase = 'rollback_restore' AND OLD.phase NOT LIKE 'rollback_%'
                    THEN 'interrupted' ELSE 'completed' END,
                completed_at = NOW()
            WHERE operation_id = NEW.operation_id AND step_id = previous_step;
        END IF;
    ELSE
        INSERT INTO regional_rollout_items(operation_id,step_id,status)
            SELECT NEW.operation_id,item->>'id','pending'
            FROM jsonb_array_elements((NEW.plan->'steps') || (NEW.plan->'rollbackSteps')) item;
    END IF;
    UPDATE regional_rollout_items SET
        status = CASE WHEN NEW.status IN ('passed','rolled_back') THEN 'completed' ELSE NEW.status END,
        attempts = attempts + CASE WHEN NEW.status = 'running' AND status <> 'running' THEN 1 ELSE 0 END,
        started_at = COALESCE(started_at,NOW()),
        completed_at = CASE WHEN NEW.status IN ('passed','rolled_back') THEN NOW() ELSE NULL END,
        error_message = NEW.error_message
    WHERE operation_id = NEW.operation_id AND step_id = current_step;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Execution cursor is not in the persisted regional rollout plan';
    END IF;
    INSERT INTO regional_rollout_events(operation_id,step_id,status,discovery_version,deadline_at,error_message)
        VALUES(NEW.operation_id,current_step,NEW.status,NEW.discovery_version,NEW.deadline_at,NEW.error_message);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
