//! Explicit retirement of the VM a bound physical standby replaced: the
//! bootstrap logical replica, or, for a successor standby, the old source VM
//! that a handoff grant or a recorded forced promotion replaced. Not a writer
//! decommission or a generic override of physical ownership protections.
use std::{collections::HashMap, sync::Arc};

use anyhow::{Context, Result, bail};
use heyo_sdk::{HeyoClient, HeyoError, RequestOptions, Sandbox};

use super::{PhysicalPhase, PhysicalSourceStore, Role, peer::PeerClient, physical_store::PreviousRetirement, wire};
use crate::{registry::SchemaRegistry, vm};

pub async fn retire_previous(
    reg: &Arc<SchemaRegistry>,
    database: &str,
    req: wire::RetirePreviousRequest,
) -> Result<wire::PhysicalRecordJson> {
    let _operation = reg.replication_operation(database).await?;
    let source = reg
        .physical_sources()
        .get(database)
        .context("no physical source")?;
    if source.generation != req.generation
        || source.fence.is_some()
        || source.handoff.is_some()
        || source.handoff_candidate.is_some()
        || reg.bound_vm_id(database).as_deref() != Some(source.source_vm_id.as_str())
    {
        bail!("retirement requires the exact unfenced current writer");
    }
    // Only a bootstrap writer still owns the logical slot of the replica it
    // replaced; a successor's previous VM was a physical source.
    let logical = if source.predecessor.is_none() {
        let logical = reg
            .replication()
            .get(database)
            .context("missing logical slot ownership")?;
        if logical.role != Role::Primary || logical.peer != source.peer || logical.slot == source.slot {
            bail!("logical slot ownership does not match the physical source");
        }
        Some(logical)
    } else {
        None
    };
    let cfg = reg.replication_cfg().context("replication disabled")?;
    let peer = reg
        .peers()
        .get(&source.peer)
        .context("source peer missing")?;
    let client = PeerClient::new(peer, cfg.peer_timeout)?;
    let info = client.node_info().await?;
    if info.node != source.peer || !info.physical_standby_writer_routing {
        bail!("peer does not support writer-preserving retirement");
    }
    let (_guard, db) = reg.db_client(database).await?;
    let row = db.query_one("SELECT NOT pg_is_in_recovery(), (pg_control_system()).system_identifier::text, current_setting('server_version_num')::int / 10000, pg_current_wal_flush_lsn()::text", &[]).await?;
    if !row.get::<_, bool>(0)
        || row.get::<_, String>(1) != source.system_identifier
        || row.get::<_, i32>(2) as u32 != source.pg_major
    {
        bail!("writer runtime identity changed");
    }
    let request = wire::RetirePreviousPeerRequest {
        previous_vm_id: req.previous_vm_id.clone(),
        standby: wire::PhysicalStandbyBindRequest {
            database: database.into(),
            generation: req.generation.clone(),
            candidate_id: req.candidate_id.clone(),
            source_node: cfg.node_name.clone(),
            source_vm_id: source.source_vm_id.clone(),
            system_identifier: source.system_identifier.clone(),
            pg_major: source.pg_major,
            source_lsn: row.get(3),
        },
    };
    let result = client.retire_previous(&request).await?;
    if result.generation != req.generation
        || result.candidate_id.as_deref() != Some(req.candidate_id.as_str())
        || !result
            .previous_retirement
            .as_ref()
            .is_some_and(|r| r.vm_id == req.previous_vm_id && r.deleted)
    {
        bail!("peer did not confirm the exact previous replica retirement");
    }
    let Some(logical) = logical else {
        return Ok(result);
    };
    // The physical stream shares the replication login. Never use logical
    // detach here: that would drop its role and break the retained standby.
    if let Some(slot) = db
        .query_opt(
            "SELECT slot_type, database, active FROM pg_replication_slots WHERE slot_name=$1",
            &[&logical.slot],
        )
        .await?
    {
        if slot.get::<_, String>(0) != "logical"
            || slot.get::<_, Option<String>>(1).as_deref() != Some(database)
            || slot.get::<_, bool>(2)
        {
            bail!(
                "previous replica deleted; logical slot is not inactive and exclusively owned, retry cleanup later"
            );
        }
        db.query_one("SELECT pg_drop_replication_slot($1)", &[&logical.slot])
            .await?;
    }
    Ok(result)
}

pub async fn accept_retirement(
    reg: &Arc<SchemaRegistry>,
    req: wire::RetirePreviousPeerRequest,
) -> Result<wire::PhysicalRecordJson> {
    let s = &req.standby;
    let _operation = reg.replication_operation(&s.database).await?;
    let rec = reg
        .physical()
        .get(&s.database)
        .context("no retained physical replica")?;
    if rec.phase != PhysicalPhase::Standby
        || rec.generation != s.generation
        || rec.candidate_id.as_deref() != Some(s.candidate_id.as_str())
        || rec.previous_vm_id.as_deref() != Some(req.previous_vm_id.as_str())
        || rec.source_node != s.source_node
        || rec.source_vm_id != s.source_vm_id
        || rec.system_identifier != s.system_identifier
        || rec.pg_major != s.pg_major
        || reg.bound_vm_id(&s.database).as_deref() != Some(s.candidate_id.as_str())
    {
        bail!("retirement does not identify the exact replaced previous VM");
    }
    // A bootstrap standby replaced a logical replica: a different cluster
    // that nothing physical may own. A successor standby replaced this host's
    // old source of the same cluster, which may retire only once a grant or a
    // recorded forced promotion proves this standby's writer replaced it.
    let successor = rec.predecessor.is_some();
    if successor {
        successor_previous_replaced(reg.physical_sources(), s, &req.previous_vm_id)?;
    } else if reg.physical_sources().owns_vm(&req.previous_vm_id)
        || reg.physical().is_candidate_vm(&req.previous_vm_id)
    {
        bail!("retirement target still has physical source/candidate ownership");
    }
    if reg
        .store_records()
        .iter()
        .any(|(_, r)| r.sandbox_id == req.previous_vm_id)
    {
        bail!("retirement target still has serving ownership");
    }
    if rec.previous_retirement.as_ref().is_some_and(|r| r.deleted) {
        return Ok((&rec).into());
    }
    let disk = reg
        .cfg()
        .run_dir
        .as_ref()
        .context("PG_VM_POOL_RUN_DIR is required to verify disk reclamation")?
        .join(&req.previous_vm_id);
    let peer = reg
        .peers()
        .get(&s.source_node)
        .context("source peer missing")?;
    let info = PeerClient::new(
        peer,
        reg.replication_cfg()
            .context("replication disabled")?
            .peer_timeout,
    )?
    .node_info()
    .await?;
    if info.node != s.source_node || !info.physical_standby_writer_routing {
        bail!("source routing capability changed");
    }
    let candidate =
        vm::connect_physical_candidate(reg.cfg(), &rec.candidate_name, &s.candidate_id).await?;
    let mut env = HashMap::new();
    env.insert("PGFC_SYSTEM_ID".into(), s.system_identifier.clone());
    env.insert("PGFC_SLOT".into(), rec.slot.clone());
    env.insert("PGFC_LSN".into(), s.source_lsn.clone());
    let proof = vm::physical_exec(
        reg.cfg(),
        &candidate,
        VERIFY_RETAINED,
        env,
        "verifying retained replica",
    )
    .await?;
    if proof.exit_code != 0 || proof.stdout.trim() != "t" {
        bail!("retained replica is not streaming and caught up");
    }
    let old = Sandbox::connect(req.previous_vm_id.clone(), vm::local_opts())?;
    // SDK 0.1.5's SandboxInfo discards created_at. Keep the incarnation
    // timestamp by reading the same authenticated endpoint as raw JSON.
    let client = HeyoClient::new(vm::local_opts())?;
    let info = match client
        .request::<serde_json::Value>(
            reqwest::Method::GET,
            &format!("/deployed-sandboxes/{}", req.previous_vm_id),
            None::<&()>,
            RequestOptions::default(),
        )
        .await
    {
        Ok(info) => Some(info),
        Err(HeyoError::NotFound(_)) if rec.previous_retirement.is_some() => None,
        Err(error) => return Err(error.into()),
    };
    let mut retirement = if let Some(info) = info {
        if info.get("id").and_then(|v| v.as_str()) != Some(req.previous_vm_id.as_str()) {
            bail!("daemon returned a different VM identity");
        }
        let created = info
            .get("created_at")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .context("old VM has no incarnation timestamp; refusing deletion")?;
        let identity = vm::physical_exec(reg.cfg(), &old,
            "gosu postgres psql -XAt -v ON_ERROR_STOP=1 -d postgres -c 'SELECT system_identifier FROM pg_control_system()'",
            HashMap::new(), "identifying previous replica").await?;
        let system = identity.stdout.trim();
        if identity.exit_code != 0
            || system.is_empty()
            || !system.bytes().all(|b| b.is_ascii_digit())
            || (system == s.system_identifier) != successor
        {
            bail!(if successor {
                "old VM is not the replaced source of this cluster"
            } else {
                "old VM is not a distinct logical-replica cluster"
            });
        }
        let intent = PreviousRetirement {
            vm_id: req.previous_vm_id.clone(),
            created_at: created.into(),
            system_identifier: system.into(),
            deleted: false,
        };
        reg.physical()
            .record_previous_retirement(&s.database, &s.generation, intent.clone())?;
        let mut env = HashMap::new();
        env.insert("PGFC_DB".into(), s.database.clone());
        let drained = vm::physical_exec(
            reg.cfg(),
            &old,
            DRAIN_PREVIOUS,
            env,
            "draining previous replica",
        )
        .await?;
        if drained.exit_code != 0 || drained.stdout.trim() != "t" {
            bail!("previous replica still has clients or other databases; retry after they finish");
        }
        intent
    } else {
        rec.previous_retirement
            .clone()
            .context("missing retirement intent")?
    };
    vm::kill_and_reclaim(
        reg.cfg(),
        &old,
        &s.database,
        "replaced by verified physical standby",
    )
    .await?;
    match old.get().await {
        Err(HeyoError::NotFound(_)) => {}
        _ => bail!("previous VM deletion is not confirmed; retry the same retirement"),
    }
    if tokio::fs::try_exists(&disk).await? {
        bail!("previous VM removed but its disk remains; retry the same retirement");
    }
    retirement.deleted = true;
    reg.physical()
        .record_previous_retirement(&s.database, &s.generation, retirement)?;
    crate::inventory::remove_id(&req.previous_vm_id);
    Ok((&reg
        .physical()
        .get(&s.database)
        .context("retirement record disappeared")?)
        .into())
}

/// A successor standby's previous VM must be this host's old source of the
/// same cluster, replaced (by grant or recorded forced promotion) by exactly
/// the writer the standby follows.
fn successor_previous_replaced(
    sources: &PhysicalSourceStore,
    standby: &wire::PhysicalStandbyBindRequest,
    previous: &str,
) -> Result<()> {
    let replaced = sources
        .replaced_source(&standby.database, previous)
        .context("previous VM is not a source another writer provably replaced")?;
    if replaced.replaced_by() != Some((standby.source_node.as_str(), standby.source_vm_id.as_str()))
        || replaced.system_identifier != standby.system_identifier
    {
        bail!("previous source was not replaced by this standby's writer");
    }
    Ok(())
}

const VERIFY_RETAINED: &str = r#"set -eu
gosu postgres psql -XAt -v ON_ERROR_STOP=1 -d postgres -v identity="$PGFC_SYSTEM_ID" -v slot="$PGFC_SLOT" -v lsn="$PGFC_LSN" <<'SQL'
SELECT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
AND (pg_control_system()).system_identifier::text=:'identity'
AND EXISTS(SELECT FROM pg_stat_wal_receiver WHERE status='streaming' AND slot_name=:'slot')
AND COALESCE(pg_last_wal_replay_lsn() >= :'lsn'::pg_lsn,false);
SQL
"#;

const DRAIN_PREVIOUS: &str = r#"set -eu
gosu postgres psql -XqAt -v ON_ERROR_STOP=1 -d postgres -v db="$PGFC_DB" <<'SQL'
SELECT format('ALTER DATABASE %I ALLOW_CONNECTIONS false', :'db') \gexec
SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type='client backend')
AND NOT EXISTS(SELECT FROM pg_locks WHERE locktype='object' AND classid='pg_database'::regclass
    AND objid=(SELECT oid FROM pg_database WHERE datname=:'db') AND granted AND pid IS NOT NULL)
AND NOT EXISTS(SELECT FROM pg_database WHERE NOT datistemplate AND datname NOT IN ('postgres', :'db'))
AND NOT EXISTS(SELECT FROM pg_prepared_xacts);
SQL
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replication::physical_store::{PhysicalFence, PhysicalHandoffGrant, PhysicalSupersession, SUPERSEDED};
    use crate::replication::PhysicalSourceRecord;

    fn store(label: &str, records: Vec<PhysicalSourceRecord>) -> PhysicalSourceStore {
        let p = std::env::temp_dir().join(format!("pgfc-retire-{label}-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::write(&p, serde_json::to_vec(&records).unwrap()).unwrap();
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        let _ = std::fs::remove_file(p);
        store
    }

    fn old_source() -> PhysicalSourceRecord {
        PhysicalSourceRecord { database: "acme".into(), generation: "g1".into(), predecessor: None, source_vm_id: "u5".into(),
            repl: None, fence: None, system_identifier: "123456".into(), pg_major: 16, slot: "physical_acme".into(),
            source_lsn: "0/1".into(), peer: "us4".into(), handoff_candidate: None, handoff_complete: false,
            superseded_by: None, handoff: None, last_error: None }
    }

    fn standby(writer: &str) -> wire::PhysicalStandbyBindRequest {
        wire::PhysicalStandbyBindRequest { database: "acme".into(), generation: "g2".into(), candidate_id: "n5".into(),
            source_node: "us4".into(), source_vm_id: writer.into(), system_identifier: "123456".into(), pg_major: 16,
            source_lsn: "0/2".into() }
    }

    #[test]
    fn a_successor_retires_only_the_source_its_writer_replaced() {
        // Still the writer as far as this host knows: never retirable.
        let live = store("live", vec![old_source()]);
        assert!(successor_previous_replaced(&live, &standby("c4"), "u5").is_err());

        let mut forced = old_source();
        forced.fence = Some(PhysicalFence { phase: SUPERSEDED.into(), barrier_lsn: None });
        forced.superseded_by = Some(PhysicalSupersession { generation: "g1".into(), candidate_id: "c4".into() });
        let superseded = store("forced", vec![forced.clone()]);
        successor_previous_replaced(&superseded, &standby("c4"), "u5").unwrap();
        assert!(successor_previous_replaced(&superseded, &standby("c9"), "u5").is_err(), "another writer");
        assert!(successor_previous_replaced(&superseded, &standby("c4"), "c4").is_err(), "not this host's source");
        let mut other_cluster = standby("c4"); other_cluster.system_identifier = "999".into();
        assert!(successor_previous_replaced(&superseded, &other_cluster, "u5").is_err(), "another cluster");

        // Fenced without naming the promoted candidate: no proof.
        forced.superseded_by = None;
        assert!(successor_previous_replaced(&store("anonymous", vec![forced]), &standby("c4"), "u5").is_err());

        // A planned handoff's grant is the same proof.
        let mut granted = old_source();
        granted.handoff_candidate = Some("c4".into());
        granted.fence = Some(PhysicalFence { phase: "ready".into(), barrier_lsn: Some("0/2".into()) });
        granted.handoff = Some(PhysicalHandoffGrant { candidate_id: "c4".into(), peer: "us4".into(), barrier_lsn: "0/2".into() });
        let granted = store("granted", vec![granted]);
        successor_previous_replaced(&granted, &standby("c4"), "u5").unwrap();
        assert!(successor_previous_replaced(&granted, &standby("c9"), "u5").is_err());
    }
}
