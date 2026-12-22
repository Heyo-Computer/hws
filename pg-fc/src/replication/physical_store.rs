//! Durable ownership records for physical-streaming replacement candidates.
//!
//! This is deliberately separate from the logical replication store. A row is
//! never deleted or made non-owning by an error: every recorded operation
//! reserves its database and, permanently, every VM ID it names. Database
//! maintenance retires the VMs themselves; these records stay as history.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JournalFile<T> {
    version: u32,
    current: Vec<T>,
    history: Vec<T>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JournalDisk<T> {
    Journal(JournalFile<T>),
    Legacy(Vec<T>),
}

#[derive(Clone)]
struct Journal<T> {
    current: HashMap<String, T>,
    history: Vec<T>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalPhase {
    Intent,
    Creating,
    Candidate,
    Seeding,
    Verified,
    StandbyBinding,
    Standby,
    Prepared,
    Promoting,
    Promoted,
    Binding,
    Activated,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalHandoffGrant {
    pub candidate_id: String,
    pub peer: String,
    pub barrier_lsn: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalFence {
    pub phase: String,
    pub barrier_lsn: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousRetirement {
    pub vm_id: String,
    pub created_at: String,
    pub system_identifier: String,
    pub deleted: bool,
}

/// Operator-forced promotion evidence. The source granted nothing: the barrier
/// is the standby's own replay position, so unstreamed source WAL is lost.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForcedPromotion {
    pub at_unix: u64,
    pub replay_lsn: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalRecord {
    pub database: String,
    pub generation: String,
    /// The generation whose activation made this operation's source current.
    /// `None` is reserved for the initial logical/bootstrap operation.
    #[serde(default)]
    pub predecessor: Option<String>,
    pub candidate_name: String,
    #[serde(default)]
    pub repl: Option<super::wire::Login>,
    pub candidate_id: Option<String>,
    pub previous_vm_id: Option<String>,
    pub source_node: String,
    pub source_vm_id: String,
    pub system_identifier: String,
    pub pg_major: u32,
    pub slot: String,
    pub phase: PhysicalPhase,
    #[serde(default)]
    pub handoff_barrier: Option<String>,
    #[serde(default)]
    pub standby_lsn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_retirement: Option<PreviousRetirement>,
    /// Present only when promoted without a source grant. Older binaries
    /// cannot read a journal containing it; rollback must retain support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forced: Option<ForcedPromotion>,
    pub last_error: Option<String>,
}

impl PhysicalRecord {
    pub fn candidate_name(generation: &str) -> String {
        format!("repl-seed-{generation}")
    }

    pub fn is_forced(&self) -> bool {
        self.forced.is_some()
    }

    pub fn handoff_started(&self) -> bool {
        matches!(self.phase, PhysicalPhase::Prepared | PhysicalPhase::Promoting
            | PhysicalPhase::Promoted | PhysicalPhase::Binding | PhysicalPhase::Activated)
    }
}

pub struct PhysicalStore {
    path: PathBuf,
    journal: Mutex<Journal<PhysicalRecord>>,
}

/// Source-side ownership of the physical slot.  This is intentionally not a
/// `PhysicalRecord`: a source is never a candidate and must not accidentally
/// participate in candidate activation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalSourceRecord {
    pub database: String,
    pub generation: String,
    /// The incoming candidate generation which activated this source VM.
    /// `None` is reserved for the initial logical/bootstrap operation.
    #[serde(default)]
    pub predecessor: Option<String>,
    pub source_vm_id: String,
    #[serde(default)]
    pub repl: Option<super::wire::Login>,
    #[serde(default)]
    pub fence: Option<PhysicalFence>,
    pub system_identifier: String,
    pub pg_major: u32,
    pub slot: String,
    pub source_lsn: String,
    pub peer: String,
    /// Explicit operator authorization, persisted before any fencing effect.
    #[serde(default)]
    pub handoff_candidate: Option<String>,
    #[serde(default)]
    pub handoff_complete: bool,
    #[serde(default)]
    pub handoff: Option<PhysicalHandoffGrant>,
    /// The peer candidate whose forced promotion superseded this source, as
    /// the peer reported it when the fence was recorded. Older binaries
    /// cannot read a journal containing it; rollback must retain support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<PhysicalSupersession>,
    pub last_error: Option<String>,
}

/// Which peer candidate force-promoted a standby of a source.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalSupersession {
    pub generation: String,
    pub candidate_id: String,
}

impl PhysicalSourceRecord {
    /// A peer proved it force-promoted a standby of this exact source VM.
    pub fn superseded(&self) -> bool {
        self.fence.as_ref().is_some_and(|f| f.phase == SUPERSEDED)
    }

    /// The peer and candidate VM that became the writer in this source's
    /// place: the irrevocable handoff grant, or the recorded forced promotion
    /// of this generation. `None` while this source may still be the writer,
    /// or when a supersession was recorded without the promoted candidate.
    pub fn replaced_by(&self) -> Option<(&str, &str)> {
        if let Some(grant) = &self.handoff {
            return Some((grant.peer.as_str(), grant.candidate_id.as_str()));
        }
        self.superseded_by
            .as_ref()
            .filter(|by| self.superseded() && by.generation == self.generation)
            .map(|by| (self.peer.as_str(), by.candidate_id.as_str()))
    }
}

/// Terminal source fence: never unfenced, re-armed, or granted.
pub const SUPERSEDED: &str = "superseded";

pub struct PhysicalSourceStore {
    path: PathBuf,
    journal: Mutex<Journal<PhysicalSourceRecord>>,
}

impl PhysicalSourceStore {
    pub fn load(path: PathBuf) -> Result<Self> {
        let (current, history) = match std::fs::read(&path) {
            Ok(bytes) => decode_journal(&bytes, "physical source", &path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading physical source records at {}", path.display())),
        };
        let journal = source_journal(current, history)?;
        Ok(Self { path, journal: Mutex::new(journal) })
    }

    pub fn get(&self, database: &str) -> Option<PhysicalSourceRecord> {
        self.journal.lock().unwrap().current.get(database).cloned()
    }

    pub fn list(&self) -> Vec<PhysicalSourceRecord> {
        let mut records: Vec<_> = self
            .journal
            .lock()
            .unwrap()
            .current
            .values()
            .cloned()
            .collect();
        records.sort_by(|a, b| a.database.cmp(&b.database));
        records
    }

    /// Rekey every current and historical source record together, retaining
    /// permanent VM, generation, slot, and credential ownership.
    pub fn rename_database(&self, old: &str, new: &str) -> Result<()> {
        let mut journal = self.journal.lock().unwrap();
        let has_old = journal.current.values().chain(journal.history.iter()).any(|r| r.database == old);
        let has_new = journal.current.values().chain(journal.history.iter()).any(|r| r.database == new);
        if has_new {
            if !has_old { return Ok(()); }
            bail!("cannot rename physical source database {old:?}: {new:?} already exists");
        }
        if !has_old { return Ok(()); }
        let mut next = journal.clone();
        for record in next.current.values_mut().chain(next.history.iter_mut()) {
            if record.database == old { record.database = new.to_string(); }
        }
        next = source_journal(next.current.values().cloned().collect(), next.history)?;
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn pending_handoffs(&self) -> Vec<PhysicalSourceRecord> {
        self.journal.lock().unwrap().current.values()
            .filter(|r| r.handoff_candidate.is_some() && !r.handoff_complete).cloned().collect()
    }

    pub fn authorize_handoff(&self, database: &str, generation: &str, candidate: &str) -> Result<()> {
        validate_token("candidate VM ID", candidate, 128)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source operation")?;
        if current.generation != generation { bail!("stale physical handoff authorization"); }
        if current.superseded() { bail!("physical source was superseded by a forced promotion"); }
        if current.fence.as_ref().is_some_and(|f| f.phase == "unfencing") {
            bail!("finish the in-progress unfence before authorizing handoff");
        }
        if current.handoff.as_ref().is_some_and(|g| g.candidate_id != candidate) {
            bail!("handoff authorization conflicts with irrevocable grant");
        }
        if let Some(existing) = &current.handoff_candidate {
            if existing == candidate { return Ok(()); }
            bail!("another candidate already owns this handoff authorization");
        }
        let mut next = journal.clone();
        next.current.get_mut(database).unwrap().handoff_candidate = Some(candidate.into());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn complete_handoff(&self, database: &str, generation: &str, candidate: &str) -> Result<()> {
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source operation")?;
        if current.generation != generation || current.handoff_candidate.as_deref() != Some(candidate)
            || !current.handoff.as_ref().is_some_and(|g| g.candidate_id == candidate) {
            bail!("handoff completion does not match authorized grant");
        }
        if current.handoff_complete { return Ok(()); }
        let mut next = journal.clone();
        next.current.get_mut(database).unwrap().handoff_complete = true;
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn by_repl_role(&self, role: &str) -> Option<PhysicalSourceRecord> {
        self.journal.lock().unwrap().current.values().find(|r| r.repl.as_ref().is_some_and(|login| login.role == role)).cloned()
    }

    pub fn set_repl(&self, database: &str, generation: &str, login: super::wire::Login) -> Result<()> {
        validate_login(&login)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source")?;
        if current.generation != generation { bail!("stale physical source credential update"); }
        if let Some(existing) = &current.repl {
            if existing == &login { return Ok(()); }
            bail!("physical replication credential changed");
        }
        let mut next = journal.clone();
        next.current.get_mut(database).unwrap().repl = Some(login);
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn set_fence(&self, database: &str, generation: &str, phase: &str, barrier: Option<&str>) -> Result<()> {
        let fence = PhysicalFence { phase: phase.into(), barrier_lsn: barrier.map(str::to_owned) };
        validate_fence(&fence)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source")?;
        if current.generation != generation { bail!("stale physical source fence update"); }
        if current.superseded() {
            if phase == SUPERSEDED {
                return Ok(());
            }
            bail!("physical source was superseded by a forced promotion; its fence is permanent");
        }
        if phase == "unfencing" && current.handoff_candidate.is_some() {
            bail!("authorized physical handoff must finish; source cannot be unfenced");
        }
        if let Some(grant) = &current.handoff && phase != SUPERSEDED {
            if phase != "ready" || barrier != Some(&grant.barrier_lsn) { bail!("irrevocable source barrier cannot change"); }
        }
        let mut next = journal.clone();
        next.current.get_mut(database).unwrap().fence = Some(fence);
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    /// Permanently fence a source its peer force-promoted past, recording
    /// which candidate replaced it when the peer named one. Idempotent; a
    /// different candidate for the same supersession is refused.
    pub fn supersede(&self, database: &str, generation: &str, by: Option<PhysicalSupersession>) -> Result<()> {
        if let Some(by) = &by { validate_supersession(by)?; }
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source")?;
        if current.generation != generation { bail!("stale physical source fence update"); }
        let superseded_by = match (&current.superseded_by, by) {
            (Some(old), Some(new)) if *old != new => bail!("physical source supersession already names a different candidate"),
            (Some(old), _) => Some(old.clone()),
            // A supersession first recorded without its candidate stays
            // without one: the source is fenced, and that is enough.
            (None, _) if current.superseded() => None,
            (None, new) => new,
        };
        if current.superseded() && current.superseded_by == superseded_by { return Ok(()); }
        let mut updated = current.clone();
        updated.fence = Some(PhysicalFence { phase: SUPERSEDED.into(), barrier_lsn: None });
        updated.superseded_by = superseded_by;
        validate_source(&updated)?;
        let mut next = journal.clone();
        next.current.insert(database.into(), updated);
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    /// The current or historical source record of `vm_id` for `database`,
    /// if another writer provably replaced it ([`PhysicalSourceRecord::replaced_by`]).
    pub fn replaced_source(&self, database: &str, vm_id: &str) -> Option<PhysicalSourceRecord> {
        let journal = self.journal.lock().unwrap();
        journal.current.values().chain(journal.history.iter())
            .filter(|r| r.database == database && r.source_vm_id == vm_id)
            .find(|r| r.replaced_by().is_some())
            .cloned()
    }

    pub fn clear_fence(&self, database: &str, generation: &str) -> Result<()> {
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source")?;
        if current.generation != generation { bail!("stale physical source fence clear"); }
        if current.superseded() { bail!("physical source was superseded by a forced promotion; its fence is permanent"); }
        if current.handoff.is_some() || current.handoff_candidate.is_some() { bail!("authorized source fence cannot be cleared"); }
        if current.fence.as_ref().is_some_and(|f| f.phase != "unfencing") {
            bail!("invalidate the physical barrier before clearing its fence");
        }
        let mut next = journal.clone();
        next.current.get_mut(database).unwrap().fence = None;
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn owns_vm(&self, id: &str) -> bool {
        let journal = self.journal.lock().unwrap();
        journal.current.values().chain(journal.history.iter()).any(|r| r.source_vm_id == id)
    }

    /// Returns the permanent grant for this exact local source VM, if any.
    pub fn grant_for_source_vm(&self, database: &str, source_vm_id: &str) -> Option<PhysicalHandoffGrant> {
        let journal = self.journal.lock().unwrap();
        journal.current.values().chain(journal.history.iter())
            .find(|r| r.database == database && r.source_vm_id == source_vm_id)
            .and_then(|r| r.handoff.clone())
    }

    pub fn has_grant_for_source_vm(&self, database: &str, source_vm_id: &str) -> bool {
        self.grant_for_source_vm(database, source_vm_id).is_some()
    }

    pub fn create(&self, record: PhysicalSourceRecord) -> Result<PhysicalSourceRecord> {
        validate_source(&record)?;
        if record.predecessor.is_some() { bail!("bootstrap source cannot name a predecessor"); }
        let mut journal = self.journal.lock().unwrap();
        if let Some(existing) = journal.current.get(&record.database) {
            let mut observed = record.clone();
            observed.source_lsn = existing.source_lsn.clone();
            observed.last_error = existing.last_error.clone();
            if existing == &observed { return Ok(existing.clone()); }
            bail!("database {:?} already has a physical source operation", record.database);
        }
        ensure_source_unique(&journal, &record)?;
        let mut next = journal.clone();
        next.current.insert(record.database.clone(), record.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(record)
    }

    /// Archive a source preparation whose slot is irrecoverably lost.  The
    /// caller must prove the runtime slot state before invoking this journal
    /// transition; this method enforces that no writer handoff was started.
    pub fn create_reseed(&self, record: PhysicalSourceRecord, prior_generation: &str) -> Result<PhysicalSourceRecord> {
        validate_source(&record)?;
        if record.predecessor.as_deref() != Some(prior_generation) || record.fence.is_some()
            || record.handoff.is_some() || record.handoff_candidate.is_some() {
            bail!("invalid physical source reseed intent");
        }
        let mut journal = self.journal.lock().unwrap();
        if let Some(existing) = journal.current.get(&record.database) {
            if existing.generation == record.generation {
                let mut retry = existing.clone(); retry.source_lsn = record.source_lsn.clone(); retry.last_error = None;
                if retry == record { return Ok(existing.clone()); }
                bail!("conflicting retry of physical source reseed intent");
            }
            if existing.generation != prior_generation || !source_reseed_follows(existing, &record) {
                bail!("physical source reseed does not match an unfenced failed preparation");
            }
        } else { bail!("physical source reseed requires a prior preparation"); }
        let mut next = journal.clone();
        let old = next.current.insert(record.database.clone(), record.clone()).unwrap(); next.history.push(old);
        source_journal(next.current.values().cloned().collect(), next.history.clone())?;
        persist_journal(&self.path, &next)?; *journal = next; Ok(record)
    }

    /// Atomically archives the old current source and installs a new source
    /// intent proven by an activated incoming candidate.
    pub fn create_successor(&self, record: PhysicalSourceRecord, incoming: &PhysicalRecord, current_binding: &str) -> Result<PhysicalSourceRecord> {
        validate_source(&record)?;
        validate_record(incoming)?;
        let candidate_id = incoming.candidate_id.as_deref().context("incoming candidate has no VM")?;
        if incoming.database != record.database || incoming.phase != PhysicalPhase::Activated
            || candidate_id != current_binding || record.source_vm_id != candidate_id
            || record.system_identifier != incoming.system_identifier || record.pg_major != incoming.pg_major
            || record.predecessor.as_deref() != Some(incoming.generation.as_str()) {
            bail!("successor source is not linked to the activated current binding");
        }
        if record.handoff.is_some() || record.handoff_candidate.is_some() { bail!("new successor source cannot already contain handoff authorization"); }
        let mut journal = self.journal.lock().unwrap();
        if let Some(existing) = journal.current.get(&record.database) {
            if existing.generation == record.generation {
                let mut intent = existing.clone();
                intent.source_lsn = record.source_lsn.clone(); intent.handoff = None; intent.last_error = None;
                intent.handoff_candidate = None; intent.handoff_complete = false;
                if intent == record { return Ok(existing.clone()); }
                bail!("conflicting retry of successor source intent");
            }
            let (peer, candidate) = existing.replaced_by().context("cannot supersede incomplete physical source operation")?;
            if incoming.predecessor.as_deref() != Some(existing.generation.as_str())
                || peer != incoming.source_node || candidate != incoming.source_vm_id {
                bail!("incoming activation does not prove the prior source grant or forced promotion");
            }
        }
        ensure_source_unique(&journal, &record)?;
        let mut next = journal.clone();
        if let Some(old) = next.current.insert(record.database.clone(), record.clone()) { next.history.push(old); }
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(record)
    }

    /// Irrevocably authorize one identity-bound promotion. Once persisted this
    /// record is never cleared; a retry must present the identical grant.
    pub fn grant_handoff(&self, database: &str, generation: &str, grant: PhysicalHandoffGrant) -> Result<PhysicalSourceRecord> {
        validate_token("candidate VM ID", &grant.candidate_id, 128)?;
        validate_token("peer", &grant.peer, 128)?;
        validate_lsn(&grant.barrier_lsn)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical source operation")?;
        if current.generation != generation || current.peer != grant.peer { bail!("stale or mismatched physical handoff grant"); }
        if current.superseded() { bail!("physical source was superseded by a forced promotion"); }
        if current.handoff_candidate.as_ref().is_some_and(|id| id != &grant.candidate_id) {
            bail!("grant differs from authorized candidate");
        }
        if let Some(existing) = &current.handoff {
            if existing == &grant { return Ok(current.clone()); }
            bail!("a different physical handoff is already irrevocably authorized");
        }
        let mut updated = current.clone(); updated.handoff = Some(grant);
        let mut next = journal.clone(); next.current.insert(database.into(), updated.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(updated)
    }
}

impl PhysicalStore {
    pub fn load(path: PathBuf) -> Result<Self> {
        let (current, history) = match std::fs::read(&path) {
            Ok(bytes) => decode_journal(&bytes, "physical replication", &path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), Vec::new()),
            Err(e) => return Err(e).with_context(|| format!("reading physical replication records at {}", path.display())),
        };
        let journal = candidate_journal(current, history)?;
        Ok(Self { path, journal: Mutex::new(journal) })
    }

    pub fn list(&self) -> Vec<PhysicalRecord> {
        let mut records: Vec<_> = self.journal.lock().unwrap().current.values().cloned().collect();
        records.sort_by(|a, b| a.database.cmp(&b.database));
        records
    }

    pub fn get(&self, database: &str) -> Option<PhysicalRecord> {
        self.journal.lock().unwrap().current.get(database).cloned()
    }

    /// Rekey every current and historical candidate record as one validated
    /// journal transition. Derived generation and slot identities do not move.
    pub fn rename_database(&self, old: &str, new: &str) -> Result<()> {
        let mut journal = self.journal.lock().unwrap();
        let has_old = journal.current.values().chain(journal.history.iter()).any(|r| r.database == old);
        let has_new = journal.current.values().chain(journal.history.iter()).any(|r| r.database == new);
        if has_new {
            if !has_old { return Ok(()); }
            bail!("cannot rename physical candidate database {old:?}: {new:?} already exists");
        }
        if !has_old { return Ok(()); }
        let mut next = journal.clone();
        for record in next.current.values_mut().chain(next.history.iter_mut()) {
            if record.database == old { record.database = new.to_string(); }
        }
        next = candidate_journal(next.current.values().cloned().collect(), next.history)?;
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn set_repl(&self, database: &str, generation: &str, login: super::wire::Login) -> Result<()> {
        validate_login(&login)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical candidate")?;
        if current.generation != generation { bail!("stale physical candidate credential update"); }
        if let Some(existing) = &current.repl {
            if existing == &login { return Ok(()); }
            bail!("physical replication credential changed");
        }
        let mut next = journal.clone();
        next.current.get_mut(database).unwrap().repl = Some(login);
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn create(&self, record: PhysicalRecord) -> Result<PhysicalRecord> {
        validate_record(&record)?;
        if record.predecessor.is_some() { bail!("bootstrap candidate cannot name a predecessor"); }
        if record.phase != PhysicalPhase::Intent || record.candidate_id.is_some() {
            bail!("a new physical replication operation must start at intent without a candidate VM ID");
        }
        let mut journal = self.journal.lock().unwrap();
        if let Some(existing) = journal.current.get(&record.database) {
            let mut intent = existing.clone();
            intent.phase = PhysicalPhase::Intent;
            intent.candidate_id = None;
            intent.last_error = None;
            if intent == record { return Ok(existing.clone()); }
            bail!("database {:?} already has a physical replication operation", record.database);
        }
        ensure_candidate_unique(&journal, &record)?;
        let mut next = journal.clone();
        next.current.insert(record.database.clone(), record.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(record)
    }

    /// Atomically archives an activated candidate and installs the next intent,
    /// using a local source grant as ancestry and binding evidence.
    pub fn create_successor(&self, record: PhysicalRecord, preceding: &PhysicalSourceRecord, current_binding: &str) -> Result<PhysicalRecord> {
        validate_record(&record)?;
        validate_source(preceding)?;
        // A grant (planned handoff) or a recorded forced promotion of this
        // generation: either way the peer candidate is the writer now.
        let (peer, candidate) = preceding.replaced_by()
            .context("preceding source has no handoff grant or recorded forced promotion")?;
        if record.phase != PhysicalPhase::Intent || record.candidate_id.is_some() || record.handoff_barrier.is_some()
            || record.database != preceding.database || record.predecessor.as_deref() != Some(preceding.generation.as_str())
            || record.source_node != peer || record.source_vm_id != candidate
            || record.system_identifier != preceding.system_identifier || record.pg_major != preceding.pg_major
            || record.previous_vm_id.as_deref() != Some(current_binding) || preceding.source_vm_id != current_binding {
            bail!("successor candidate is not linked to the preceding local source grant and binding");
        }
        let mut journal = self.journal.lock().unwrap();
        if let Some(existing) = journal.current.get(&record.database) {
            if existing.generation == record.generation {
                let mut intent = existing.clone();
                intent.phase = PhysicalPhase::Intent; intent.candidate_id = None; intent.handoff_barrier = None; intent.last_error = None;
                if intent == record { return Ok(existing.clone()); }
                bail!("conflicting retry of successor candidate intent");
            }
            if existing.phase != PhysicalPhase::Activated || existing.candidate_id.as_deref() != Some(current_binding)
                || preceding.predecessor.as_deref() != Some(existing.generation.as_str()) {
                bail!("old candidate is not the activation replaced by the preceding source");
            }
        } else if preceding.predecessor.is_some() {
            bail!("first local successor candidate requires a bootstrap source");
        }
        ensure_candidate_unique(&journal, &record)?;
        let mut next = journal.clone();
        if let Some(old) = next.current.insert(record.database.clone(), record.clone()) { next.history.push(old); }
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(record)
    }

    /// Replace a failed preparation without asserting writer ancestry.  This
    /// is intentionally separate from `create`/`create_successor`: the old
    /// current record (and both VM identities it owns) is retained in history.
    pub fn create_reseed(&self, record: PhysicalRecord, prior_generation: &str, current_binding: &str) -> Result<PhysicalRecord> {
        validate_record(&record)?;
        if record.phase != PhysicalPhase::Intent || record.candidate_id.is_some()
            || record.handoff_barrier.is_some() || record.predecessor.as_deref() != Some(prior_generation)
            || record.previous_vm_id.as_deref() != Some(current_binding) {
            bail!("invalid physical reseed intent");
        }
        let mut journal = self.journal.lock().unwrap();
        if let Some(existing) = journal.current.get(&record.database) {
            if existing.generation == record.generation {
                let mut retry = existing.clone();
                retry.phase = PhysicalPhase::Intent; retry.candidate_id = None; retry.last_error = None; retry.standby_lsn = None;
                if retry == record { return Ok(existing.clone()); }
                bail!("conflicting retry of physical reseed intent");
            }
            if existing.generation != prior_generation || !candidate_reseed_follows(existing, &record) {
                bail!("physical reseed does not match the failed preparation and binding");
            }
        } else { bail!("physical reseed requires a prior preparation"); }
        ensure_candidate_unique(&journal, &record)?;
        let mut next = journal.clone();
        let old = next.current.insert(record.database.clone(), record.clone()).unwrap();
        next.history.push(old);
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(record)
    }

    pub fn advance(
        &self,
        database: &str,
        generation: &str,
        expected_phase: PhysicalPhase,
        next_phase: PhysicalPhase,
        candidate_id: Option<String>,
    ) -> Result<PhysicalRecord> {
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).with_context(|| format!("no physical replication operation for database {database:?}"))?;
        if current.generation != generation || current.phase != expected_phase {
            bail!("stale physical replication update for database {database:?}: generation or phase no longer matches");
        }
        let legal = matches!((expected_phase, next_phase),
            (PhysicalPhase::Intent, PhysicalPhase::Creating)
            | (PhysicalPhase::Creating, PhysicalPhase::Candidate)
            | (PhysicalPhase::Candidate, PhysicalPhase::Seeding)
            | (PhysicalPhase::Seeding, PhysicalPhase::Verified)
            | (PhysicalPhase::StandbyBinding, PhysicalPhase::Standby)
            | (PhysicalPhase::Prepared, PhysicalPhase::Promoting)
            | (PhysicalPhase::Promoting, PhysicalPhase::Promoted)
            | (PhysicalPhase::Promoted, PhysicalPhase::Binding)
            | (PhysicalPhase::Binding, PhysicalPhase::Activated));
        if !legal {
            bail!("illegal physical replication phase transition from {expected_phase:?} to {next_phase:?}");
        }
        let mut updated = current.clone();
        if let Some(id) = candidate_id {
            validate_token("candidate VM ID", &id, 128)?;
            if local_candidate_vm_owned(&journal, &id) && current.candidate_id.as_deref() != Some(&id) {
                bail!("candidate VM ID is already owned by physical history");
            }
            if let Some(bound) = &updated.candidate_id {
                if bound != &id { bail!("candidate VM ID is already bound and cannot be changed"); }
            } else {
                updated.candidate_id = Some(id);
            }
        }
        updated.phase = next_phase;
        updated.last_error = None;
        validate_record(&updated)?;
        let mut next = journal.clone();
        next.current.insert(database.to_string(), updated.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(updated)
    }

    pub fn begin_standby_binding(&self, database: &str, generation: &str, source_lsn: &str) -> Result<PhysicalRecord> {
        validate_lsn(source_lsn)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical candidate")?;
        if current.generation != generation { bail!("stale physical standby generation"); }
        if current.phase == PhysicalPhase::StandbyBinding {
            if current.standby_lsn.as_deref() == Some(source_lsn) { return Ok(current.clone()); }
            bail!("physical standby source LSN changed");
        }
        if current.phase != PhysicalPhase::Verified || current.handoff_barrier.is_some() {
            bail!("only an unpromoted verified candidate can be bound as standby");
        }
        let mut updated = current.clone(); updated.phase = PhysicalPhase::StandbyBinding; updated.standby_lsn = Some(source_lsn.into());
        validate_record(&updated)?;
        let mut next = journal.clone(); next.current.insert(database.into(), updated.clone());
        persist_journal(&self.path, &next)?; *journal = next; Ok(updated)
    }

    /// Persist the peer-verified source grant before any guest promotion effect.
    pub fn begin_handoff(&self, database: &str, generation: &str, barrier: &str) -> Result<PhysicalRecord> {
        validate_lsn(barrier)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical candidate")?;
        if current.generation != generation { bail!("stale physical handoff generation"); }
        if current.previous_retirement.as_ref().is_some_and(|r| !r.deleted) {
            bail!("finish previous replica retirement before handoff");
        }
        if current.is_forced() {
            bail!("physical candidate was force-promoted; a planned handoff cannot resume it");
        }
        if current.handoff_started() {
            if current.handoff_barrier.as_deref() == Some(barrier) { return Ok(current.clone()); }
            bail!("physical handoff barrier changed");
        }
        if !matches!(current.phase, PhysicalPhase::Verified | PhysicalPhase::Standby) { bail!("physical candidate is not verified or bound standby"); }
        let mut updated = current.clone();
        updated.handoff_barrier = Some(barrier.to_owned());
        updated.standby_lsn = None;
        updated.phase = PhysicalPhase::Prepared;
        validate_record(&updated)?;
        let mut next = journal.clone();
        next.current.insert(database.to_owned(), updated.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(updated)
    }

    /// Persist an operator-forced promotion of a bound standby before any guest
    /// effect. No source grant exists: the caller proved the source unreachable
    /// and `replay_lsn` is the standby's own replay position. Skips `Prepared`,
    /// which requires a source-fenced tenant database.
    pub fn begin_forced_promotion(
        &self,
        database: &str,
        generation: &str,
        replay_lsn: &str,
        reason: &str,
    ) -> Result<PhysicalRecord> {
        validate_lsn(replay_lsn)?;
        validate_reason(reason)?;
        let mut journal = self.journal.lock().unwrap();
        let current = journal
            .current
            .get(database)
            .context("no physical candidate")?;
        if current.generation != generation {
            bail!("stale forced promotion generation");
        }
        if current
            .previous_retirement
            .as_ref()
            .is_some_and(|r| !r.deleted)
        {
            bail!("finish previous replica retirement before forced promotion");
        }
        if let Some(forced) = &current.forced {
            if forced.replay_lsn == replay_lsn
                && current.handoff_barrier.as_deref() == Some(replay_lsn)
            {
                return Ok(current.clone());
            }
            bail!("forced promotion barrier changed");
        }
        if current.handoff_started() {
            bail!("a planned physical handoff already started; resume it instead");
        }
        if current.phase != PhysicalPhase::Standby {
            bail!("forced promotion requires a bound physical standby");
        }
        let at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1)
            .max(1);
        let mut updated = current.clone();
        updated.handoff_barrier = Some(replay_lsn.to_owned());
        updated.standby_lsn = None;
        updated.forced = Some(ForcedPromotion {
            at_unix,
            replay_lsn: replay_lsn.to_owned(),
            reason: reason.to_owned(),
        });
        updated.phase = PhysicalPhase::Promoting;
        updated.last_error = None;
        validate_record(&updated)?;
        let mut next = journal.clone();
        next.current.insert(database.to_owned(), updated.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(updated)
    }

    pub fn set_error(&self, database: &str, generation: &str, error: Option<String>) -> Result<PhysicalRecord> {
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).with_context(|| format!("no physical replication operation for database {database:?}"))?;
        if current.generation != generation { bail!("stale physical replication error update for database {database:?}"); }
        if let Some(message) = &error { validate_error(message)?; }
        let mut updated = current.clone();
        updated.last_error = error;
        let mut next = journal.clone();
        next.current.insert(database.to_string(), updated.clone());
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(updated)
    }

    pub fn owns_vm(&self, id: &str) -> bool {
        let journal = self.journal.lock().unwrap();
        journal.current.values().chain(journal.history.iter()).any(|r| {
            r.candidate_id.as_deref() == Some(id) || r.previous_vm_id.as_deref() == Some(id)
        })
    }

    /// Retain ownership forever, even after the resource is deleted. Only the
    /// explicit retirement executor may bypass ordinary cleanup protection.
    pub fn record_previous_retirement(&self, database: &str, generation: &str, retirement: PreviousRetirement) -> Result<()> {
        let mut journal = self.journal.lock().unwrap();
        let current = journal.current.get(database).context("no physical candidate")?;
        // The caller proves what the previous VM was: the replaced bootstrap
        // replica, or (for a successor) the source another writer replaced.
        if current.generation != generation
            || current.phase != PhysicalPhase::Standby
            || current.previous_vm_id.as_deref() != Some(retirement.vm_id.as_str()) {
            bail!("retirement requires the exact replaced previous VM");
        }
        match &current.previous_retirement {
            Some(old) if old.vm_id != retirement.vm_id || old.created_at != retirement.created_at
                || old.system_identifier != retirement.system_identifier || old.deleted && !retirement.deleted => {
                bail!("retirement identity or completion changed");
            }
            None if retirement.deleted => bail!("retirement must be journaled before deletion"),
            _ => {}
        }
        let mut next = journal.clone();
        let updated = next.current.get_mut(database).unwrap();
        updated.previous_retirement = Some(retirement);
        validate_record(updated)?;
        persist_journal(&self.path, &next)?;
        *journal = next;
        Ok(())
    }

    pub fn is_candidate_vm(&self, id: &str) -> bool {
        let journal = self.journal.lock().unwrap();
        journal.current.values().chain(journal.history.iter())
            .any(|r| r.candidate_id.as_deref() == Some(id))
    }

    pub fn reserves_database(&self, database: &str) -> bool {
        self.journal.lock().unwrap().current.contains_key(database)
    }

    /// True while a candidate VM create may have been accepted by the daemon
    /// before its ID was durably recorded: an operation at `Intent` (the seed
    /// worker may be about to create) or `Creating` (it may have). Only then
    /// can an unrecognised VM be ours, so only then must host-wide cleanup
    /// wait. Once recorded, every candidate, previous and source VM ID stays
    /// protected individually through `owns_vm`, so a finished or long-lived
    /// standby does not disable cleanup for every other database on the host.
    pub fn creation_pending(&self) -> bool {
        self.journal.lock().unwrap().current.values()
            .any(|r| matches!(r.phase, PhysicalPhase::Intent | PhysicalPhase::Creating))
    }
}

fn phase_number(phase: PhysicalPhase) -> u8 {
    match phase {
        PhysicalPhase::Intent => 0,
        PhysicalPhase::Creating => 1,
        PhysicalPhase::Candidate => 2,
        PhysicalPhase::Seeding => 3,
        PhysicalPhase::Verified => 4,
        PhysicalPhase::StandbyBinding => 5,
        PhysicalPhase::Standby => 6,
        PhysicalPhase::Prepared => 7,
        PhysicalPhase::Promoting => 8,
        PhysicalPhase::Promoted => 9,
        PhysicalPhase::Binding => 10,
        PhysicalPhase::Activated => 11,
    }
}

fn validate_record(record: &PhysicalRecord) -> Result<()> {
    validate_pg_identifier("database", &record.database)?;
    validate_generation(&record.generation)?;
    if let Some(retired) = &record.previous_retirement {
        if record.previous_vm_id.as_deref() != Some(retired.vm_id.as_str())
            || retired.created_at.is_empty() || retired.system_identifier.is_empty()
            || !retired.system_identifier.bytes().all(|c| c.is_ascii_digit()) {
            bail!("invalid previous replica retirement identity");
        }
    }
    if let Some(login) = &record.repl { validate_login(login)?; }
    if let Some(predecessor) = &record.predecessor {
        validate_generation(predecessor)?;
        if predecessor == &record.generation { bail!("physical operation cannot be its own predecessor"); }
    }
    if record.handoff_started() {
        validate_lsn(record.handoff_barrier.as_deref().context("handoff phase requires durable source barrier")?)?;
    } else if record.handoff_barrier.is_some() {
        bail!("preparation cannot contain a handoff barrier");
    }
    if let Some(forced) = &record.forced {
        validate_lsn(&forced.replay_lsn)?;
        validate_reason(&forced.reason)?;
        if forced.at_unix == 0
            || !record.handoff_started()
            || record.phase == PhysicalPhase::Prepared
            || record.handoff_barrier.as_deref() != Some(forced.replay_lsn.as_str())
        {
            bail!("forced promotion metadata does not match the promotion phase and barrier");
        }
    }
    if matches!(record.phase, PhysicalPhase::StandbyBinding | PhysicalPhase::Standby) {
        validate_lsn(record.standby_lsn.as_deref().context("standby phase requires a durable source LSN")?)?;
    } else if record.standby_lsn.is_some() { bail!("non-standby phase cannot contain a standby LSN"); }
    let derived = PhysicalRecord::candidate_name(&record.generation);
    if record.candidate_name != derived { bail!("candidate name must be derived from the generation"); }
    validate_token("source node", &record.source_node, 128)?;
    validate_token("source VM ID", &record.source_vm_id, 128)?;
    if let Some(id) = &record.candidate_id { validate_token("candidate VM ID", id, 128)?; }
    if let Some(id) = &record.previous_vm_id { validate_token("previous VM ID", id, 128)?; }
    if record.candidate_id.as_ref().is_some_and(|id| Some(id) == record.previous_vm_id.as_ref()) {
        bail!("candidate VM ID must differ from the previous VM ID");
    }
    if record.system_identifier.is_empty() || record.system_identifier.len() > 20 || !record.system_identifier.bytes().all(|b| b.is_ascii_digit()) {
        bail!("PostgreSQL system identifier must be a numeric string");
    }
    if record.pg_major == 0 { bail!("PostgreSQL major version must be nonzero"); }
    validate_pg_identifier("replication slot", &record.slot)?;
    if phase_number(record.phase) >= phase_number(PhysicalPhase::Candidate) && record.candidate_id.is_none() {
        bail!("phase {:?} requires a candidate VM ID", record.phase);
    }
    if matches!(record.phase, PhysicalPhase::Intent | PhysicalPhase::Creating) && record.candidate_id.is_some() {
        bail!("intent cannot already bind a candidate VM");
    }
    if let Some(error) = &record.last_error { validate_error(error)?; }
    Ok(())
}

fn validate_source(record: &PhysicalSourceRecord) -> Result<()> {
    validate_pg_identifier("database", &record.database)?;
    validate_generation(&record.generation)?;
    if let Some(login) = &record.repl { validate_login(login)?; }
    if let Some(fence) = &record.fence { validate_fence(fence)?; }
    if let Some(predecessor) = &record.predecessor {
        validate_generation(predecessor)?;
        if predecessor == &record.generation { bail!("physical source cannot be its own predecessor"); }
    }
    validate_token("source VM ID", &record.source_vm_id, 128)?;
    validate_token("peer", &record.peer, 128)?;
    validate_pg_identifier("replication slot", &record.slot)?;
    if record.system_identifier.is_empty() || record.system_identifier.len() > 20 || !record.system_identifier.bytes().all(|b| b.is_ascii_digit()) { bail!("PostgreSQL system identifier must be a numeric string"); }
    if record.pg_major == 0 || record.source_lsn.is_empty() || record.source_lsn.len() > 32 { bail!("invalid physical source identity"); }
    if let Some(candidate) = &record.handoff_candidate {
        validate_token("authorized candidate VM ID", candidate, 128)?;
        if record.handoff.as_ref().is_some_and(|g| &g.candidate_id != candidate)
            || record.fence.as_ref().is_some_and(|f| f.phase == "unfencing") {
            bail!("physical handoff authorization conflicts with source state");
        }
    }
    if record.handoff_complete && (record.handoff_candidate.is_none() || record.handoff.is_none()) {
        bail!("physical handoff completion lacks authorization or grant");
    }
    if let Some(grant) = &record.handoff {
        validate_token("candidate VM ID", &grant.candidate_id, 128)?;
        validate_token("peer", &grant.peer, 128)?;
        validate_lsn(&grant.barrier_lsn)?;
        if grant.peer != record.peer { bail!("handoff peer differs from source owner"); }
    }
    if let Some(by) = &record.superseded_by {
        validate_supersession(by)?;
        if !record.superseded() { bail!("only a superseded source can name its superseding candidate"); }
    }
    if let Some(error) = &record.last_error { validate_error(error)?; }
    Ok(())
}

fn validate_supersession(by: &PhysicalSupersession) -> Result<()> {
    validate_generation(&by.generation)?;
    validate_token("superseding candidate VM ID", &by.candidate_id, 128)
}

fn validate_login(login: &super::wire::Login) -> Result<()> {
    validate_pg_identifier("replication role", &login.role)?;
    if login.password.is_empty() || login.password.contains('\0') { bail!("invalid replication credential"); }
    Ok(())
}

fn validate_fence(fence: &PhysicalFence) -> Result<()> {
    if !matches!(
        fence.phase.as_str(),
        "intent"
            | "closing_admission"
            | "draining_startups"
            | "draining"
            | "barrier"
            | "ready"
            | "unfencing"
            | SUPERSEDED
    ) {
        bail!("invalid physical source fence phase");
    }
    if fence.phase == "ready" {
        validate_lsn(fence.barrier_lsn.as_deref().context("ready physical fence lacks a barrier")?)?;
    } else if fence.barrier_lsn.is_some() { bail!("incomplete physical fence cannot have a barrier"); }
    Ok(())
}

fn validate_lsn(value: &str) -> Result<()> {
    let parts: Vec<_> = value.split('/').collect();
    if parts.len() != 2 || parts.iter().any(|part| part.is_empty() || part.len() > 8
        || !part.bytes().all(|b| b.is_ascii_hexdigit())) {
        bail!("invalid WAL barrier LSN");
    }
    Ok(())
}

fn validate_generation(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 52 || !value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || !value.as_bytes()[0].is_ascii_lowercase() && !value.as_bytes()[0].is_ascii_digit()
        || value.ends_with('-')
    { bail!("generation must be a safe lowercase identifier"); }
    Ok(())
}

fn validate_pg_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 63 || !value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || !value.as_bytes()[0].is_ascii_lowercase()
    { bail!("{label} must be a safe PostgreSQL identifier"); }
    Ok(())
}

fn validate_token(label: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')) {
        bail!("{label} contains unsafe characters");
    }
    Ok(())
}

fn validate_reason(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 500 || value.chars().any(|c| c.is_control()) {
        bail!("forced promotion reason must be a nonempty printable message of at most 500 bytes");
    }
    Ok(())
}

fn validate_error(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 500 || value.chars().any(|c| c.is_control()) {
        bail!("last error must be a nonempty printable message of at most 500 bytes");
    }
    Ok(())
}

fn decode_journal<T: DeserializeOwned>(bytes: &[u8], label: &str, path: &Path) -> Result<(Vec<T>, Vec<T>)> {
    match serde_json::from_slice(bytes).with_context(|| format!("parsing {label} records at {}", path.display()))? {
        JournalDisk::Legacy(current) => Ok((current, Vec::new())),
        JournalDisk::Journal(file) if file.version == 1 => Ok((file.current, file.history)),
        JournalDisk::Journal(file) => bail!("unsupported physical journal version {}", file.version),
    }
}

fn source_reseed_follows(old: &PhysicalSourceRecord, new: &PhysicalSourceRecord) -> bool {
    new.predecessor.as_deref() == Some(old.generation.as_str())
        && new.database == old.database && new.source_vm_id == old.source_vm_id
        && new.peer == old.peer && new.system_identifier == old.system_identifier
        && new.pg_major == old.pg_major && old.repl.as_ref().is_none_or(|login| new.repl.as_ref() == Some(login))
        && old.fence.is_none() && old.handoff.is_none() && old.handoff_candidate.is_none()
}

fn candidate_reseed_follows(old: &PhysicalRecord, new: &PhysicalRecord) -> bool {
    new.predecessor.as_deref() == Some(old.generation.as_str())
        && new.database == old.database && new.source_vm_id == old.source_vm_id
        && new.source_node == old.source_node && new.system_identifier == old.system_identifier
        && new.pg_major == old.pg_major && old.repl.as_ref().is_none_or(|login| new.repl.as_ref() == Some(login))
        && new.previous_vm_id == old.previous_vm_id
        && !old.handoff_started()
        && !matches!(old.phase, PhysicalPhase::StandbyBinding | PhysicalPhase::Standby)
}

fn source_journal(current: Vec<PhysicalSourceRecord>, history: Vec<PhysicalSourceRecord>) -> Result<Journal<PhysicalSourceRecord>> {
    let mut by_database = HashMap::new();
    let mut generations = std::collections::HashSet::new();
    let mut source_vms = HashMap::<&str, &PhysicalSourceRecord>::new();
    for record in history.iter().chain(current.iter()) {
        validate_source(record)?;
        if !generations.insert(record.generation.clone()) {
            bail!("duplicate physical source generation");
        }
        if let Some(previous) = source_vms.insert(&record.source_vm_id, record) {
            if !source_reseed_follows(previous, record) {
                bail!("duplicate physical source VM is not a same-source reseed");
            }
        }
    }
    for (index, record) in history.iter().enumerate() {
        if record.replaced_by().is_none() && !history[index + 1..].iter().chain(current.iter())
            .any(|next| source_reseed_follows(record, next)) {
            bail!("historical physical source lacks a handoff grant, recorded forced promotion or reseed successor");
        }
    }
    for record in current {
        if by_database.insert(record.database.clone(), record).is_some() { bail!("duplicate current physical source record for a database"); }
    }
    if history.iter().any(|r| !by_database.contains_key(&r.database)) { bail!("physical source history has no current operation"); }
    Ok(Journal { current: by_database, history })
}

fn candidate_journal(current: Vec<PhysicalRecord>, history: Vec<PhysicalRecord>) -> Result<Journal<PhysicalRecord>> {
    let mut by_database = HashMap::new();
    let mut generations = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    let mut candidate_ids = std::collections::HashSet::new();
    for record in current.iter().chain(history.iter()) {
        validate_record(record).with_context(|| format!("invalid physical replication record for {:?}", record.database))?;
        if !generations.insert(record.generation.clone()) || !names.insert(record.candidate_name.clone())
            || record.candidate_id.as_ref().is_some_and(|id| !candidate_ids.insert(id.clone())) {
            bail!("duplicate physical candidate generation, name, or VM identity");
        }
    }
    for (index, record) in history.iter().enumerate() {
        if record.phase != PhysicalPhase::Activated && !history[index + 1..].iter().chain(current.iter())
            .any(|next| candidate_reseed_follows(record, next)) {
            bail!("historical physical candidate lacks activation or reseed successor");
        }
    }
    for record in current {
        if by_database.insert(record.database.clone(), record).is_some() { bail!("duplicate current physical replication record for a database"); }
    }
    if history.iter().any(|r| !by_database.contains_key(&r.database)) { bail!("physical candidate history has no current operation"); }
    Ok(Journal { current: by_database, history })
}

fn ensure_source_unique(journal: &Journal<PhysicalSourceRecord>, record: &PhysicalSourceRecord) -> Result<()> {
    if journal.current.values().chain(journal.history.iter()).any(|r| r.generation == record.generation || r.source_vm_id == record.source_vm_id) {
        bail!("physical source generation or VM identity is already permanently owned");
    }
    Ok(())
}

fn ensure_candidate_unique(journal: &Journal<PhysicalRecord>, record: &PhysicalRecord) -> Result<()> {
    if journal.current.values().chain(journal.history.iter()).any(|r| r.generation == record.generation || r.candidate_name == record.candidate_name) {
        bail!("physical candidate generation or name is already permanently owned");
    }
    Ok(())
}

fn local_candidate_vm_owned(journal: &Journal<PhysicalRecord>, id: &str) -> bool {
    journal.current.values().chain(journal.history.iter()).any(|r| {
        r.candidate_id.as_deref() == Some(id) || r.previous_vm_id.as_deref() == Some(id)
    })
}

/// After rename, a failed directory sync leaves durability ambiguous. Stop the
/// controller rather than serve requests from memory that disagrees with disk;
/// restart reloads the journal before admission or handoff can resume.
fn persist_journal<T: Clone + Serialize>(path: &Path, journal: &Journal<T>) -> Result<()> {
    let file = JournalFile { version: 1, current: journal.current.values().cloned().collect(), history: journal.history.clone() };
    let bytes = serde_json::to_vec_pretty(&file).context("serializing physical replication journal")?;
    let tmp = path.with_extension("physical.json.tmp");
    let result = (|| -> Result<()> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let directory = std::fs::File::open(parent).context("opening physical replication records directory")?;
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)
            .with_context(|| format!("opening temporary physical replication file beside {}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("renaming physical replication records into {}", path.display()))?;
        if let Err(error) = directory.sync_all() {
            tracing::error!(%error, "physical journal durability is ambiguous; stopping controller to prevent stale-memory admission");
            std::process::exit(1);
        }
        Ok(())
    })();
    if result.is_err() { let _ = std::fs::remove_file(tmp); }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pgfc-physical-{label}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()))
    }
    fn record(database: &str, generation: &str) -> PhysicalRecord {
        PhysicalRecord {
            database: database.into(),
            generation: generation.into(),
            predecessor: None,
            candidate_name: PhysicalRecord::candidate_name(generation),
            repl: None,
            candidate_id: None,
            previous_vm_id: Some("logical-vm-1".into()),
            source_node: "eu2".into(),
            source_vm_id: "source-vm-1".into(),
            system_identifier: "7431234567890123456".into(),
            pg_major: 18,
            slot: "physical_acme".into(),
            phase: PhysicalPhase::Intent,
            handoff_barrier: None,
            standby_lsn: None,
            previous_retirement: None,
            forced: None,
            last_error: None,
        }
    }
    fn source(database: &str, generation: &str) -> PhysicalSourceRecord {
        PhysicalSourceRecord { database: database.into(), generation: generation.into(), predecessor: None, source_vm_id: "source-vm-1".into(),
            repl: None, fence: None,
            system_identifier: "7431234567890123456".into(), pg_major: 18, slot: "physical_acme".into(),
            source_lsn: "0/16B6C50".into(), peer: "eu1".into(), handoff_candidate: None, handoff_complete: false, superseded_by: None, handoff: None, last_error: None }
    }

    #[test]
    fn only_an_unrecorded_candidate_create_blocks_host_wide_cleanup() {
        let p = path("creation-pending");
        let store = PhysicalStore::load(p.clone()).unwrap();
        assert!(!store.creation_pending());
        store.create(record("acme", "g1")).unwrap();
        assert!(store.creation_pending(), "intent: the seed worker may be about to create");
        store.advance("acme", "g1", PhysicalPhase::Intent, PhysicalPhase::Creating, None).unwrap();
        assert!(store.creation_pending(), "creating: the daemon may hold an unrecorded VM");
        store.set_error("acme", "g1", Some("create timed out".into())).unwrap();
        assert!(PhysicalStore::load(p.clone()).unwrap().creation_pending(), "a failed ambiguous create stays blocking");
        store.advance("acme", "g1", PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("candidate-2".into())).unwrap();
        assert!(!store.creation_pending());
        for (from, to) in [(PhysicalPhase::Candidate, PhysicalPhase::Seeding), (PhysicalPhase::Seeding, PhysicalPhase::Verified)] {
            store.advance("acme", "g1", from, to, None).unwrap();
        }
        store.begin_standby_binding("acme", "g1", "0/121").unwrap();
        store.advance("acme", "g1", PhysicalPhase::StandbyBinding, PhysicalPhase::Standby, None).unwrap();
        store.begin_forced_promotion("acme", "g1", "0/122", "rehearsal").unwrap();
        for (from, to) in [(PhysicalPhase::Promoting, PhysicalPhase::Promoted), (PhysicalPhase::Promoted, PhysicalPhase::Binding), (PhysicalPhase::Binding, PhysicalPhase::Activated)] {
            store.advance("acme", "g1", from, to, None).unwrap();
        }
        let store = PhysicalStore::load(p.clone()).unwrap();
        assert!(!store.creation_pending(), "a long-lived standby or writer must not disable cleanup host-wide");
        assert!(store.reserves_database("acme"));
        assert!(store.owns_vm("candidate-2") && store.owns_vm("logical-vm-1"), "recorded VMs stay individually owned");
        store.create(record("other", "g2")).unwrap();
        assert!(store.creation_pending(), "any database's unrecorded create blocks");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn retirement_survives_restart_without_releasing_or_reusing_identity() {
        let p = path("retirement");
        let store = PhysicalStore::load(p.clone()).unwrap();
        store.create(record("acme", "g1")).unwrap();
        let intent = PreviousRetirement { vm_id: "logical-vm-1".into(), created_at: "2026-09-01T00:00:00Z".into(), system_identifier: "987654321".into(), deleted: false };
        assert!(store.record_previous_retirement("acme", "g1", intent.clone()).is_err());
        for (from, to, id) in [(PhysicalPhase::Intent, PhysicalPhase::Creating, None),
            (PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("candidate-2".into())),
            (PhysicalPhase::Candidate, PhysicalPhase::Seeding, None),
            (PhysicalPhase::Seeding, PhysicalPhase::Verified, None)] {
            store.advance("acme", "g1", from, to, id).unwrap();
        }
        assert!(store.record_previous_retirement("acme", "g1", intent.clone()).is_err());
        store.begin_standby_binding("acme", "g1", "0/121").unwrap();
        store.advance("acme", "g1", PhysicalPhase::StandbyBinding, PhysicalPhase::Standby, None).unwrap();
        assert!(store.record_previous_retirement("acme", "g1", PreviousRetirement { deleted: true, ..intent.clone() }).is_err());
        assert!(store.record_previous_retirement("acme", "stale", intent.clone()).is_err());
        assert!(store.record_previous_retirement("acme", "g1", PreviousRetirement { vm_id: "candidate-2".into(), ..intent.clone() }).is_err());
        store.record_previous_retirement("acme", "g1", intent.clone()).unwrap();
        let store = PhysicalStore::load(p.clone()).unwrap();
        assert_eq!(store.get("acme").unwrap().previous_retirement, Some(intent.clone()));
        assert!(store.begin_handoff("acme", "g1", "0/122").is_err());
        assert!(store.record_previous_retirement("acme", "g1", PreviousRetirement { created_at: "2026-10-04T00:00:00Z".into(), ..intent.clone() }).is_err());
        assert!(store.record_previous_retirement("acme", "g1", PreviousRetirement { system_identifier: "111".into(), ..intent.clone() }).is_err());
        store.record_previous_retirement("acme", "g1", PreviousRetirement { deleted: true, ..intent.clone() }).unwrap();
        let store = PhysicalStore::load(p.clone()).unwrap();
        assert!(store.get("acme").unwrap().previous_retirement.unwrap().deleted);
        assert!(store.owns_vm("logical-vm-1"));
        assert!(!store.is_candidate_vm("logical-vm-1"));
        assert!(store.is_candidate_vm("candidate-2"));
        assert!(store.record_previous_retirement("acme", "g1", intent).is_err());
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn handoff_authorization_survives_restart_before_fencing_and_finishes_once() {
        let p = path("authorization");
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        assert!(store.pending_handoffs().is_empty());
        assert!(store.authorize_handoff("acme", "stale", "candidate-1").is_err());
        store.authorize_handoff("acme", "g1", "candidate-1").unwrap();
        drop(store);
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        let pending = store.pending_handoffs();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].handoff_candidate.as_deref(), Some("candidate-1"));
        assert!(pending[0].fence.is_none());
        assert!(pending[0].handoff.is_none());
        assert!(store.authorize_handoff("acme", "g1", "candidate-2").is_err());
        assert!(store.complete_handoff("acme", "g1", "candidate-1").is_err());
        assert!(store.set_fence("acme", "g1", "unfencing", None).is_err());
        assert!(store.clear_fence("acme", "g1").is_err());
        let grant = PhysicalHandoffGrant { candidate_id: "candidate-1".into(), peer: "eu1".into(), barrier_lsn: "0/109".into() };
        assert!(store.grant_handoff("acme", "g1", PhysicalHandoffGrant { candidate_id: "candidate-2".into(), ..grant.clone() }).is_err());
        store.set_fence("acme", "g1", "ready", Some("0/109")).unwrap();
        store.grant_handoff("acme", "g1", grant).unwrap();
        assert!(store.complete_handoff("acme", "stale", "candidate-1").is_err());
        assert!(store.complete_handoff("acme", "g1", "candidate-2").is_err());
        store.complete_handoff("acme", "g1", "candidate-1").unwrap();
        drop(store);
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.authorize_handoff("acme", "g1", "candidate-1").unwrap();
        store.complete_handoff("acme", "g1", "candidate-1").unwrap();
        assert!(store.pending_handoffs().is_empty());
        assert!(store.has_grant_for_source_vm("acme", "source-vm-1"));
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn failed_authorization_persistence_does_not_arm_recovery() {
        let dir = path("authorization-failure"); std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("source.json"); let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        std::fs::remove_file(p).unwrap(); std::fs::remove_dir(dir).unwrap();
        assert!(store.authorize_handoff("acme", "g1", "candidate-1").is_err());
        assert!(store.pending_handoffs().is_empty());
        assert!(store.get("acme").unwrap().handoff_candidate.is_none());
    }

    #[test]
    fn physical_unfence_invalidates_barrier_and_cannot_undo_grant() {
        let p = path("physical-unfence");
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        store.set_fence("acme", "g1", "ready", Some("0/123")).unwrap();
        assert!(store.clear_fence("acme", "g1").is_err());
        assert!(store.set_fence("acme", "stale", "unfencing", None).is_err());
        store.set_fence("acme", "g1", "unfencing", None).unwrap();
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        assert_eq!(store.get("acme").unwrap().fence.unwrap().barrier_lsn, None);
        store.clear_fence("acme", "g1").unwrap();
        assert!(PhysicalSourceStore::load(p.clone()).unwrap().get("acme").unwrap().fence.is_none());
        store.set_fence("acme", "g1", "ready", Some("0/456")).unwrap();
        store.grant_handoff("acme", "g1", PhysicalHandoffGrant {
            candidate_id: "candidate-1".into(), peer: "eu1".into(), barrier_lsn: "0/456".into(),
        }).unwrap();
        assert!(store.set_fence("acme", "g1", "unfencing", None).is_err());
        assert!(store.clear_fence("acme", "g1").is_err());
        assert_eq!(store.get("acme").unwrap().fence.unwrap().barrier_lsn.as_deref(), Some("0/456"));
        std::fs::remove_file(p).unwrap();
    }

    fn activate(store: &PhysicalStore, generation: &str, candidate: &str, barrier: &str) -> PhysicalRecord {
        store.advance("acme", generation, PhysicalPhase::Intent, PhysicalPhase::Creating, None).unwrap();
        store.advance("acme", generation, PhysicalPhase::Creating, PhysicalPhase::Candidate, Some(candidate.into())).unwrap();
        store.advance("acme", generation, PhysicalPhase::Candidate, PhysicalPhase::Seeding, None).unwrap();
        store.advance("acme", generation, PhysicalPhase::Seeding, PhysicalPhase::Verified, None).unwrap();
        store.begin_handoff("acme", generation, barrier).unwrap();
        for (from, to) in [(PhysicalPhase::Prepared, PhysicalPhase::Promoting),
            (PhysicalPhase::Promoting, PhysicalPhase::Promoted), (PhysicalPhase::Promoted, PhysicalPhase::Binding),
            (PhysicalPhase::Binding, PhysicalPhase::Activated)] {
            store.advance("acme", generation, from, to, None).unwrap();
        }
        store.get("acme").unwrap()
    }
    #[test]
    fn roundtrip_is_private() {
        let p = path("roundtrip");
        let store = PhysicalStore::load(p.clone()).unwrap();
        store.create(record("acme", "g1")).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(PhysicalStore::load(p.clone()).unwrap().list(), store.list());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn physical_renames_are_durable_preserve_identity_and_reject_collisions() {
        let candidate_path = path("rename-candidate");
        let candidates = PhysicalStore::load(candidate_path.clone()).unwrap();
        let original = candidates.create(record("old_db", "g1")).unwrap();
        candidates.rename_database("old_db", "new_db").unwrap();
        candidates.rename_database("old_db", "new_db").unwrap();
        let renamed = PhysicalStore::load(candidate_path.clone()).unwrap().get("new_db").unwrap();
        assert_eq!(renamed.generation, original.generation);
        assert_eq!(renamed.slot, original.slot);
        assert_eq!(renamed.previous_vm_id, original.previous_vm_id);
        candidates.create(record("occupied", "g2")).unwrap();
        assert!(candidates.rename_database("new_db", "occupied").is_err());
        assert!(candidates.get("new_db").is_some());

        let source_path = path("rename-source");
        let sources = PhysicalSourceStore::load(source_path.clone()).unwrap();
        let original = sources.create(source("old_db", "sg1")).unwrap();
        sources.rename_database("old_db", "new_db").unwrap();
        sources.rename_database("old_db", "new_db").unwrap();
        let renamed = PhysicalSourceStore::load(source_path.clone()).unwrap().get("new_db").unwrap();
        assert_eq!(renamed.generation, original.generation);
        assert_eq!(renamed.slot, original.slot);
        assert_eq!(renamed.source_vm_id, original.source_vm_id);
        let mut occupied = source("occupied", "sg2");
        occupied.source_vm_id = "source-vm-2".into();
        sources.create(occupied).unwrap();
        assert!(sources.rename_database("new_db", "occupied").is_err());
        assert!(sources.get("new_db").is_some());
        let _ = std::fs::remove_file(candidate_path);
        let _ = std::fs::remove_file(source_path);
    }

    #[test]
    fn malformed_load_fails() {
        let p = path("malformed"); std::fs::write(&p, b"not json").unwrap();
        assert!(PhysicalStore::load(p.clone()).is_err()); let _ = std::fs::remove_file(p);
    }
    #[test]
    fn failed_persistence_does_not_change_memory() {
        let p = path("missing").join("records.json");
        let store = PhysicalStore::load(p).unwrap();
        assert!(store.create(record("acme", "g1")).is_err());
        assert!(!store.reserves_database("acme"));
    }
    #[test]
    fn stale_and_reordered_advances_fail() {
        let p = path("cas"); let store = PhysicalStore::load(p.clone()).unwrap(); store.create(record("acme", "g1")).unwrap();
        assert!(store.advance("acme", "old", PhysicalPhase::Intent, PhysicalPhase::Candidate, None).is_err());
        assert!(store.advance("acme", "g1", PhysicalPhase::Intent, PhysicalPhase::Seeding, Some("candidate-1".into())).is_err());
        store.advance("acme", "g1", PhysicalPhase::Intent, PhysicalPhase::Creating, None).unwrap();
        store.advance("acme", "g1", PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("candidate-1".into())).unwrap();
        assert!(store.advance("acme", "g1", PhysicalPhase::Intent, PhysicalPhase::Candidate, None).is_err()); let _ = std::fs::remove_file(p);
    }
    #[test]
    fn ownership_survives_errors_and_restart() {
        let p = path("owner"); let store = PhysicalStore::load(p.clone()).unwrap(); store.create(record("acme", "g1")).unwrap();
        store.advance("acme", "g1", PhysicalPhase::Intent, PhysicalPhase::Creating, None).unwrap();
        store.advance("acme", "g1", PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("candidate-1".into())).unwrap();
        store.set_error("acme", "g1", Some("seed interrupted".into())).unwrap();
        let loaded = PhysicalStore::load(p.clone()).unwrap();
        assert!(loaded.owns_vm("candidate-1"));
        assert!(loaded.owns_vm("logical-vm-1"));
        assert!(loaded.reserves_database("acme"));
        let resumed = loaded.create(record("acme", "g1")).unwrap();
        assert_eq!(resumed.phase, PhysicalPhase::Candidate);
        assert_eq!(resumed.candidate_id.as_deref(), Some("candidate-1"));
        assert!(loaded.create(record("other", "g1")).is_err());
        let _ = std::fs::remove_file(p);
    }
    #[test]
    fn reseed_archives_all_old_vm_ownership_and_standby_branch_reloads() {
        let p = path("reseed-standby"); let store = PhysicalStore::load(p.clone()).unwrap();
        store.create(record("acme", "g1")).unwrap();
        for (from, to, id) in [(PhysicalPhase::Intent, PhysicalPhase::Creating, None),
            (PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("failed-candidate".into())),
            (PhysicalPhase::Candidate, PhysicalPhase::Seeding, None), (PhysicalPhase::Seeding, PhysicalPhase::Verified, None)] {
            store.advance("acme", "g1", from, to, id).unwrap();
        }
        let mut next = record("acme", "g2"); next.predecessor = Some("g1".into());
        store.create_reseed(next.clone(), "g1", "logical-vm-1").unwrap();
        assert_eq!(store.create_reseed(next, "g1", "logical-vm-1").unwrap().generation, "g2");
        for (from, to, id) in [(PhysicalPhase::Intent, PhysicalPhase::Creating, None),
            (PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("fresh-candidate".into())),
            (PhysicalPhase::Candidate, PhysicalPhase::Seeding, None), (PhysicalPhase::Seeding, PhysicalPhase::Verified, None)] {
            store.advance("acme", "g2", from, to, id).unwrap();
        }
        assert!(store.begin_standby_binding("acme", "stale", "0/20").is_err());
        store.begin_standby_binding("acme", "g2", "0/20").unwrap();
        assert!(store.begin_handoff("acme", "g2", "0/21").is_err());
        let mut third = record("acme", "g3"); third.predecessor = Some("g2".into());
        assert!(store.create_reseed(third.clone(), "g2", "logical-vm-1").is_err());
        store.advance("acme", "g2", PhysicalPhase::StandbyBinding, PhysicalPhase::Standby, None).unwrap();
        assert!(store.create_reseed(third, "g2", "logical-vm-1").is_err());
        let loaded = PhysicalStore::load(p.clone()).unwrap();
        assert_eq!(loaded.get("acme").unwrap().phase, PhysicalPhase::Standby);
        assert!(loaded.owns_vm("logical-vm-1") && loaded.owns_vm("failed-candidate") && loaded.owns_vm("fresh-candidate"));
        loaded.begin_handoff("acme", "g2", "0/21").unwrap();
        assert_eq!(loaded.get("acme").unwrap().phase, PhysicalPhase::Prepared);
        let _ = std::fs::remove_file(p);
    }
    #[test]
    fn source_reseed_retains_identity_and_rejects_unrelated_vm_reuse() {
        let p = path("source-reseed"); let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        assert!(store.create(source("other", "g2")).is_err());
        let mut next = source("acme", "g2"); next.predecessor = Some("g1".into());
        let mut changed = next.clone(); changed.system_identifier = "1234".into();
        assert!(store.create_reseed(changed, "g1").is_err());
        store.create_reseed(next.clone(), "g1").unwrap();
        store.create_reseed(next, "g1").unwrap();
        let loaded = PhysicalSourceStore::load(p.clone()).unwrap();
        assert_eq!(loaded.get("acme").unwrap().generation, "g2");
        let mut third = source("acme", "g3"); third.predecessor = Some("g2".into());
        loaded.create_reseed(third, "g2").unwrap();
        assert_eq!(PhysicalSourceStore::load(p.clone()).unwrap().get("acme").unwrap().generation, "g3");
        let _ = std::fs::remove_file(p);
    }
    #[test]
    fn journal_rejects_unrelated_unfinished_history() {
        let old = source("acme", "g1");
        let mut next = source("acme", "g2"); next.predecessor = Some("g1".into());
        assert!(source_journal(vec![next.clone()], vec![old.clone()]).is_ok());
        next.predecessor = None;
        assert!(source_journal(vec![next], vec![old]).is_err());
        let old = record("acme", "g1");
        let mut next = record("acme", "g2"); next.predecessor = Some("g1".into());
        assert!(candidate_journal(vec![next.clone()], vec![old.clone()]).is_ok());
        next.source_node = "unrelated-peer".into();
        assert!(candidate_journal(vec![next], vec![old]).is_err());
    }
    #[test]
    fn hostile_values_are_rejected() {
        let p = path("hostile"); let store = PhysicalStore::load(p.clone()).unwrap();
        let mut r = record("../acme", "g1"); assert!(store.create(r.clone()).is_err());
        r = record("acme", "../g1"); r.candidate_name = PhysicalRecord::candidate_name(&r.generation); assert!(store.create(r).is_err());
        let mut r = record("acme", "g1"); r.candidate_name = "pg-acme".into(); assert!(store.create(r).is_err()); let _ = std::fs::remove_file(p);
    }
    #[test]
    fn concurrent_duplicate_create_has_one_winner() {
        let p = path("concurrent"); let store = Arc::new(PhysicalStore::load(p.clone()).unwrap());
        std::thread::scope(|scope| { for generation in ["g1", "g2"] { let store = Arc::clone(&store); scope.spawn(move || { let _ = store.create(record("acme", generation)); }); } });
        assert_eq!(store.list().len(), 1); let _ = std::fs::remove_file(p);
    }
    #[test]
    fn handoff_grant_is_irrevocable_idempotent_and_restart_safe() {
        let p = path("grant"); let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        let grant = PhysicalHandoffGrant { candidate_id: "candidate-1".into(), peer: "eu1".into(), barrier_lsn: "0/16B6C50".into() };
        store.grant_handoff("acme", "g1", grant.clone()).unwrap();
        store.grant_handoff("acme", "g1", grant.clone()).unwrap();
        assert!(store.grant_handoff("acme", "g1", PhysicalHandoffGrant { candidate_id: "candidate-2".into(), ..grant.clone() }).is_err());
        assert_eq!(PhysicalSourceStore::load(p.clone()).unwrap().get("acme").unwrap().handoff, Some(grant));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn candidate_handoff_requires_a_durable_fixed_barrier_at_every_phase() {
        let p = path("candidate-handoff");
        let store = PhysicalStore::load(p.clone()).unwrap();
        store.create(record("acme", "g1")).unwrap();
        assert!(store.begin_handoff("acme", "g1", "0/ABC").is_err());
        store.advance("acme", "g1", PhysicalPhase::Intent, PhysicalPhase::Creating, None).unwrap();
        store.advance("acme", "g1", PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("candidate-1".into())).unwrap();
        store.advance("acme", "g1", PhysicalPhase::Candidate, PhysicalPhase::Seeding, None).unwrap();
        store.advance("acme", "g1", PhysicalPhase::Seeding, PhysicalPhase::Verified, None).unwrap();
        assert!(!store.get("acme").unwrap().handoff_started());
        assert!(store.advance("acme", "g1", PhysicalPhase::Verified, PhysicalPhase::Prepared, None).is_err());
        for bad in ["/", "1/", "/A", "1/100000000", "G/1"] {
            assert!(store.begin_handoff("acme", "g1", bad).is_err());
        }
        assert!(store.begin_handoff("acme", "stale", "0/ABC").is_err());
        store.begin_handoff("acme", "g1", "0/ABC").unwrap();
        for (from, to) in [(PhysicalPhase::Prepared, PhysicalPhase::Promoting),
            (PhysicalPhase::Promoting, PhysicalPhase::Promoted), (PhysicalPhase::Promoted, PhysicalPhase::Binding),
            (PhysicalPhase::Binding, PhysicalPhase::Activated)] {
            let restarted = PhysicalStore::load(p.clone()).unwrap();
            assert_eq!(restarted.begin_handoff("acme", "g1", "0/ABC").unwrap().phase, from);
            assert!(restarted.begin_handoff("acme", "g1", "0/ABD").is_err());
            restarted.advance("acme", "g1", from, to, None).unwrap();
        }
        let mut corrupt = PhysicalStore::load(p.clone()).unwrap().get("acme").unwrap();
        corrupt.handoff_barrier = None;
        std::fs::write(&p, serde_json::to_vec(&vec![corrupt]).unwrap()).unwrap();
        assert!(PhysicalStore::load(p.clone()).is_err());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn failed_grant_persistence_keeps_journal_open() {
        let dir = path("grant-fail"); std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("source.json"); let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        std::fs::remove_file(&p).unwrap(); std::fs::remove_dir(&dir).unwrap();
        let grant = PhysicalHandoffGrant { candidate_id: "candidate-1".into(), peer: "eu1".into(), barrier_lsn: "0/16B6C50".into() };
        assert!(store.grant_handoff("acme", "g1", grant).is_err());
        assert!(store.get("acme").unwrap().handoff.is_none());
    }

    #[test]
    fn bounded_journals_support_three_identity_bound_handoffs() {
        let us_source_path = path("three-us-source"); let us_candidate_path = path("three-us-candidate");
        let eu_source_path = path("three-eu-source"); let eu_candidate_path = path("three-eu-candidate");

        // Deployed legacy arrays: us3 U0 -> eu1 E1, replacing logical E0.
        let mut g1s = source("acme", "g1"); g1s.source_vm_id = "u0".into(); g1s.peer = "eu1".into();
        let mut g1c = record("acme", "g1"); g1c.previous_vm_id = Some("e0".into()); g1c.source_node = "us3".into(); g1c.source_vm_id = "u0".into();
        std::fs::write(&us_source_path, serde_json::to_vec(&vec![g1s]).unwrap()).unwrap();
        std::fs::write(&eu_candidate_path, serde_json::to_vec(&vec![g1c]).unwrap()).unwrap();
        let us_source = PhysicalSourceStore::load(us_source_path.clone()).unwrap();
        let eu_candidate = PhysicalStore::load(eu_candidate_path.clone()).unwrap();
        us_source.grant_handoff("acme", "g1", PhysicalHandoffGrant { candidate_id: "e1".into(), peer: "eu1".into(), barrier_lsn: "0/101".into() }).unwrap();
        let g1_activation = activate(&eu_candidate, "g1", "e1", "0/101");
        assert!(eu_candidate.advance("acme", "g0", PhysicalPhase::Intent, PhysicalPhase::Creating, None).is_err());

        // eu1 E1 -> us3 U1. eu1 has no prior source; us3 has no prior candidate.
        let eu_source = PhysicalSourceStore::load(eu_source_path.clone()).unwrap();
        let mut g2s = source("acme", "g2"); g2s.predecessor = Some("g1".into()); g2s.source_vm_id = "e1".into(); g2s.peer = "us3".into();
        eu_source.create_successor(g2s, &g1_activation, "e1").unwrap();
        eu_source.grant_handoff("acme", "g2", PhysicalHandoffGrant { candidate_id: "u1".into(), peer: "us3".into(), barrier_lsn: "0/202".into() }).unwrap();
        let us_candidate = PhysicalStore::load(us_candidate_path.clone()).unwrap();
        let mut g2c = record("acme", "g2"); g2c.predecessor = Some("g1".into()); g2c.previous_vm_id = Some("u0".into()); g2c.source_node = "eu1".into(); g2c.source_vm_id = "e1".into();
        us_candidate.create_successor(g2c.clone(), &us_source.get("acme").unwrap(), "u0").unwrap();
        assert_eq!(us_candidate.create_successor(g2c, &us_source.get("acme").unwrap(), "u0").unwrap().phase, PhysicalPhase::Intent);
        let g2_activation = activate(&us_candidate, "g2", "u1", "0/202");

        // us3 U1 -> eu1 E2. Both old current operations are archived atomically.
        let us_source = PhysicalSourceStore::load(us_source_path.clone()).unwrap();
        let mut g3s = source("acme", "g3"); g3s.predecessor = Some("g2".into()); g3s.source_vm_id = "u1".into(); g3s.peer = "eu1".into();
        assert!(us_source.create_successor(g3s.clone(), &g2_activation, "stale-u0").is_err());
        us_source.create_successor(g3s, &g2_activation, "u1").unwrap();
        us_source.grant_handoff("acme", "g3", PhysicalHandoffGrant { candidate_id: "e2".into(), peer: "eu1".into(), barrier_lsn: "0/303".into() }).unwrap();
        let mut g3_retry = source("acme", "g3"); g3_retry.predecessor = Some("g2".into()); g3_retry.source_vm_id = "u1".into(); g3_retry.peer = "eu1".into();
        assert!(us_source.create_successor(g3_retry, &g2_activation, "u1").unwrap().handoff.is_some());
        let eu_candidate = PhysicalStore::load(eu_candidate_path.clone()).unwrap();
        let mut g3c = record("acme", "g3"); g3c.predecessor = Some("g2".into()); g3c.previous_vm_id = Some("e1".into()); g3c.source_node = "us3".into(); g3c.source_vm_id = "u1".into();
        let g2_source = PhysicalSourceStore::load(eu_source_path.clone()).unwrap().get("acme").unwrap();
        let mut wrong = g3c.clone(); wrong.predecessor = Some("g1".into());
        assert!(eu_candidate.create_successor(wrong, &g2_source, "e1").is_err());
        eu_candidate.create_successor(g3c, &g2_source, "e1").unwrap();
        assert!(eu_candidate.advance("acme", "g1", PhysicalPhase::Activated, PhysicalPhase::Intent, None).is_err());
        assert!(eu_candidate.advance("acme", "g3", PhysicalPhase::Intent, PhysicalPhase::Creating, Some("e1".into())).is_err());

        let us_source = PhysicalSourceStore::load(us_source_path.clone()).unwrap();
        assert!(us_source.has_grant_for_source_vm("acme", "u0"));
        assert!(us_source.has_grant_for_source_vm("acme", "u1"));
        assert!(!us_source.has_grant_for_source_vm("acme", "e2"));
        assert!(us_source.owns_vm("u0") && us_source.owns_vm("u1"));
        assert!(eu_candidate.owns_vm("e0") && eu_candidate.owns_vm("e1"));
        for p in [us_source_path, us_candidate_path, eu_source_path, eu_candidate_path] { let _ = std::fs::remove_file(p); }
    }

    fn standby(store: &PhysicalStore, generation: &str, candidate: &str) {
        store.create(record("acme", generation)).unwrap();
        for (from, to, id) in [
            (PhysicalPhase::Intent, PhysicalPhase::Creating, None),
            (
                PhysicalPhase::Creating,
                PhysicalPhase::Candidate,
                Some(candidate.into()),
            ),
            (PhysicalPhase::Candidate, PhysicalPhase::Seeding, None),
            (PhysicalPhase::Seeding, PhysicalPhase::Verified, None),
        ] {
            store.advance("acme", generation, from, to, id).unwrap();
        }
    }

    #[test]
    fn forced_promotion_starts_only_from_bound_standby_and_is_idempotent() {
        let p = path("forced");
        let store = PhysicalStore::load(p.clone()).unwrap();
        standby(&store, "g1", "candidate-1");
        // Verified is not yet bound: forcing it would promote an unserved VM.
        assert!(
            store
                .begin_forced_promotion("acme", "g1", "0/AB", "us5 lost")
                .is_err()
        );
        store.begin_standby_binding("acme", "g1", "0/A0").unwrap();
        assert!(
            store
                .begin_forced_promotion("acme", "g1", "0/AB", "us5 lost")
                .is_err()
        );
        store
            .advance(
                "acme",
                "g1",
                PhysicalPhase::StandbyBinding,
                PhysicalPhase::Standby,
                None,
            )
            .unwrap();
        for (generation, lsn, reason) in [
            ("stale", "0/AB", "us5 lost"),
            ("g1", "G/1", "us5 lost"),
            ("g1", "0/AB", ""),
            ("g1", "0/AB", "line\nbreak"),
        ] {
            assert!(
                store
                    .begin_forced_promotion("acme", generation, lsn, reason)
                    .is_err()
            );
        }
        assert_eq!(store.get("acme").unwrap().phase, PhysicalPhase::Standby);
        let forced = store
            .begin_forced_promotion("acme", "g1", "0/AB", "us5 lost")
            .unwrap();
        assert_eq!(forced.phase, PhysicalPhase::Promoting);
        assert_eq!(forced.handoff_barrier.as_deref(), Some("0/AB"));
        assert!(forced.standby_lsn.is_none());
        let meta = forced.forced.clone().unwrap();
        assert_eq!(
            (meta.replay_lsn.as_str(), meta.reason.as_str()),
            ("0/AB", "us5 lost")
        );
        assert!(meta.at_unix > 0);
        // Retries resume the durable barrier at every later phase, across restart.
        for (from, to) in [
            (PhysicalPhase::Promoting, PhysicalPhase::Promoted),
            (PhysicalPhase::Promoted, PhysicalPhase::Binding),
            (PhysicalPhase::Binding, PhysicalPhase::Activated),
        ] {
            let restarted = PhysicalStore::load(p.clone()).unwrap();
            assert_eq!(
                restarted
                    .begin_forced_promotion("acme", "g1", "0/AB", "retry")
                    .unwrap(),
                restarted.get("acme").unwrap()
            );
            assert!(
                restarted
                    .begin_forced_promotion("acme", "g1", "0/AC", "us5 lost")
                    .is_err()
            );
            assert!(
                restarted
                    .begin_forced_promotion("acme", "stale", "0/AB", "us5 lost")
                    .is_err()
            );
            restarted.advance("acme", "g1", from, to, None).unwrap();
        }
        let done = PhysicalStore::load(p.clone()).unwrap().get("acme").unwrap();
        assert_eq!(done.phase, PhysicalPhase::Activated);
        assert_eq!(done.forced, Some(meta));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn forced_promotion_never_mixes_with_planned_handoff() {
        let p = path("forced-planned");
        let store = PhysicalStore::load(p.clone()).unwrap();
        standby(&store, "g1", "candidate-1");
        store.begin_standby_binding("acme", "g1", "0/A0").unwrap();
        store
            .advance(
                "acme",
                "g1",
                PhysicalPhase::StandbyBinding,
                PhysicalPhase::Standby,
                None,
            )
            .unwrap();
        store
            .begin_forced_promotion("acme", "g1", "0/AB", "us5 lost")
            .unwrap();
        // Not even the identical barrier lets a source grant adopt it.
        assert!(store.begin_handoff("acme", "g1", "0/AB").is_err());
        assert!(store.begin_handoff("acme", "g1", "0/AC").is_err());
        assert!(store.get("acme").unwrap().forced.is_some());

        let p2 = path("planned-forced");
        let planned = PhysicalStore::load(p2.clone()).unwrap();
        standby(&planned, "g1", "candidate-1");
        planned.begin_standby_binding("acme", "g1", "0/A0").unwrap();
        planned
            .advance(
                "acme",
                "g1",
                PhysicalPhase::StandbyBinding,
                PhysicalPhase::Standby,
                None,
            )
            .unwrap();
        planned.begin_handoff("acme", "g1", "0/AB").unwrap();
        assert!(
            planned
                .begin_forced_promotion("acme", "g1", "0/AB", "us5 lost")
                .is_err()
        );
        assert!(planned.get("acme").unwrap().forced.is_none());
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(p2);
    }

    #[test]
    fn forced_metadata_round_trips_and_old_journals_load() {
        let mut old = record("acme", "g1");
        let value = serde_json::to_value(&old).unwrap();
        assert!(
            value.get("forced").is_none(),
            "unforced records keep the old journal shape"
        );
        let p = path("forced-legacy");
        std::fs::write(
            &p,
            serde_json::to_vec(
                &serde_json::json!({"version": 1, "current": [value], "history": []}),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            PhysicalStore::load(p.clone())
                .unwrap()
                .get("acme")
                .unwrap()
                .forced,
            None
        );
        old.candidate_id = Some("candidate-1".into());
        old.phase = PhysicalPhase::Activated;
        old.handoff_barrier = Some("0/AB".into());
        old.forced = Some(ForcedPromotion {
            at_unix: 1_800_000_000,
            replay_lsn: "0/AB".into(),
            reason: "us5 lost".into(),
        });
        std::fs::write(&p, serde_json::to_vec(&vec![old.clone()]).unwrap()).unwrap();
        assert_eq!(
            PhysicalStore::load(p.clone()).unwrap().get("acme").unwrap(),
            old
        );
        let json = super::super::wire::PhysicalRecordJson::from(&old);
        assert_eq!(json.forced, old.forced);
        let peer: super::super::wire::PhysicalRecordJson = serde_json::from_value(serde_json::json!({
            "database": "acme", "generation": "g1", "phase": "standby", "candidate_id": null, "previous_vm_id": null,
            "source_vm_id": "source-vm-1", "last_error": null })).unwrap();
        assert!(peer.forced.is_none(), "an older peer's status still parses");
        for bad in [
            ForcedPromotion {
                replay_lsn: "0/AC".into(),
                ..old.forced.clone().unwrap()
            },
            ForcedPromotion {
                at_unix: 0,
                ..old.forced.clone().unwrap()
            },
        ] {
            let mut corrupt = old.clone();
            corrupt.forced = Some(bad);
            std::fs::write(&p, serde_json::to_vec(&vec![corrupt]).unwrap()).unwrap();
            assert!(PhysicalStore::load(p.clone()).is_err());
        }
        let mut prepared = old.clone();
        prepared.phase = PhysicalPhase::Prepared;
        std::fs::write(&p, serde_json::to_vec(&vec![prepared]).unwrap()).unwrap();
        assert!(
            PhysicalStore::load(p.clone()).is_err(),
            "a forced record cannot claim a source-fenced prepare"
        );
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn superseded_source_fence_is_permanent_and_blocks_handoff() {
        let p = path("superseded");
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        assert!(store.set_fence("acme", "stale", SUPERSEDED, None).is_err());
        assert!(
            store
                .set_fence("acme", "g1", SUPERSEDED, Some("0/1"))
                .is_err()
        );
        store.set_fence("acme", "g1", SUPERSEDED, None).unwrap();
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        assert!(store.get("acme").unwrap().superseded());
        store.set_fence("acme", "g1", SUPERSEDED, None).unwrap();
        for phase in ["unfencing", "intent", "ready"] {
            assert!(
                store
                    .set_fence(
                        "acme",
                        "g1",
                        phase,
                        if phase == "ready" { Some("0/2") } else { None }
                    )
                    .is_err()
            );
        }
        assert!(store.clear_fence("acme", "g1").is_err());
        assert!(
            store
                .authorize_handoff("acme", "g1", "candidate-1")
                .is_err()
        );
        assert!(
            store
                .grant_handoff(
                    "acme",
                    "g1",
                    PhysicalHandoffGrant {
                        candidate_id: "candidate-1".into(),
                        peer: "eu1".into(),
                        barrier_lsn: "0/2".into()
                    }
                )
                .is_err()
        );
        assert!(
            PhysicalSourceStore::load(p.clone())
                .unwrap()
                .get("acme")
                .unwrap()
                .superseded()
        );

        // A source whose planned handoff was authorized (but never granted)
        // before it vanished can still be superseded, and never resumes.
        let p2 = path("superseded-authorized");
        let store = PhysicalSourceStore::load(p2.clone()).unwrap();
        store.create(source("acme", "g1")).unwrap();
        store
            .authorize_handoff("acme", "g1", "candidate-1")
            .unwrap();
        store.set_fence("acme", "g1", "intent", None).unwrap();
        store.set_fence("acme", "g1", SUPERSEDED, None).unwrap();
        assert!(store.set_fence("acme", "g1", "ready", Some("0/2")).is_err());
        assert!(
            store
                .grant_handoff(
                    "acme",
                    "g1",
                    PhysicalHandoffGrant {
                        candidate_id: "candidate-1".into(),
                        peer: "eu1".into(),
                        barrier_lsn: "0/2".into()
                    }
                )
                .is_err()
        );
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(p2);
    }

    #[test]
    fn a_forced_promotion_is_rebuilt_and_handed_back_through_successors() {
        let (src5_p, cand4_p, src4_p, cand5_p) = (path("forced-src5"), path("forced-cand4"), path("forced-src4"), path("forced-cand5"));
        // us5 U5 is the bootstrap writer; us4 C4 its bound standby.
        let src5 = PhysicalSourceStore::load(src5_p.clone()).unwrap();
        let mut g1s = source("acme", "g1"); g1s.source_vm_id = "u5".into(); g1s.peer = "us4".into();
        src5.create(g1s).unwrap();
        let cand4 = PhysicalStore::load(cand4_p.clone()).unwrap();
        let mut g1c = record("acme", "g1"); g1c.previous_vm_id = Some("l4".into()); g1c.source_node = "us5".into(); g1c.source_vm_id = "u5".into();
        cand4.create(g1c).unwrap();
        for (from, to, id) in [(PhysicalPhase::Intent, PhysicalPhase::Creating, None), (PhysicalPhase::Creating, PhysicalPhase::Candidate, Some("c4".into())),
            (PhysicalPhase::Candidate, PhysicalPhase::Seeding, None), (PhysicalPhase::Seeding, PhysicalPhase::Verified, None)] {
            cand4.advance("acme", "g1", from, to, id).unwrap();
        }
        cand4.begin_standby_binding("acme", "g1", "0/10").unwrap();
        cand4.advance("acme", "g1", PhysicalPhase::StandbyBinding, PhysicalPhase::Standby, None).unwrap();

        // us5 is lost; us4 force-promotes C4. us4's new source G2 needs no grant.
        cand4.begin_forced_promotion("acme", "g1", "0/20", "us5 lost").unwrap();
        for (from, to) in [(PhysicalPhase::Promoting, PhysicalPhase::Promoted), (PhysicalPhase::Promoted, PhysicalPhase::Binding), (PhysicalPhase::Binding, PhysicalPhase::Activated)] {
            cand4.advance("acme", "g1", from, to, None).unwrap();
        }
        let forced = cand4.get("acme").unwrap();
        let src4 = PhysicalSourceStore::load(src4_p.clone()).unwrap();
        let mut g2s = source("acme", "g2"); g2s.predecessor = Some("g1".into()); g2s.source_vm_id = "c4".into(); g2s.peer = "us5".into();
        src4.create_successor(g2s, &forced, "c4").unwrap();

        // us5 returns. Until it records who superseded it, nothing can rebuild there.
        let cand5 = PhysicalStore::load(cand5_p.clone()).unwrap();
        let mut g2c = record("acme", "g2"); g2c.predecessor = Some("g1".into()); g2c.previous_vm_id = Some("u5".into()); g2c.source_node = "us4".into(); g2c.source_vm_id = "c4".into();
        assert!(cand5.create_successor(g2c.clone(), &src5.get("acme").unwrap(), "u5").is_err(), "a live source proves no replacement");
        let by = |candidate: &str| Some(PhysicalSupersession { generation: "g1".into(), candidate_id: candidate.into() });
        src5.supersede("acme", "g1", by("c4")).unwrap();
        src5.supersede("acme", "g1", by("c4")).unwrap();
        src5.supersede("acme", "g1", None).unwrap();
        assert!(src5.supersede("acme", "g1", by("c9")).is_err(), "a supersession never changes its candidate");
        let src5 = PhysicalSourceStore::load(src5_p.clone()).unwrap();
        let fenced = src5.get("acme").unwrap();
        assert!(fenced.superseded() && fenced.handoff.is_none());
        assert_eq!(fenced.replaced_by(), Some(("us4", "c4")));
        assert_eq!(src5.replaced_source("acme", "u5").map(|r| r.generation), Some("g1".into()));
        assert!(src5.replaced_source("acme", "c4").is_none() && src5.replaced_source("other", "u5").is_none());

        // A successor naming any other writer, peer or binding is refused.
        let mut wrong_vm = g2c.clone(); wrong_vm.source_vm_id = "c9".into();
        let mut wrong_peer = g2c.clone(); wrong_peer.source_node = "us1".into();
        assert!(cand5.create_successor(wrong_vm, &fenced, "u5").is_err());
        assert!(cand5.create_successor(wrong_peer, &fenced, "u5").is_err());
        assert!(cand5.create_successor(g2c.clone(), &fenced, "stale").is_err());
        cand5.create_successor(g2c.clone(), &fenced, "u5").unwrap();
        assert_eq!(cand5.create_successor(g2c, &fenced, "u5").unwrap().phase, PhysicalPhase::Intent, "retry is idempotent");

        // Planned handoff back to a new us5 VM N5: us5's next source replaces the superseded one.
        let g2_activation = activate(&cand5, "g2", "n5", "0/30");
        src4.grant_handoff("acme", "g2", PhysicalHandoffGrant { candidate_id: "n5".into(), peer: "us5".into(), barrier_lsn: "0/30".into() }).unwrap();
        let mut g3s = source("acme", "g3"); g3s.predecessor = Some("g2".into()); g3s.source_vm_id = "n5".into(); g3s.peer = "us4".into();
        src5.create_successor(g3s, &g2_activation, "n5").unwrap();
        let src5 = PhysicalSourceStore::load(src5_p.clone()).unwrap();
        assert_eq!(src5.get("acme").unwrap().generation, "g3");
        assert_eq!(src5.replaced_source("acme", "u5").and_then(|r| r.replaced_by().map(|(p, c)| (p.to_owned(), c.to_owned()))),
            Some(("us4".into(), "c4".into())), "the superseded source stays provable from history");
        assert!(src5.owns_vm("u5") && src5.owns_vm("n5"));
        for p in [src5_p, cand4_p, src4_p, cand5_p] { let _ = std::fs::remove_file(p); }
    }

    #[test]
    fn a_supersession_without_its_candidate_proves_no_replacement() {
        let p = path("superseded-anonymous");
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        let mut g1s = source("acme", "g1"); g1s.source_vm_id = "u5".into(); g1s.peer = "us4".into();
        store.create(g1s).unwrap();
        // Recorded by an older binary (fence only), or the peer named no candidate.
        store.set_fence("acme", "g1", SUPERSEDED, None).unwrap();
        store.supersede("acme", "g1", Some(PhysicalSupersession { generation: "g1".into(), candidate_id: "c4".into() })).unwrap();
        let fenced = store.get("acme").unwrap();
        assert!(fenced.superseded() && fenced.superseded_by.is_none(), "an anonymous supersession stays anonymous");
        assert!(fenced.replaced_by().is_none() && store.replaced_source("acme", "u5").is_none());
        let cand = PhysicalStore::load(path("superseded-anonymous-cand")).unwrap();
        let mut g2c = record("acme", "g2"); g2c.predecessor = Some("g1".into()); g2c.previous_vm_id = Some("u5".into()); g2c.source_node = "us4".into(); g2c.source_vm_id = "c4".into();
        assert!(cand.create_successor(g2c, &fenced, "u5").is_err());

        // A candidate of another generation proves nothing about this one.
        let mut other = source("acme", "g1"); other.superseded_by = Some(PhysicalSupersession { generation: "g0".into(), candidate_id: "c4".into() });
        other.fence = Some(PhysicalFence { phase: SUPERSEDED.into(), barrier_lsn: None });
        assert!(other.replaced_by().is_none());
        // Only a superseded source may name a superseding candidate; the journal shape is unchanged without one.
        let mut unfenced = source("acme", "g1"); unfenced.superseded_by = other.superseded_by.clone();
        assert!(validate_source(&unfenced).is_err());
        assert!(serde_json::to_value(source("acme", "g1")).unwrap().get("superseded_by").is_none());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn failed_successor_persistence_preserves_current_ownership() {
        let dir = path("successor-fail"); std::fs::create_dir_all(&dir).unwrap(); let p = dir.join("source.json");
        let store = PhysicalSourceStore::load(p.clone()).unwrap();
        let mut old = source("acme", "g1"); old.source_vm_id = "u0".into(); old.peer = "eu1".into(); store.create(old).unwrap();
        store.grant_handoff("acme", "g1", PhysicalHandoffGrant { candidate_id: "e1".into(), peer: "eu1".into(), barrier_lsn: "0/1".into() }).unwrap();
        let mut incoming = record("acme", "g2"); incoming.predecessor = Some("g1".into()); incoming.source_node = "eu1".into(); incoming.source_vm_id = "e1".into(); incoming.candidate_id = Some("u1".into()); incoming.phase = PhysicalPhase::Activated; incoming.handoff_barrier = Some("0/2".into());
        let mut next = source("acme", "g3"); next.predecessor = Some("g2".into()); next.source_vm_id = "u1".into();
        std::fs::remove_file(&p).unwrap(); std::fs::remove_dir(&dir).unwrap();
        assert!(store.create_successor(next, &incoming, "u1").is_err());
        assert_eq!(store.get("acme").unwrap().generation, "g1");
        assert!(store.owns_vm("u0") && !store.owns_vm("u1"));
    }
}
