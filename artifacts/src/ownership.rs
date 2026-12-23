//! Ownership and revocation of newly published company blobs. Existing blobs
//! are never retrospectively assigned to a company. Sharing is sticky because
//! removing a reference cannot prove that its consumer discarded every copy.

use crate::{Digest, Error, Result, remote::{Cond, Fetched, Remote}};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, sync::{Arc, Mutex}};

const PREFIX: &str = "company-blobs/";

pub const RETENTION_SECONDS: u64 = 7 * 24 * 60 * 60;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tombstone {
    pub owner: String,
    pub requested_at: u64,
    pub purge_after: u64,
    #[serde(default)]
    pub immediate: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub digest: Digest,
    pub owner: Option<String>,
    pub consumers: BTreeSet<String>,
    pub pending: BTreeSet<String>,
    pub caches: BTreeSet<String>,
    pub cleared_caches: BTreeSet<String>,
    #[serde(default)]
    pub conflicted_caches: BTreeSet<String>,
    pub revoked: bool,
    pub remote_erased: bool,
    #[serde(default)]
    pub tombstone: Option<Tombstone>,
    /// This owns an exclusion, never any pre-existing bytes. Purge may only
    /// verify absence, not delete content discovered after admission.
    #[serde(default)]
    pub absence_fence: bool,
    #[serde(default)]
    pub absence_conflicted: bool,
}

impl Record {
    pub fn exclusive(&self, owner: &str) -> bool {
        !self.absence_conflicted && self.owner.as_deref() == Some(owner) && self.consumers.iter().all(|consumer| consumer == owner)
    }
    pub fn complete(&self) -> bool {
        !self.absence_conflicted && self.revoked && self.remote_erased && self.pending.is_empty()
            && self.conflicted_caches.is_empty() && self.caches.is_subset(&self.cleared_caches)
    }
}

#[derive(Clone)]
pub struct Ledger {
    remote: Remote,
}

pub struct Lease {
    ledger: Ledger,
    digest: Digest,
    id: String,
}

/// Read leases live until the HTTP response body is consumed or dropped. A
/// process crash leaves a durable blocker rather than an invented receipt.
pub struct ReadLease(Option<Lease>);

impl Drop for ReadLease {
    fn drop(&mut self) {
        if let Some(lease) = self.0.take() {
            tokio::spawn(async move {
                if let Err(error) = lease.finish().await {
                    tracing::warn!(%error, "artifact read receipt remains unconfirmed");
                }
            });
        }
    }
}

pub struct RequestScope {
    pub owner: Option<String>,
    pub reads: Mutex<Vec<ReadLease>>,
}

tokio::task_local! {
    pub static REQUEST: Arc<RequestScope>;
}

pub fn current_owner() -> Option<String> {
    REQUEST.try_with(|scope| scope.owner.clone()).ok().flatten()
}

pub fn keep_read(lease: Option<Lease>) {
    let Some(lease) = lease else { return; };
    let guard = ReadLease(Some(lease));
    // Non-HTTP consumers are unattributed and therefore make the blob shared.
    // They cannot authorize erasure even after this short-lived guard closes.
    let mut guard = Some(guard);
    let _ = REQUEST.try_with(|scope| scope.reads.lock().expect("artifact read leases").push(guard.take().unwrap()));
}

pub fn nonce() -> Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|source| Error::Io { context: "artifact ownership ID".into(), source })?;
    Ok(hex::encode(bytes))
}

impl Ledger {
    pub fn new(remote: Remote) -> Self { Self { remote } }

    fn key(digest: &Digest) -> String { format!("{PREFIX}{digest}.json") }

    fn revocation_key(owner: &str) -> Result<String> {
        Digest::parse(owner)?;
        Ok(format!("company-revocations/{owner}"))
    }

    pub async fn owner_revoked(&self, owner: &str) -> Result<bool> {
        Ok(self.remote.head(&Self::revocation_key(owner)?).await?.is_some())
    }

    pub async fn revoke_owner(&self, owner: &str) -> Result<()> {
        match self.remote.put(&Self::revocation_key(owner)?, b"revoked\n".to_vec(), Cond::IfAbsent).await {
            Ok(_) | Err(Error::PreconditionFailed(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn read(&self, digest: &Digest) -> Result<Option<(Record, String)>> {
        match self.remote.get(&Self::key(digest), None).await? {
            Fetched::NotFound => Ok(None),
            Fetched::Found { body, etag } => {
                let record: Record = serde_json::from_slice(&body)
                    .map_err(|_| Error::Remote("invalid artifact ownership record".into()))?;
                if record.digest != *digest || record.owner.as_ref().is_some_and(|owner| Digest::parse(owner).is_err()) {
                    return Err(Error::Remote("artifact ownership identity mismatch".into()));
                }
                if (record.absence_fence && record.tombstone.is_none()) || record.tombstone.as_ref().is_some_and(|t| record.owner.as_deref() != Some(t.owner.as_str())
                    || if t.immediate { t.purge_after != t.requested_at } else { t.purge_after < t.requested_at.saturating_add(RETENTION_SECONDS) }) {
                    return Err(Error::Remote("invalid artifact retention receipt".into()));
                }
                Ok(Some((record, etag)))
            }
            Fetched::NotModified => Err(Error::Remote("ownership inventory returned no record".into())),
        }
    }

    pub async fn get(&self, digest: &Digest) -> Result<Option<Record>> {
        Ok(self.read(digest).await?.map(|(record, _)| record))
    }

    async fn update(&self, digest: &Digest, initial: Option<Record>, change: impl Fn(&mut Record) -> Result<()>) -> Result<Record> {
        for _ in 0..32 {
            let (mut record, condition) = match self.read(digest).await? {
                Some((record, etag)) => (record, Cond::IfMatch(etag)),
                None => (initial.clone().ok_or_else(|| Error::Remote("artifact ownership record disappeared".into()))?, Cond::IfAbsent),
            };
            change(&mut record)?;
            let bytes = serde_json::to_vec(&record).map_err(|error| Error::Remote(error.to_string()))?;
            match self.remote.put(&Self::key(digest), bytes, condition).await {
                Ok(_) => return Ok(record),
                Err(Error::PreconditionFailed(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Remote("artifact ownership changed repeatedly; retry".into()))
    }

    /// Before any write, including an ordinary upload of identical bytes.
    /// `preexisting` must include historical versions and the local cache.
    pub async fn write(&self, digest: &Digest, owner: Option<&str>, cache: &str, preexisting: bool) -> Result<Lease> {
        if let Some(owner) = owner {
            if self.owner_revoked(owner).await? { return Err(Error::ReadOnly); }
        }
        if let Some(original) = self.get(digest).await?.and_then(|record| record.owner) {
            if self.owner_revoked(&original).await? { return Err(Error::ReadOnly); }
        }
        let id = nonce()?;
        let consumer = owner.unwrap_or("user-owned").to_string();
        let initial = Record { digest: digest.clone(), owner: owner.filter(|_| !preexisting).map(str::to_string),
            consumers: BTreeSet::new(), pending: BTreeSet::new(), caches: BTreeSet::new(),
            cleared_caches: BTreeSet::new(), conflicted_caches: BTreeSet::new(), revoked: false, remote_erased: false, tombstone: None,
            absence_fence: false, absence_conflicted: false };
        let record = self.update(digest, Some(initial), |record| {
            if record.revoked || record.tombstone.is_some() { return Err(Error::ReadOnly); }
            record.consumers.insert(consumer.clone());
            record.pending.insert(id.clone());
            record.caches.insert(cache.into());
            Ok(())
        }).await?;
        // Close the race with owner revocation: a reservation created after the
        // revocation's inventory cannot create bytes. A reservation that passes
        // this check was already visible before that inventory and blocks purge.
        let lease = Lease { ledger: self.clone(), digest: digest.clone(), id };
        if let Some(original) = &record.owner {
            if self.owner_revoked(original).await? {
                lease.finish().await?;
                return Err(Error::ReadOnly);
            }
        }
        if let Some(owner) = owner {
            if self.owner_revoked(owner).await? {
                lease.finish().await?;
                return Err(Error::ReadOnly);
            }
        }
        Ok(lease)
    }

    /// Record a reader/cache before serving bytes, even on a cache hit.
    pub async fn access(&self, digest: &Digest, owner: Option<&str>, cache: &str) -> Result<Option<Lease>> {
        self.access_inner(digest, owner, cache, true, false).await
    }

    pub async fn metadata(&self, digest: &Digest, owner: Option<&str>, cache: &str) -> Result<Option<Lease>> {
        self.access_inner(digest, owner, cache, false, false).await
    }

    pub async fn reference(&self, digest: &Digest, cache: &str) -> Result<Option<Lease>> {
        self.access_inner(digest, None, cache, true, true).await
    }

    async fn access_inner(&self, digest: &Digest, owner: Option<&str>, cache: &str, consumes: bool, new_reference: bool) -> Result<Option<Lease>> {
        if let Some(owner) = owner {
            if self.owner_revoked(owner).await? { return Err(Error::ReadOnly); }
        }
        let Some(observed) = self.get(digest).await? else { return Ok(None); };
        let consumer = owner.unwrap_or("user-owned").to_string();
        if let Some(original) = &observed.owner {
            if self.owner_revoked(original).await?
                && (owner == Some(original.as_str()) || !observed.consumers.contains(&consumer)) {
                return Err(Error::ReadOnly);
            }
        }
        let id = nonce()?;
        self.update(digest, None, |record| {
            if record.revoked { return Err(Error::ReadOnly); }
            if let Some(tombstone) = &record.tombstone {
                if new_reference || consumer == tombstone.owner || !record.consumers.contains(&consumer) {
                    return Err(Error::ReadOnly);
                }
            }
            if consumes { record.consumers.insert(consumer.clone()); }
            record.caches.insert(cache.into());
            record.pending.insert(id.clone());
            Ok(())
        }).await?;
        let lease = Lease { ledger: self.clone(), digest: digest.clone(), id };
        // A read admitted concurrently with soft revocation must not escape
        // merely because purge has not fenced this particular blob yet.
        if let Some(original) = &observed.owner {
            if !observed.consumers.contains(&consumer) && self.owner_revoked(original).await? {
                lease.finish().await?;
                return Err(Error::ReadOnly);
            }
        }
        if let Some(owner) = owner {
            if self.owner_revoked(owner).await? {
                lease.finish().await?;
                return Err(Error::ReadOnly);
            }
        }
        Ok(Some(lease))
    }

    pub async fn records(&self) -> Result<BTreeMap<Digest, Record>> {
        let mut records = BTreeMap::new();
        for entry in self.remote.list(PREFIX).await? {
            let digest = entry.key.strip_prefix(PREFIX).and_then(|key| key.strip_suffix(".json"))
                .ok_or_else(|| Error::Remote("invalid artifact ownership inventory key".into()))?;
            let digest = Digest::parse(digest)?;
            let record = self.get(&digest).await?.ok_or_else(|| Error::Remote("artifact ownership inventory disappeared".into()))?;
            records.insert(digest, record);
        }
        Ok(records)
    }

    /// The same CAS record admits leases and revocation. Retries preserve the
    /// original retention deadline; no owner-wide marker is changed.
    pub async fn revoke_blob(&self, digest: &Digest, owner: &str, immediate: bool) -> Result<Record> {
        self.revoke_blob_inner(digest, owner, None, immediate).await
    }

    /// Caller verifies local and remote absence first and again after CAS.
    /// An upload uses this same key: either its reservation wins (and remains
    /// protected by its owner/lease), or this exclusion wins before any bytes.
    pub async fn revoke_absent_blob(&self, digest: &Digest, owner: &str, cache: &str, immediate: bool) -> Result<Record> {
        let initial = Record { digest: digest.clone(), owner: Some(owner.into()),
            consumers: BTreeSet::from([owner.into()]), pending: BTreeSet::new(),
            caches: BTreeSet::from([cache.into()]), cleared_caches: BTreeSet::new(), conflicted_caches: BTreeSet::new(),
            revoked: false, remote_erased: false, tombstone: None, absence_fence: true, absence_conflicted: false };
        self.revoke_blob_inner(digest, owner, Some(initial), immediate).await
    }

    pub async fn absence_conflicted(&self, digest: &Digest, cache: Option<&str>) -> Result<()> {
        self.update(digest, None, |record| {
            if !record.absence_fence { return Err(Error::ReadOnly); }
            record.absence_conflicted = true;
            if let Some(cache) = cache {
                record.caches.insert(cache.into());
                record.conflicted_caches.insert(cache.into());
            }
            Ok(())
        }).await?;
        Ok(())
    }

    async fn revoke_blob_inner(&self, digest: &Digest, owner: &str, initial: Option<Record>, immediate: bool) -> Result<Record> {
        Digest::parse(owner)?;
        let requested_at = now();
        self.update(digest, initial, |record| {
            if record.owner.as_deref() != Some(owner) {
                return Err(Error::Remote("artifact creation owner mismatch".into()));
            }
            if record.tombstone.as_ref().is_some_and(|t| t.immediate != immediate) {
                return Err(Error::Remote("artifact retention choice changed".into()));
            }
            if record.tombstone.is_none() {
                if record.revoked { return Err(Error::ReadOnly); }
                record.tombstone = Some(Tombstone { owner: owner.into(), requested_at,
                    purge_after: requested_at + if immediate { 0 } else { RETENTION_SECONDS }, immediate });
            }
            Ok(())
        }).await
    }

    pub async fn fence_blob(&self, digest: &Digest, owner: &str) -> Result<Record> {
        self.update(digest, None, |record| {
            let tombstone = record.tombstone.as_ref().ok_or(Error::ReadOnly)?;
            if tombstone.owner != owner || now() < tombstone.purge_after { return Err(Error::ReadOnly); }
            if !record.exclusive(owner) || !record.pending.is_empty() {
                return Err(Error::Remote("artifact is shared or has unfinished readers/writers".into()));
            }
            record.revoked = true;
            Ok(())
        }).await
    }

    pub async fn fence(&self, digest: &Digest, owner: &str) -> Result<Record> {
        if !self.owner_revoked(owner).await? { return Err(Error::ReadOnly); }
        self.update(digest, None, |record| {
            if record.tombstone.as_ref().is_some_and(|t| now() < t.purge_after) {
                return Err(Error::ReadOnly);
            }
            if !record.exclusive(owner) || !record.pending.is_empty() {
                return Err(Error::Remote("artifact is shared, unattributed, or has unfinished readers/writers".into()));
            }
            record.revoked = true;
            Ok(())
        }).await
    }

    pub async fn cache_erased(&self, digest: &Digest, cache: &str) -> Result<Record> {
        self.update(digest, None, |record| {
            if !record.revoked || !record.pending.is_empty() { return Err(Error::ReadOnly); }
            record.cleared_caches.insert(cache.into());
            Ok(())
        }).await
    }

    pub async fn remote_erased(&self, digest: &Digest) -> Result<Record> {
        self.update(digest, None, |record| {
            if !record.revoked || !record.pending.is_empty() { return Err(Error::ReadOnly); }
            record.remote_erased = true;
            Ok(())
        }).await
    }

    pub async fn cache_conflicted(&self, digest: &Digest, cache: &str) -> Result<()> {
        self.update(digest, None, |record| {
            record.conflicted_caches.insert(cache.into());
            Ok(())
        }).await?;
        Ok(())
    }
}

impl Lease {
    pub async fn finish(self) -> Result<()> {
        self.ledger.update(&self.digest, None, |record| {
            record.pending.remove(&self.id);
            Ok(())
        }).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn immediate_erasure_preserves_owner_and_pending_lease_guards() {
        let root = tempfile::tempdir().unwrap();
        let ledger = Ledger::new(Remote::fs(root.path()).unwrap());
        let owner = "a".repeat(64);
        let digest = Digest::parse(&"c".repeat(64)).unwrap();
        let lease = ledger.write(&digest, Some(&owner), "producer", false).await.unwrap();
        assert!(ledger.revoke_blob(&digest, &"b".repeat(64), true).await.is_err());
        let record = ledger.revoke_blob(&digest, &owner, true).await.unwrap();
        let tombstone = record.tombstone.unwrap();
        assert_eq!(tombstone.purge_after, tombstone.requested_at);
        assert!(ledger.fence_blob(&digest, &owner).await.is_err());
        assert!(ledger.revoke_blob(&digest, &owner, false).await.is_err());
        lease.finish().await.unwrap();
        ledger.fence_blob(&digest, &owner).await.unwrap();
        ledger.cache_erased(&digest, "producer").await.unwrap();
        assert!(ledger.remote_erased(&digest).await.unwrap().complete());
        let replay = ledger.revoke_blob(&digest, &owner, true).await.unwrap();
        assert_eq!(replay.tombstone.unwrap().purge_after, tombstone.purge_after);
    }

    #[tokio::test]
    async fn absent_fence_and_upload_share_atomic_admission() {
        for same_owner in [false, true] {
            for _ in 0..16 {
                let root = tempfile::tempdir().unwrap();
                let ledger = Ledger::new(Remote::fs(root.path()).unwrap());
                let owner = "a".repeat(64);
                let writer = if same_owner { owner.clone() } else { "b".repeat(64) };
                let digest = Digest::parse(&"c".repeat(64)).unwrap();
                let (fence, write) = tokio::join!(
                    ledger.revoke_absent_blob(&digest, &owner, "controller", false),
                    ledger.write(&digest, Some(&writer), "producer", false));
                let record = ledger.get(&digest).await.unwrap().unwrap();
                assert!(!record.complete());
                if record.absence_fence {
                    assert!(fence.is_ok());
                    assert!(write.is_err());
                    assert!(record.pending.is_empty());
                } else {
                    assert!(write.is_ok());
                    assert_eq!(record.owner.as_deref(), Some(writer.as_str()));
                    assert_eq!(record.pending.len(), 1);
                    assert_eq!(fence.is_ok(), same_owner);
                    write.unwrap().finish().await.unwrap();
                }
                assert!(!ledger.get(&digest).await.unwrap().unwrap().complete());
            }
        }
    }

    #[tokio::test]
    async fn retained_blob_preserves_shared_readers_and_rejects_new_references() {
        let root = tempfile::tempdir().unwrap();
        let ledger = Ledger::new(Remote::fs(root.path()).unwrap());
        let owner = "a".repeat(64);
        let other = "b".repeat(64);
        let digest = Digest::parse(&"c".repeat(64)).unwrap();
        ledger.write(&digest, Some(&owner), "first", false).await.unwrap().finish().await.unwrap();
        ledger.access(&digest, Some(&other), "second").await.unwrap().unwrap().finish().await.unwrap();
        assert!(ledger.revoke_blob(&digest, &other, false).await.is_err());
        let receipt = ledger.revoke_blob(&digest, &owner, false).await.unwrap();
        assert!(!receipt.exclusive(&owner));
        assert!(ledger.access(&digest, Some(&owner), "first").await.is_err());
        assert!(ledger.access(&digest, None, "third").await.is_err());
        assert!(ledger.metadata(&digest, Some(&owner), "first").await.is_err());
        assert!(ledger.write(&digest, Some(&other), "second", true).await.is_err());
        assert!(ledger.reference(&digest, "second").await.is_err());
        ledger.access(&digest, Some(&other), "second").await.unwrap().unwrap().finish().await.unwrap();
        assert!(ledger.fence_blob(&digest, &owner).await.is_err());
        ledger.revoke_owner(&owner).await.unwrap();
        assert!(ledger.fence(&digest, &owner).await.is_err(), "owner-wide purge cannot bypass retention");
        ledger.update(&digest, None, |record| {
            let tombstone = record.tombstone.as_mut().unwrap();
            tombstone.requested_at = 1;
            tombstone.purge_after = 1 + RETENTION_SECONDS;
            Ok(())
        }).await.unwrap();
        assert!(ledger.fence_blob(&digest, &owner).await.is_err(), "shared ownership is permanent even after retention");
        assert!(!ledger.get(&digest).await.unwrap().unwrap().revoked);
    }
}
