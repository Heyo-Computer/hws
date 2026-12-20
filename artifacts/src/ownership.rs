//! Ownership and revocation of newly published company blobs. Existing blobs
//! are never retrospectively assigned to a company. Sharing is sticky because
//! removing a reference cannot prove that its consumer discarded every copy.

use crate::{Digest, Error, Result, remote::{Cond, Fetched, Remote}};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, sync::{Arc, Mutex}};

const PREFIX: &str = "company-blobs/";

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
}

impl Record {
    pub fn exclusive(&self, owner: &str) -> bool {
        self.owner.as_deref() == Some(owner) && self.consumers.iter().all(|consumer| consumer == owner)
    }
    pub fn complete(&self) -> bool {
        self.revoked && self.remote_erased && self.pending.is_empty()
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
            cleared_caches: BTreeSet::new(), conflicted_caches: BTreeSet::new(), revoked: false, remote_erased: false };
        let record = self.update(digest, Some(initial), |record| {
            if record.revoked { return Err(Error::ReadOnly); }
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
        self.access_inner(digest, owner, cache, true).await
    }

    pub async fn metadata(&self, digest: &Digest, owner: Option<&str>, cache: &str) -> Result<Option<Lease>> {
        self.access_inner(digest, owner, cache, false).await
    }

    async fn access_inner(&self, digest: &Digest, owner: Option<&str>, cache: &str, consumes: bool) -> Result<Option<Lease>> {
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

    pub async fn fence(&self, digest: &Digest, owner: &str) -> Result<Record> {
        if !self.owner_revoked(owner).await? { return Err(Error::ReadOnly); }
        self.update(digest, None, |record| {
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
