//! The store as the daemon serves it: the local [`Store`] as a cache, in front
//! of the remote tier when one is configured.
//!
//! Without a remote this is a thin pass-through and the daemon behaves exactly
//! as it always has. With one:
//!
//! - **Writes go to the remote first.** A blob upload returns only once the
//!   blob is in the bucket; a manifest is refused unless every blob it names
//!   is; a tag is refused unless what it points at is. The remote therefore
//!   never holds a pointer to nothing, and a store rebuilt from it is whole.
//! - **Blobs and manifests read through.** Both are named by their content, so
//!   a cached copy is never stale and a miss is fetched, verified against its
//!   digest, and kept. Concurrent misses on one digest share one download.
//! - **Tags revalidate.** A tag read older than `tag_ttl` asks the remote
//!   whether it changed (`If-None-Match`); a tag written in another region is
//!   therefore visible here within the TTL. If the remote cannot be reached the
//!   cached value is served and the failure logged: a boot that needs an image
//!   this region already holds should not fail because S3 is having a bad day.
//! - **Everything mutable is mirrored.** A background pass lists the remote's
//!   tags, labels, public markers and repositories and brings the local copies
//!   into line, so listings, the dashboard and the hub — which read the local
//!   store — show the global state.
//! - **The local disk is a cache.** When it runs short, blobs the remote holds
//!   and nothing has materialized are evicted, least recently used first. Real
//!   garbage collection happens against the remote, from `art s3 gc`, never
//!   here.
//!
//! The mirror only ever deletes a local object it previously copied from the
//! remote. A tag that exists only locally — written by the CLI, or left from
//! before this store had a remote — is left alone and reported, so turning the
//! remote on can never wipe a store that has not been backfilled yet.

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::labels::Label;
use crate::manifest::Manifest;
use crate::remote::{Cond, Fetched, Remote, keys};
use crate::repos::RepoMeta;
use crate::store::{BlobInfo, Store};
use crate::tags::{Ref, RepoName, TagName};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

pub const DEFAULT_TAG_TTL: Duration = Duration::from_secs(30);
pub const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// The remote-state file under the store root: the ETag of every mutable
/// object the mirror has copied from the remote.
const STATE_FILE: &str = "remote-state.json";

#[derive(Debug, Clone)]
pub struct RegistryOptions {
    /// How long a tag read is trusted before it is revalidated.
    pub tag_ttl: Duration,
    /// How often the mirror, the public index and eviction run.
    pub sync_interval: Duration,
    /// Evict once cached blobs occupy more than this many bytes.
    pub cache_max_bytes: Option<u64>,
    /// Evict once the filesystem has less than this free.
    pub cache_min_free_bytes: u64,
    /// Never evict a blob younger than this — it may be on its way into a
    /// manifest, and the remote may not have it yet.
    pub min_age: Duration,
}

impl Default for RegistryOptions {
    fn default() -> Self {
        RegistryOptions {
            tag_ttl: DEFAULT_TAG_TTL,
            sync_interval: DEFAULT_SYNC_INTERVAL,
            cache_max_bytes: None,
            cache_min_free_bytes: 0,
            min_age: Duration::from_secs(600),
        }
    }
}

/// Which digests and repositories may be read without a credential.
///
/// Built from the local (mirrored) store: every tag in a public repository,
/// the manifest it names and every blob in that manifest. Rebuilt after every
/// write through this daemon and on every mirror pass, so checking a request
/// is a set lookup — no syscall and no remote call on the auth path.
#[derive(Debug, Clone, Default)]
pub struct PublicIndex {
    pub repos: HashSet<RepoName>,
    pub digests: HashSet<Digest>,
}

impl PublicIndex {
    pub fn repo_is_public(&self, r: &RepoName) -> bool {
        self.repos.contains(r)
    }

    pub fn tag_is_public(&self, t: &TagName) -> bool {
        t.repo().is_some_and(|r| self.repos.contains(&r))
    }
}

/// What the mirror did in one pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub fetched: u64,
    pub removed: u64,
    pub local_only: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvictReport {
    pub evicted: u64,
    pub bytes_freed: u64,
}

#[derive(Clone)]
pub struct Registry {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    remote: Option<Remote>,
    opts: RegistryOptions,
    /// Remote key → ETag, for every mutable object copied from the remote.
    state: Mutex<BTreeMap<String, String>>,
    /// Remote key → when it was last confirmed current.
    checked: Mutex<HashMap<String, Instant>>,
    /// Blobs known to be in the remote.
    confirmed: Mutex<HashSet<Digest>>,
    /// One fill at a time per digest.
    fills: Mutex<HashMap<Digest, Arc<tokio::sync::Mutex<()>>>>,
    /// Last time each blob was served, for least-recently-used eviction.
    access: Mutex<HashMap<Digest, SystemTime>>,
    public: RwLock<Arc<PublicIndex>>,
    ownership_cache: tokio::sync::OnceCell<String>,
}

impl Registry {
    /// A registry with no remote: the local store, served as it always was.
    pub fn local(store: Store) -> Registry {
        Registry::new(store, None, RegistryOptions::default())
    }

    pub fn new(store: Store, remote: Option<Remote>, opts: RegistryOptions) -> Registry {
        let state = load_state(&store);
        Registry {
            inner: Arc::new(Inner {
                store,
                remote,
                opts,
                state: Mutex::new(state),
                checked: Mutex::new(HashMap::new()),
                confirmed: Mutex::new(HashSet::new()),
                fills: Mutex::new(HashMap::new()),
                access: Mutex::new(HashMap::new()),
                public: RwLock::new(Arc::new(PublicIndex::default())),
                ownership_cache: tokio::sync::OnceCell::new(),
            }),
        }
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    pub fn remote(&self) -> Option<&Remote> {
        self.inner.remote.as_ref()
    }

    pub fn ownership(&self) -> Result<crate::ownership::Ledger> {
        let remote = match self.remote() {
            Some(remote) => remote.clone(),
            None => Remote::fs(self.store().root().join("company-ownership"))?,
        };
        Ok(crate::ownership::Ledger::new(remote))
    }

    async fn ownership_cache(&self) -> Result<&str> {
        self.inner.ownership_cache.get_or_try_init(|| async {
            let local = Remote::fs(self.store().root().join("company-cache"))?;
            let id = match local.get("id", None).await? {
                Fetched::Found { body, .. } => String::from_utf8(body).map_err(|_| Error::Remote("invalid cache identity".into()))?,
                Fetched::NotFound => {
                    let id = crate::ownership::nonce()?;
                    match local.put("id", id.as_bytes().to_vec(), Cond::IfAbsent).await {
                        Ok(_) => id,
                        Err(Error::PreconditionFailed(_)) => match local.get("id", None).await? {
                            Fetched::Found { body, .. } => String::from_utf8(body).map_err(|_| Error::Remote("invalid cache identity".into()))?,
                            _ => return Err(Error::Remote("cache identity disappeared".into())),
                        },
                        Err(error) => return Err(error),
                    }
                }
                _ => return Err(Error::Remote("cache identity unavailable".into())),
            };
            if local.head("inventoried").await?.is_none() {
                // A pre-upgrade cache is an independent, unattributed copy.
                // Never infer company ownership from a matching content hash.
                for blob in self.store().list_blobs().await? {
                    if self.ownership()?.get(&blob.digest).await?.is_some_and(|r|r.absence_fence) {
                        self.ownership()?.absence_conflicted(&blob.digest,Some(&id)).await?;
                        return Err(Error::Remote("unattributed cache bytes conflict with an absent-digest fence".into()));
                    }
                    self.ownership()?.write(&blob.digest, None, &id, true).await?.finish().await?;
                }
                local.put("inventoried", b"complete\n".to_vec(), Cond::Always).await?;
            }
            Ok::<_, Error>(id)
        }).await.map(String::as_str)
    }

    pub async fn begin_blob_write(&self, digest: &Digest) -> Result<crate::ownership::Lease> {
        let cache = self.ownership_cache().await?;
        let ledger = self.ownership()?;
        let owner = crate::ownership::current_owner();
        let mut preexisting = self.store().has(digest).await?;
        if owner.is_some() && ledger.get(digest).await?.is_none() {
            let remote = self.remote().ok_or(Error::ReadOnly)?;
            preexisting |= remote.head(&keys::blob(digest)).await?.is_some();
            if !preexisting { remote.verify_absent(&keys::blob(digest)).await?; }
        }
        ledger.write(digest, owner.as_deref(), cache, preexisting).await
    }

    async fn access_blob(&self, digest: &Digest) -> Result<()> {
        let cache = self.ownership_cache().await?;
        let owner = crate::ownership::current_owner();
        crate::ownership::keep_read(self.ownership()?.access(digest, owner.as_deref(), cache).await?);
        Ok(())
    }

    async fn share_blob(&self, digest: &Digest) -> Result<()> {
        if let Some(lease) = self.ownership()?.reference(digest, self.ownership_cache().await?).await? {
            lease.finish().await?;
        }
        Ok(())
    }

    /// Admit a soft tombstone even if the producer crashed before its first
    /// upload. Absence is checked around the same CAS that admits uploads;
    /// the resulting record can never authorize deletion of unknown bytes.
    pub async fn revoke_retained_blob(&self, digest: &Digest, owner: &str, immediate: bool) -> Result<crate::ownership::Record> {
        let cache=self.ownership_cache().await?;
        let ledger=self.ownership()?;
        let record=if ledger.get(digest).await?.is_some() {
            ledger.revoke_blob(digest,owner,immediate).await?
        } else {
            if self.store().has(digest).await? {
                return Err(Error::Remote("existing cache bytes have no creation ownership".into()));
            }
            self.remote().ok_or(Error::ReadOnly)?.verify_absent(&keys::blob(digest)).await?;
            ledger.revoke_absent_blob(digest,owner,cache,immediate).await?
        };
        if record.absence_fence { self.verify_absence_fence(digest).await?; }
        ledger.get(digest).await?.ok_or_else(||Error::Remote("artifact admission disappeared".into()))
    }

    async fn verify_absence_fence(&self,digest:&Digest)->Result<()> {
        let ledger=self.ownership()?;
        if self.store().has(digest).await? {
            ledger.absence_conflicted(digest,Some(self.ownership_cache().await?)).await?;
            return Err(Error::Remote("unknown cache bytes at an absent-digest fence are preserved".into()));
        }
        let remote=self.remote().ok_or(Error::ReadOnly)?;
        if remote.head(&keys::blob(digest)).await?.is_some() {
            ledger.absence_conflicted(digest,None).await?;
            return Err(Error::Remote("unknown remote bytes at an absent-digest fence are preserved".into()));
        }
        // Includes historical versions and unfinished multipart uploads. A
        // transport error is retryable, never permission to erase anything.
        remote.verify_absent(&keys::blob(digest)).await
    }

    /// Clear revoked bytes on every regional cache, including on restart.
    pub async fn reconcile_company_cache(&self) -> Result<()> {
        let cache = self.ownership_cache().await?;
        let ledger = self.ownership()?;
        for (digest, record) in ledger.records().await? {
            if record.absence_fence && self.store().has(&digest).await? {
                ledger.absence_conflicted(&digest,Some(cache)).await?;
                return Err(Error::Remote("unknown cache bytes at an absent-digest fence are preserved".into()));
            }
            if !record.revoked || !record.caches.contains(cache) { continue; }
            if record.conflicted_caches.contains(cache) {
                return Err(Error::Remote("cache content requires operator reconciliation".into()));
            }
            if record.cleared_caches.contains(cache) {
                if self.store().has(&digest).await? {
                    ledger.cache_conflicted(&digest, cache).await?;
                    return Err(Error::Remote("erased cache content reappeared; operator review required".into()));
                }
                continue;
            }
            if !record.absence_fence { self.store().evict_blob(&digest).await?; }
            if self.store().has(&digest).await? { continue; } // A hardlink/materialization still holds it.
            self.inner.confirmed.lock().expect("confirmed lock").remove(&digest);
            ledger.cache_erased(&digest, cache).await?;
        }
        Ok(())
    }

    /// The caller freezes company producers first. Shared/unknown content and
    /// unconfirmed regional copies remain explicit blockers, not successes.
    pub async fn erase_company_blobs(&self, owner: &str) -> Result<Vec<serde_json::Value>> {
        let ledger = self.ownership()?;
        ledger.revoke_owner(owner).await?;
        let mut results = Vec::new();
        for (digest, record) in ledger.records().await? {
            if record.owner.as_deref() != Some(owner) && !record.consumers.contains(owner) { continue; }
            let result = async {
                let record = ledger.fence(&digest, owner).await?;
                self.reconcile_company_cache().await?;
                let remote = self.remote().ok_or(Error::ReadOnly)?;
                if record.absence_fence {
                    self.verify_absence_fence(&digest).await?;
                    ledger.remote_erased(&digest).await?;
                }
                else if record.remote_erased { remote.verify_absent(&keys::blob(&digest)).await?; }
                else { remote.erase(&keys::blob(&digest)).await?; ledger.remote_erased(&digest).await?; }
                ledger.get(&digest).await?.ok_or_else(|| Error::Remote("erasure receipt disappeared".into()))
            }.await;
            match result {
                Ok(record) => results.push(serde_json::json!({"digest":digest,"status":if record.complete() {"erased"} else {"pending"},
                    "caches":record.caches,"cleared_caches":record.cleared_caches,"conflicted_caches":record.conflicted_caches})),
                Err(error) => results.push(serde_json::json!({"digest":digest,"status":"blocked","reason":error.to_string()})),
            }
        }
        Ok(results)
    }

    /// Purge exactly one admitted blob. The ledger is also the restart-safe
    /// receipt; cache acknowledgement remains mandatory across regions.
    pub async fn erase_retained_blob(&self, digest: &Digest, owner: &str) -> Result<crate::ownership::Record> {
        let ledger = self.ownership()?;
        let record = ledger.fence_blob(digest, owner).await?;
        self.reconcile_company_cache().await?;
        let remote = self.remote().ok_or(Error::ReadOnly)?;
        if record.absence_fence {
            self.verify_absence_fence(digest).await?;
            ledger.remote_erased(digest).await?;
        } else if record.remote_erased {
            remote.verify_absent(&keys::blob(digest)).await?;
        } else {
            remote.erase(&keys::blob(digest)).await?;
            ledger.remote_erased(digest).await?;
        }
        ledger.get(digest).await?.ok_or_else(|| Error::Remote("blob erasure receipt disappeared".into()))
    }

    async fn reconcile_retained_blobs(&self) -> Result<()> {
        for (digest, record) in self.ownership()?.records().await? {
            let Some(tombstone) = record.tombstone else { continue; };
            if crate::ownership::now() < tombstone.purge_after { continue; }
            if let Err(error) = self.erase_retained_blob(&digest, &tombstone.owner).await {
                tracing::warn!(%digest, %error, "retained blob purge remains unconfirmed");
            }
        }
        Ok(())
    }

    pub fn public_index(&self) -> Arc<PublicIndex> {
        self.inner.public.read().expect("public index lock").clone()
    }

    /// Run the mirror, the public index and eviction every `sync_interval`
    /// for the life of the process. The first pass runs before this returns,
    /// so a daemon starts serving with a current index.
    pub async fn start_background(&self) {
        self.tick().await;
        let me = self.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(me.inner.opts.sync_interval);
            every.tick().await;
            loop {
                every.tick().await;
                me.tick().await;
            }
        });
    }

    async fn tick(&self) {
        if let Err(error) = self.reconcile_retained_blobs().await {
            tracing::warn!(%error, "retained blob inventory unavailable");
        }
        if let Err(error) = self.reconcile_company_cache().await {
            tracing::warn!(%error, "company cache erasure remains unconfirmed");
        }
        if self.inner.remote.is_some() {
            match self.sync().await {
                Ok(r) if r.fetched > 0 || r.removed > 0 => {
                    tracing::info!(
                        fetched = r.fetched,
                        removed = r.removed,
                        "mirrored remote changes"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "mirroring the remote failed; serving the cache")
                }
            }
            if let Err(e) = self.evict().await {
                tracing::warn!(error = %e, "cache eviction failed");
            }
        }
        if let Err(e) = self.refresh_public_index().await {
            tracing::warn!(error = %e, "rebuilding the public index failed");
        }
    }

    // -- the public index --------------------------------------------------

    pub async fn refresh_public_index(&self) -> Result<()> {
        let store = &self.inner.store;
        let mut idx = PublicIndex::default();
        for (repo, meta) in store.list_repos().await? {
            if meta.public {
                idx.repos.insert(repo);
            }
        }
        if !idx.repos.is_empty() {
            for (tag, digest) in store.list_tags().await? {
                if !idx.tag_is_public(&tag) {
                    continue;
                }
                idx.digests.insert(digest.clone());
                if let Ok(m) = self.manifest(&digest).await {
                    for e in m.entries {
                        idx.digests.insert(e.digest);
                    }
                }
            }
        }
        *self.inner.public.write().expect("public index lock") = Arc::new(idx);
        Ok(())
    }

    // -- blobs -------------------------------------------------------------

    /// Make an uploaded blob durable in the remote. Called after the local
    /// insert has verified the bytes; returns once the remote holds them.
    pub async fn publish_blob(&self, d: &Digest) -> Result<()> {
        let lease = self.begin_blob_write(d).await?;
        let Some(remote) = &self.inner.remote else {
            lease.finish().await?;
            return Ok(());
        };
        if self.blob_in_remote(d).await? {
            lease.finish().await?;
            return Ok(());
        }
        let enc = self.inner.store.encode_blob(d).await?;
        let len = enc.len();
        let started = Instant::now();
        remote.upload(&keys::blob(d), Box::new(enc), len).await?;
        tracing::info!(digest = %d, bytes = len, secs = started.elapsed().as_secs_f32(), "blob uploaded to the remote");
        self.confirm(d);
        lease.finish().await?;
        Ok(())
    }

    fn confirm(&self, d: &Digest) {
        self.inner
            .confirmed
            .lock()
            .expect("confirmed lock")
            .insert(d.clone());
    }

    /// Whether the remote holds this blob. Cached once true — a blob, once
    /// there, only leaves through `art s3 gc`, which only takes unreachable
    /// content.
    pub async fn blob_in_remote(&self, d: &Digest) -> Result<bool> {
        let Some(remote) = &self.inner.remote else {
            return self.inner.store.has(d).await;
        };
        if self
            .inner
            .confirmed
            .lock()
            .expect("confirmed lock")
            .contains(d)
        {
            return Ok(true);
        }
        let found = remote.head(&keys::blob(d)).await?.is_some();
        if found {
            self.confirm(d);
        }
        Ok(found)
    }

    /// Make sure the blob is in the local cache, fetching it from the remote
    /// if need be. `NotFound` if neither has it.
    pub async fn ensure_blob(&self, d: &Digest) -> Result<BlobInfo> {
        self.access_blob(d).await?;
        self.ensure_blob_inner(d).await
    }

    /// HEAD transfers metadata, not a customer copy of the bytes. It still
    /// registers the cache and participates in revocation and in-flight drain.
    pub async fn blob_metadata(&self, d: &Digest) -> Result<BlobInfo> {
        let cache = self.ownership_cache().await?;
        let ledger = self.ownership()?;
        let owner = crate::ownership::current_owner();
        let lease = ledger.metadata(d, owner.as_deref(), cache).await?;
        let result = self.ensure_blob_inner(d).await;
        if let Some(lease) = lease { lease.finish().await?; }
        result
    }

    async fn ensure_blob_inner(&self, d: &Digest) -> Result<BlobInfo> {
        self.touch(d);
        match self.inner.store.stat(d).await {
            Err(Error::NotFound(_)) if self.inner.remote.is_some() => {}
            other => return other,
        }
        let gate = {
            let mut fills = self.inner.fills.lock().expect("fills lock");
            fills.entry(d.clone()).or_default().clone()
        };
        let _one = gate.lock().await;
        // Someone else may have filled it while this request waited.
        let result = match self.inner.store.stat(d).await {
            Err(Error::NotFound(_)) => self.fill(d).await,
            other => other,
        };
        self.inner.fills.lock().expect("fills lock").remove(d);
        result
    }

    async fn fill(&self, d: &Digest) -> Result<BlobInfo> {
        let started = Instant::now();
        let info = match self.fill_once(d).await {
            Err(Error::NoSpace { .. }) => {
                // Make room and try once more; the stream is gone, so this is
                // a fresh download.
                let freed = self.evict_for(Some(d)).await?;
                tracing::info!(digest = %d, evicted = freed.evicted, "evicted to make room for a cache fill");
                self.fill_once(d).await?
            }
            other => other?,
        };
        self.confirm(d);
        tracing::info!(
            digest = %d,
            size = info.size,
            allocated = info.allocated,
            secs = started.elapsed().as_secs_f32(),
            "blob fetched from the remote"
        );
        Ok(info)
    }

    async fn fill_once(&self, d: &Digest) -> Result<BlobInfo> {
        let remote = self.inner.remote.as_ref().expect("fill needs a remote");
        let Some(reader) = remote.open(&keys::blob(d)).await? else {
            return Err(Error::NotFound(d.clone()));
        };
        let sync = tokio_util::io::SyncIoBridge::new_with_handle(
            reader,
            tokio::runtime::Handle::current(),
        );
        self.inner.store.insert_encoded(sync, d).await
    }

    fn touch(&self, d: &Digest) {
        self.inner
            .access
            .lock()
            .expect("access lock")
            .insert(d.clone(), SystemTime::now());
    }

    // -- manifests ---------------------------------------------------------

    /// A manifest by digest, reading through to the remote on a miss.
    pub async fn manifest(&self, d: &Digest) -> Result<Manifest> {
        match self.inner.store.get_manifest(d).await {
            Err(Error::NotFound(_)) if self.inner.remote.is_some() => {}
            other => return other,
        }
        self.fetch_manifest(d).await?;
        self.inner.store.get_manifest(d).await
    }

    /// Copy a manifest from the remote into the cache. `NotFound` if the
    /// remote has none by that digest.
    async fn fetch_manifest(&self, d: &Digest) -> Result<()> {
        let remote = self.inner.remote.as_ref().expect("fetch needs a remote");
        let body = match remote.get(&keys::manifest(d), None).await? {
            Fetched::Found { body, .. } => body,
            _ => return Err(Error::NotFound(d.clone())),
        };
        let actual = sha256(&body);
        if &actual != d {
            return Err(Error::DigestMismatch {
                expected: d.clone(),
                actual,
            });
        }
        // Parse before storing: an unreadable manifest is refused here rather
        // than cached and failed on every read after.
        Manifest::from_json(&body)?;
        self.inner.store.put_manifest_bytes(body).await?;
        Ok(())
    }

    async fn manifest_in_remote(&self, d: &Digest) -> Result<bool> {
        match &self.inner.remote {
            Some(remote) => Ok(remote.head(&keys::manifest(d)).await?.is_some()),
            None => Ok(self.inner.store.get_manifest(d).await.is_ok()),
        }
    }

    // -- promotion ---------------------------------------------------------
    //
    // A store that predates its remote holds content the remote has never
    // seen. Refusing every write that names such content would make the
    // first push after enabling S3 fail — a client that asks "do you have this
    // blob?" hears yes from the cache, skips the upload, and then has its
    // manifest refused. So a write that names content only this region holds
    // publishes that content first. The invariant is unchanged: the remote
    // still never holds a pointer to something it lacks.

    /// Make sure the remote holds blob `d`, publishing the local copy if only
    /// this region has it. `false` if neither does.
    async fn promote_blob(&self, d: &Digest) -> Result<bool> {
        self.share_blob(d).await?;
        if self.blob_in_remote(d).await? {
            return Ok(true);
        }
        if !self.inner.store.has(d).await? {
            return Ok(false);
        }
        tracing::info!(digest = %d, "publishing a blob only this region held");
        self.publish_blob(d).await?;
        Ok(true)
    }

    /// The same for a manifest, and every blob it names first.
    async fn promote_manifest(&self, d: &Digest) -> Result<bool> {
        let Some(remote) = &self.inner.remote else {
            return Ok(self.inner.store.get_manifest(d).await.is_ok());
        };
        if remote.head(&keys::manifest(d)).await?.is_some() {
            return Ok(true);
        }
        let m = match self.inner.store.get_manifest(d).await {
            Ok(m) => m,
            Err(Error::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        for e in &m.entries {
            if !self.promote_blob(&e.digest).await? {
                return Err(Error::Missing(e.digest.clone()));
            }
        }
        // The bytes on disk, not a re-serialization: they are what `d` names.
        let path = self.inner.store.inner().manifest_path_of(d);
        let bytes = tokio::fs::read(&path).await.map_err(|e| Error::Io {
            context: format!("read {}", path.display()),
            source: e,
        })?;
        tracing::info!(digest = %d, "publishing a manifest only this region held");
        match remote.put(&keys::manifest(d), bytes, Cond::IfAbsent).await {
            Ok(_) | Err(Error::PreconditionFailed(_)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Whatever `d` names — manifest or blob — in the remote. `false` if
    /// neither the remote nor this region holds it.
    async fn promote(&self, d: &Digest) -> Result<bool> {
        self.share_blob(d).await?;
        if self.manifest_in_remote(d).await? {
            // A new tag is a new reference to every member, even when its
            // manifest was already published before a member was tombstoned.
            for entry in self.manifest(d).await?.entries {
                self.share_blob(&entry.digest).await?;
            }
            return Ok(true);
        }
        if self.blob_in_remote(d).await? {
            return Ok(true);
        }
        Ok(self.promote_manifest(d).await? || self.promote_blob(d).await?)
    }

    /// Store a manifest — in the remote first, refusing it unless every blob
    /// it names is in the remote or can be published from this region.
    pub async fn put_manifest(&self, m: &Manifest) -> Result<Digest> {
        if let Some(remote) = &self.inner.remote {
            for e in &m.entries {
                if !self.promote_blob(&e.digest).await? {
                    return Err(Error::Missing(e.digest.clone()));
                }
            }
            let bytes = m.to_canonical_json();
            let d = sha256(&bytes);
            match remote.put(&keys::manifest(&d), bytes, Cond::IfAbsent).await {
                // Already there: content-addressed, so it is these bytes.
                Ok(_) | Err(Error::PreconditionFailed(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let d = self.inner.store.put_manifest(m).await?;
        Ok(d)
    }

    // -- resolution --------------------------------------------------------

    /// A tag or digest to a digest. A tag is revalidated against the remote
    /// once its cached value is older than the TTL.
    pub async fn resolve(&self, r: &Ref) -> Result<Digest> {
        match r {
            Ref::Digest(d) => Ok(d.clone()),
            Ref::Tag(t) => self.get_tag(t).await.map(|(d, _)| d),
        }
    }

    /// Like [`Store::resolve_blob`], but reading through: a reference to a
    /// single-entry manifest resolves to its blob even when neither is cached.
    pub async fn resolve_blob(&self, r: &Ref) -> Result<Digest> {
        let d = self.resolve(r).await?;
        if self.inner.store.has(&d).await? || self.blob_in_remote(&d).await? {
            return Ok(d);
        }
        let m = match self.manifest(&d).await {
            Ok(m) => m,
            Err(Error::NotFound(_)) => return Err(Error::NotFound(d)),
            Err(e) => return Err(e),
        };
        match m.entries.len() {
            1 => Ok(m.entries[0].digest.clone()),
            _ => Err(Error::AmbiguousManifest {
                digest: d,
                entries: m.entries.iter().map(|e| e.name.clone()).collect(),
            }),
        }
    }

    // -- tags --------------------------------------------------------------

    /// What a tag points at, and its remote ETag when there is a remote.
    pub async fn get_tag(&self, t: &TagName) -> Result<(Digest, Option<String>)> {
        let store = &self.inner.store;
        let Some(remote) = &self.inner.remote else {
            return Ok((store.get_tag(t).await?, None));
        };
        let key = keys::tag(t);
        let known = self.known_etag(&key);
        let local = match store.get_tag(t).await {
            Ok(d) => Some(d),
            Err(Error::TagNotFound(_)) => None,
            Err(e) => return Err(e),
        };
        if let (Some(d), Some(etag)) = (&local, &known)
            && self.fresh(&key)
        {
            return Ok((d.clone(), Some(etag.clone())));
        }
        // Only ask "has it changed" about a copy that is actually on disk.
        let ask = if local.is_some() { known.clone() } else { None };
        match remote.get(&key, ask.as_deref()).await {
            Ok(Fetched::NotModified) => {
                self.mark_checked(&key);
                Ok((local.expect("asked only with a local copy"), known))
            }
            Ok(Fetched::Found { body, etag }) => {
                let d = crate::remote::parse_tag_body(&body)?;
                store.set_tag(t, &d).await?;
                self.remember(&key, &etag);
                Ok((d, Some(etag)))
            }
            Ok(Fetched::NotFound) => {
                if known.is_some() {
                    // It came from the remote and the remote has dropped it.
                    store.remove_tag(t).await?;
                    self.forget(&key);
                    return Err(Error::TagNotFound(t.to_string()));
                }
                // Only ever local: not backfilled yet. Serve it.
                match local {
                    Some(d) => Ok((d, None)),
                    None => Err(Error::TagNotFound(t.to_string())),
                }
            }
            Err(e) => match local {
                Some(d) => {
                    tracing::warn!(tag = %t, error = %e, "remote unreachable; serving the cached tag");
                    Ok((d, known))
                }
                None => Err(e),
            },
        }
    }

    /// Point a tag at a digest. With `if_match`, only if the tag is still at
    /// that ETag — a compare-and-swap across every region. Returns the new
    /// ETag when there is a remote.
    pub async fn set_tag(
        &self,
        t: &TagName,
        d: &Digest,
        if_match: Option<String>,
    ) -> Result<Option<String>> {
        let Some(remote) = &self.inner.remote else {
            self.inner.store.set_tag(t, d).await?;
            self.after_write().await;
            return Ok(None);
        };
        if !self.promote(d).await? {
            return Err(Error::Missing(d.clone()));
        }
        let key = keys::tag(t);
        let cond = match if_match {
            Some(etag) => Cond::IfMatch(etag),
            None => Cond::Always,
        };
        let etag = remote
            .put(&key, format!("{d}\n").into_bytes(), cond)
            .await?;
        self.inner.store.set_tag(t, d).await?;
        self.remember(&key, &etag);
        self.after_write().await;
        Ok(Some(etag))
    }

    /// Remove a tag everywhere. `false` if it existed nowhere.
    pub async fn remove_tag(&self, t: &TagName) -> Result<bool> {
        let mut existed = false;
        if let Some(remote) = &self.inner.remote {
            let key = keys::tag(t);
            existed |= remote.head(&key).await?.is_some();
            remote.delete(&key).await?;
            self.forget(&key);
        }
        existed |= self.inner.store.remove_tag(t).await?;
        self.after_write().await;
        Ok(existed)
    }

    // -- labels and public markers ----------------------------------------

    pub async fn set_label(&self, d: &Digest, label: &Label) -> Result<()> {
        label.validate()?;
        let Some(remote) = &self.inner.remote else {
            return self.inner.store.set_label(d, label).await;
        };
        if !self.promote(d).await? {
            return Err(Error::NotFound(d.clone()));
        }
        let key = keys::label(d);
        let etag = remote.put(&key, label.to_json(), Cond::Always).await?;
        self.inner.store.set_label_unchecked(d, label).await?;
        self.remember(&key, &etag);
        Ok(())
    }

    pub async fn remove_label(&self, d: &Digest) -> Result<bool> {
        let mut existed = false;
        if let Some(remote) = &self.inner.remote {
            let key = keys::label(d);
            existed |= remote.head(&key).await?.is_some();
            remote.delete(&key).await?;
            self.forget(&key);
        }
        existed |= self.inner.store.remove_label(d).await?;
        Ok(existed)
    }

    pub async fn set_public(&self, d: &Digest) -> Result<()> {
        let Some(remote) = &self.inner.remote else {
            self.inner.store.set_public(d).await?;
            return Ok(());
        };
        if !self.promote_blob(d).await? {
            return Err(Error::NotFound(d.clone()));
        }
        let key = keys::public(d);
        let etag = remote.put(&key, Vec::new(), Cond::Always).await?;
        self.inner.store.set_public_unchecked(d).await?;
        self.remember(&key, &etag);
        Ok(())
    }

    pub async fn remove_public(&self, d: &Digest) -> Result<bool> {
        let mut existed = false;
        if let Some(remote) = &self.inner.remote {
            let key = keys::public(d);
            existed |= remote.head(&key).await?.is_some();
            remote.delete(&key).await?;
            self.forget(&key);
        }
        existed |= self.inner.store.remove_public(d).await?;
        Ok(existed)
    }

    // -- repositories ------------------------------------------------------

    pub async fn set_repo(&self, r: &RepoName, meta: &RepoMeta) -> Result<()> {
        meta.validate()?;
        if let Some(remote) = &self.inner.remote {
            let key = keys::repo(r);
            let etag = remote.put(&key, meta.to_json(), Cond::Always).await?;
            self.remember(&key, &etag);
        }
        self.inner.store.set_repo(r, meta).await?;
        self.after_write().await;
        Ok(())
    }

    pub async fn remove_repo(&self, r: &RepoName) -> Result<bool> {
        let mut existed = false;
        if let Some(remote) = &self.inner.remote {
            let key = keys::repo(r);
            existed |= remote.head(&key).await?.is_some();
            remote.delete(&key).await?;
            self.forget(&key);
        }
        existed |= self.inner.store.remove_repo(r).await?;
        self.after_write().await;
        Ok(existed)
    }

    async fn after_write(&self) {
        if let Err(e) = self.refresh_public_index().await {
            tracing::warn!(error = %e, "rebuilding the public index failed");
        }
    }

    // -- the mirror --------------------------------------------------------

    /// Bring every local tag, label, public marker and repository into line
    /// with the remote.
    pub async fn sync(&self) -> Result<SyncReport> {
        let Some(remote) = &self.inner.remote else {
            return Ok(SyncReport::default());
        };
        let mut report = SyncReport::default();
        for prefix in [keys::REPOS, keys::TAGS, keys::LABELS, keys::PUBLIC] {
            let listed = remote.list(prefix).await?;
            let present: HashSet<&str> = listed.iter().map(|o| o.key.as_str()).collect();
            for obj in &listed {
                let unchanged = self.known_etag(&obj.key).as_deref() == Some(obj.etag.as_str());
                if unchanged && self.local_copy_exists(&obj.key).await {
                    self.mark_checked(&obj.key);
                    continue;
                }
                match self.pull_object(remote, &obj.key).await {
                    Ok(true) => report.fetched += 1,
                    Ok(false) => {}
                    Err(e) => tracing::warn!(key = %obj.key, error = %e, "could not mirror object"),
                }
            }
            // Objects this mirror copied that the remote no longer has.
            let stale: Vec<String> = self
                .inner
                .state
                .lock()
                .expect("state lock")
                .keys()
                .filter(|k| k.starts_with(prefix) && !present.contains(k.as_str()))
                .cloned()
                .collect();
            for key in stale {
                self.remove_local_copy(&key).await?;
                self.forget(&key);
                report.removed += 1;
            }
        }
        // Tags only this store has: not an error, but somebody should know.
        let state = self.inner.state.lock().expect("state lock").clone();
        for (t, _) in self.inner.store.list_tags().await? {
            if !state.contains_key(&keys::tag(&t)) {
                report.local_only += 1;
            }
        }
        if report.local_only > 0 {
            tracing::warn!(
                tags = report.local_only,
                "tags exist only in this region's cache; run `art s3 backfill` to publish them"
            );
        }
        self.save_state()?;
        Ok(report)
    }

    /// Copy one mutable object down. `false` if it vanished in between.
    async fn pull_object(&self, remote: &Remote, key: &str) -> Result<bool> {
        let (body, etag) = match remote.get(key, None).await? {
            Fetched::Found { body, etag } => (body, etag),
            _ => return Ok(false),
        };
        let store = &self.inner.store;
        if let Some(t) = keys::tag_of(key) {
            let d = crate::remote::parse_tag_body(&body)?;
            // The manifest comes with the tag, so a listing can describe it.
            if store.get_manifest(&d).await.is_err() && !store.has(&d).await? {
                match self.fetch_manifest(&d).await {
                    Ok(()) | Err(Error::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            store.set_tag(&t, &d).await?;
        } else if let Some(r) = keys::repo_of(key) {
            let meta: RepoMeta =
                serde_json::from_slice(&body).map_err(|e| Error::Remote(format!("{key}: {e}")))?;
            store.set_repo(&r, &meta).await?;
        } else if key.starts_with(keys::LABELS) {
            let d = keys::digest_of(key).ok_or_else(|| Error::Remote(format!("bad key {key}")))?;
            let label: Label =
                serde_json::from_slice(&body).map_err(|e| Error::Remote(format!("{key}: {e}")))?;
            store.set_label_unchecked(&d, &label).await?;
        } else if key.starts_with(keys::PUBLIC) {
            let d = keys::digest_of(key).ok_or_else(|| Error::Remote(format!("bad key {key}")))?;
            store.set_public_unchecked(&d).await?;
        } else {
            return Ok(false);
        }
        self.remember(key, &etag);
        Ok(true)
    }

    async fn local_copy_exists(&self, key: &str) -> bool {
        let inner = self.inner.store.inner();
        let path = if let Some(t) = keys::tag_of(key) {
            inner.tag_path_of(&t)
        } else if let Some(r) = keys::repo_of(key) {
            inner.repo_path_of(&r)
        } else if let Some(d) = keys::digest_of(key) {
            if key.starts_with(keys::LABELS) {
                inner.label_path_of(&d)
            } else {
                inner.public_path_of(&d)
            }
        } else {
            return false;
        };
        tokio::fs::try_exists(path).await.unwrap_or(false)
    }

    async fn remove_local_copy(&self, key: &str) -> Result<()> {
        let store = &self.inner.store;
        if let Some(t) = keys::tag_of(key) {
            store.remove_tag(&t).await?;
        } else if let Some(r) = keys::repo_of(key) {
            store.remove_repo(&r).await?;
        } else if let Some(d) = keys::digest_of(key) {
            if key.starts_with(keys::LABELS) {
                store.remove_label(&d).await?;
            } else if key.starts_with(keys::PUBLIC) {
                store.remove_public(&d).await?;
            }
        }
        Ok(())
    }

    // -- eviction ----------------------------------------------------------

    /// Evict cached blobs if the cache is over its limits.
    pub async fn evict(&self) -> Result<EvictReport> {
        self.evict_for(None).await
    }

    /// Evict until the cache is within its limits — or, with `room_for`, until
    /// it is comfortably so, because a fill just failed for lack of space.
    async fn evict_for(&self, room_for: Option<&Digest>) -> Result<EvictReport> {
        let mut report = EvictReport::default();
        if self.inner.remote.is_none() {
            return Ok(report);
        }
        let opts = &self.inner.opts;
        let store = &self.inner.store;
        let usage = store.usage().await?;
        let mut allocated = usage.allocated;
        let mut available = usage.fs_available;

        // Evict down to 90% of the cap, and up to 125% of the free-space
        // floor, so one eviction buys more than one insert's worth of room.
        let target_alloc = opts.cache_max_bytes.map(|m| m / 10 * 9);
        let target_free = opts
            .cache_min_free_bytes
            .saturating_add(opts.cache_min_free_bytes / 4);
        let over = |allocated: u64, available: u64, slack: bool| {
            let cap = if slack {
                target_alloc
            } else {
                opts.cache_max_bytes
            };
            let floor = if slack {
                target_free
            } else {
                opts.cache_min_free_bytes
            };
            cap.is_some_and(|c| allocated > c) || available < floor
        };
        if room_for.is_none() && !over(allocated, available, false) {
            return Ok(report);
        }

        let now = SystemTime::now();
        let access = self.inner.access.lock().expect("access lock").clone();
        let mut candidates: Vec<_> = store
            .list_blobs()
            .await?
            .into_iter()
            .filter(|b| b.nlink == 1)
            .filter(|b| Some(&b.digest) != room_for)
            .filter(|b| now.duration_since(b.created).unwrap_or_default() >= opts.min_age)
            .collect();
        candidates.sort_by_key(|b| access.get(&b.digest).copied().unwrap_or(b.created));

        for b in candidates {
            if !over(allocated, available, true) {
                break;
            }
            // A retained copy is owned by the lifecycle worker, not ordinary
            // cache pressure. Remote GC already roots every owned digest.
            if self.ownership()?.get(&b.digest).await?.is_some_and(|r| r.tombstone.is_some()) {
                continue;
            }
            // Never drop the only copy.
            if !self.blob_in_remote(&b.digest).await? {
                continue;
            }
            if let Some(freed) = store.evict_blob(&b.digest).await? {
                report.evicted += 1;
                report.bytes_freed += freed;
                allocated = allocated.saturating_sub(freed);
                available = available.saturating_add(freed);
                self.inner
                    .access
                    .lock()
                    .expect("access lock")
                    .remove(&b.digest);
            }
        }
        if report.evicted > 0 {
            tracing::info!(
                evicted = report.evicted,
                bytes_freed = report.bytes_freed,
                "evicted cached blobs the remote holds"
            );
        }
        Ok(report)
    }

    // -- remote state ------------------------------------------------------

    fn known_etag(&self, key: &str) -> Option<String> {
        self.inner
            .state
            .lock()
            .expect("state lock")
            .get(key)
            .cloned()
    }

    fn fresh(&self, key: &str) -> bool {
        self.inner
            .checked
            .lock()
            .expect("checked lock")
            .get(key)
            .is_some_and(|at| at.elapsed() < self.inner.opts.tag_ttl)
    }

    fn mark_checked(&self, key: &str) {
        self.inner
            .checked
            .lock()
            .expect("checked lock")
            .insert(key.to_string(), Instant::now());
    }

    fn remember(&self, key: &str, etag: &str) {
        self.inner
            .state
            .lock()
            .expect("state lock")
            .insert(key.to_string(), etag.to_string());
        self.mark_checked(key);
    }

    fn forget(&self, key: &str) {
        self.inner.state.lock().expect("state lock").remove(key);
        self.inner.checked.lock().expect("checked lock").remove(key);
    }

    fn save_state(&self) -> Result<()> {
        let state = self.inner.state.lock().expect("state lock").clone();
        let body = serde_json::to_vec_pretty(&state).expect("state always serializes");
        let path = self.inner.store.root().join(STATE_FILE);
        crate::store::write_replacing(&path, &body, "remote state")
    }
}

fn load_state(store: &Store) -> BTreeMap<String, String> {
    let path = store.root().join(STATE_FILE);
    match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            tracing::warn!(error = %e, path = %path.display(), "ignoring unreadable remote state");
            BTreeMap::new()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => {
            tracing::warn!(error = %e, path = %path.display(), "ignoring unreadable remote state");
            BTreeMap::new()
        }
    }
}

fn sha256(bytes: &[u8]) -> Digest {
    let out = Sha256::digest(bytes);
    let mut b = [0u8; 32];
    b.copy_from_slice(&out);
    Digest::from_bytes(&b)
}

/// The remote, configured from the environment, or `None` for a local-only
/// store.
///
/// `ART_S3_BUCKET` selects S3; `ART_REMOTE_DIR` a directory standing in for
/// one. Setting both is an error rather than a precedence rule.
pub fn remote_from_env() -> Result<Option<Remote>> {
    let bucket = std::env::var("ART_S3_BUCKET")
        .ok()
        .filter(|v| !v.is_empty());
    let dir = std::env::var_os("ART_REMOTE_DIR").filter(|v| !v.is_empty());
    let bad = |m: String| Error::Io {
        context: m,
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad configuration"),
    };
    match (bucket, dir) {
        (Some(_), Some(_)) => Err(bad(
            "ART_S3_BUCKET and ART_REMOTE_DIR are both set; pick one".to_string(),
        )),
        (None, None) => Ok(None),
        (None, Some(dir)) => Ok(Some(Remote::fs(std::path::PathBuf::from(dir))?)),
        #[cfg(not(feature = "s3"))]
        (Some(_), None) => Err(bad(
            "ART_S3_BUCKET is set but this build has no S3 support (the `s3` feature)".into(),
        )),
        #[cfg(feature = "s3")]
        (Some(bucket), None) => {
            use crate::remote::s3::{DEFAULT_CONCURRENCY, DEFAULT_PART_SIZE, S3Settings};
            let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
            let need =
                |k: &str| var(k).ok_or_else(|| bad(format!("ART_S3_BUCKET is set but {k} is not")));
            let num = |k: &str, default: u64| -> Result<u64> {
                match var(k) {
                    None => Ok(default),
                    Some(v) => v
                        .parse()
                        .map_err(|_| bad(format!("{k} must be a whole number, got {v:?}"))),
                }
            };
            Ok(Some(Remote::s3(S3Settings {
                bucket,
                prefix: var("ART_S3_PREFIX").unwrap_or_else(|| "art/".into()),
                region: var("ART_S3_REGION").unwrap_or_else(|| "us-east-1".into()),
                endpoint: var("ART_S3_ENDPOINT"),
                access_key_id: need("ART_S3_ACCESS_KEY_ID")?,
                secret_access_key: need("ART_S3_SECRET_ACCESS_KEY")?,
                part_size: num("ART_S3_PART_SIZE", DEFAULT_PART_SIZE)?,
                concurrency: num("ART_S3_CONCURRENCY", DEFAULT_CONCURRENCY as u64)? as usize,
            })?))
        }
    }
}

/// Registry tuning from the environment: `ART_TAG_TTL`, `ART_SYNC_INTERVAL`
/// (durations like `30s`), `ART_CACHE_MAX_BYTES`, `ART_CACHE_MIN_FREE_BYTES`.
pub fn options_from_env(config: &crate::Config) -> Result<RegistryOptions> {
    let bad = |m: String| Error::Io {
        context: m,
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad configuration"),
    };
    let dur = |k: &str, default: Duration| -> Result<Duration> {
        match std::env::var(k).ok().filter(|v| !v.is_empty()) {
            None => Ok(default),
            Some(v) => crate::config::parse_duration(&v).map_err(|e| bad(format!("{k}: {e}"))),
        }
    };
    let bytes = |k: &str| -> Result<Option<u64>> {
        match std::env::var(k).ok().filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| bad(format!("{k} must be a byte count, got {v:?}"))),
        }
    };
    Ok(RegistryOptions {
        tag_ttl: dur("ART_TAG_TTL", DEFAULT_TAG_TTL)?,
        sync_interval: dur("ART_SYNC_INTERVAL", DEFAULT_SYNC_INTERVAL)?,
        cache_max_bytes: bytes("ART_CACHE_MAX_BYTES")?,
        // Twice the hard floor by default: evict well before the store's own
        // guard starts refusing writes.
        cache_min_free_bytes: bytes("ART_CACHE_MIN_FREE_BYTES")?
            .unwrap_or(config.min_free_bytes.saturating_mul(2)),
        min_age: config.gc_min_age.min(Duration::from_secs(600)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    struct Region {
        _dir: tempfile::TempDir,
        reg: Registry,
    }

    fn region(remote: &Remote, opts: RegistryOptions) -> Region {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&Config {
            root: dir.path().join("store"),
            min_free_bytes: 0,
            gc_min_age: Duration::ZERO,
            heyvm_images_dir: dir.path().join("images"),
        })
        .unwrap();
        Region {
            _dir: dir,
            reg: Registry::new(store, Some(remote.clone()), opts),
        }
    }

    fn opts() -> RegistryOptions {
        RegistryOptions {
            tag_ttl: Duration::ZERO,
            min_age: Duration::ZERO,
            ..Default::default()
        }
    }

    fn shared() -> (tempfile::TempDir, Remote) {
        let d = tempfile::tempdir().unwrap();
        let r = Remote::fs(d.path().join("bucket")).unwrap();
        (d, r)
    }

    /// Push the way the HTTP layer does: local insert, then publish.
    async fn push(reg: &Registry, bytes: &[u8]) -> Digest {
        let info = reg.store().insert_bytes(bytes.to_vec()).await.unwrap();
        reg.publish_blob(&info.digest).await.unwrap();
        info.digest
    }

    fn tag(s: &str) -> TagName {
        TagName::parse(s).unwrap()
    }

    #[tokio::test]
    async fn absent_fence_preserves_unknown_remote_and_peer_bytes() {
        for local in [false, true] {
            for before in [false, true] {
                let (_bucket, remote) = shared();
                let first = region(&remote, opts());
                let peer = region(&remote, opts());
                let owner = "a".repeat(64);
                let bytes = b"unattributed publication";
                let digest = sha256(bytes);
                if !before {
                    first.reg.revoke_retained_blob(&digest, &owner, false).await.unwrap();
                }
                if local {
                    peer.reg.store().insert_bytes(bytes.to_vec()).await.unwrap();
                } else {
                    remote.put(&keys::blob(&digest), bytes.to_vec(), Cond::Always).await.unwrap();
                }
                if before {
                    let registry = if local { &peer.reg } else { &first.reg };
                    assert!(registry.revoke_retained_blob(&digest, &owner, false).await.is_err());
                    assert!(!registry.ownership().unwrap().get(&digest).await.unwrap()
                        .is_some_and(|record| record.absence_fence));
                } else {
                    if local { assert!(peer.reg.reconcile_company_cache().await.is_err()); }
                    let ledger = first.reg.ownership().unwrap();
                    let mut record = ledger.get(&digest).await.unwrap().unwrap();
                    record.tombstone.as_mut().unwrap().requested_at = 1;
                    record.tombstone.as_mut().unwrap().purge_after = 1 + crate::ownership::RETENTION_SECONDS;
                    remote.put(&format!("company-blobs/{digest}.json"), serde_json::to_vec(&record).unwrap(), Cond::Always).await.unwrap();
                    assert!(first.reg.erase_retained_blob(&digest, &owner).await.is_err());
                    let result = first.reg.erase_company_blobs(&owner).await.unwrap();
                    assert_eq!(result[0]["status"], "blocked");
                    let record = ledger.get(&digest).await.unwrap().unwrap();
                    assert!(record.absence_conflicted);
                    assert!(!record.complete());
                }
                if local { assert!(peer.reg.store().has(&digest).await.unwrap()); }
                else { assert!(remote.head(&keys::blob(&digest)).await.unwrap().is_some()); }
            }
        }
    }

    #[tokio::test]
    async fn retained_member_rejects_new_tags_even_through_an_existing_manifest() {
        let (_bucket, remote) = shared();
        let region = region(&remote, opts());
        let registry = &region.reg;
        let cache = registry.ownership_cache().await.unwrap();
        let owner = "a".repeat(64);
        let digest = sha256(b"workspace snapshot");
        let lease = registry.ownership().unwrap().write(&digest, Some(&owner), cache, false).await.unwrap();
        assert_eq!(push(registry, b"workspace snapshot").await, digest);
        lease.finish().await.unwrap();
        let manifest = Manifest::new(crate::KIND_ROOTFS).with_entry("workspace", digest.clone(), 18);
        let md = registry.put_manifest(&manifest).await.unwrap();
        registry.set_tag(&tag("before"), &md, None).await.unwrap();
        registry.ownership().unwrap().revoke_blob(&digest, &owner, false).await.unwrap();
        assert!(registry.set_tag(&tag("after"), &md, None).await.is_err());
        assert!(registry.set_tag(&tag("direct"), &digest, None).await.is_err());
        assert!(registry.set_public(&digest).await.is_err());
        assert!(registry.put_manifest(&manifest).await.is_err());
        assert!(registry.store().has(&digest).await.unwrap(), "shared bytes are preserved");
    }

    #[tokio::test]
    async fn a_push_in_one_region_is_pullable_in_another() {
        let (_b, remote) = shared();
        let us = region(&remote, opts());
        let eu = region(&remote, opts());

        let blob = push(&us.reg, b"rootfs bytes").await;
        let m = Manifest::new(crate::KIND_ROOTFS).with_entry("rootfs.ext4", blob.clone(), 12);
        let md = us.reg.put_manifest(&m).await.unwrap();
        us.reg.set_tag(&tag("heyo/pg:16"), &md, None).await.unwrap();

        // eu has never seen any of it.
        assert!(!eu.reg.store().has(&blob).await.unwrap());
        let (d, etag) = eu.reg.get_tag(&tag("heyo/pg:16")).await.unwrap();
        assert_eq!(d, md);
        assert!(etag.is_some());
        assert_eq!(eu.reg.manifest(&md).await.unwrap(), m);
        let info = eu.reg.ensure_blob(&blob).await.unwrap();
        assert_eq!(info.size, 12);
        eu.reg.store().verify(&blob).await.unwrap();
    }

    #[tokio::test]
    async fn the_remote_never_holds_a_pointer_to_nothing() {
        let (_b, remote) = shared();
        let us = region(&remote, opts());
        // In neither store.
        let nowhere = Digest::parse(&"0".repeat(64)).unwrap();
        let m = Manifest::new(crate::KIND_GENERIC).with_entry("x", nowhere.clone(), 11);
        assert!(matches!(
            us.reg.put_manifest(&m).await,
            Err(Error::Missing(_))
        ));
        assert!(matches!(
            us.reg.set_tag(&tag("x"), &nowhere, None).await,
            Err(Error::Missing(_))
        ));
        // A manifest this region holds whose blob is gone everywhere.
        let gone = us
            .reg
            .store()
            .insert_bytes(b"gone".to_vec())
            .await
            .unwrap()
            .digest;
        let md = us
            .reg
            .store()
            .put_manifest(&Manifest::new(crate::KIND_GENERIC).with_entry("g", gone.clone(), 4))
            .await
            .unwrap();
        us.reg.store().evict_blob(&gone).await.unwrap();
        assert!(matches!(
            us.reg.set_tag(&tag("g"), &md, None).await,
            Err(Error::Missing(_))
        ));
        assert!(remote.head(&keys::manifest(&md)).await.unwrap().is_none());
    }

    /// A store that predates its remote: content only it holds is published
    /// by the first write that names it, so a client that skipped an upload
    /// because the cache said "already here" still succeeds.
    #[tokio::test]
    async fn writes_naming_pre_remote_content_publish_it_first() {
        let (_b, remote) = shared();
        let us = region(&remote, opts());
        let eu = region(&remote, opts());
        // Written straight to the cache, as everything was before S3.
        let store = us.reg.store();
        let old = store
            .insert_bytes(b"old image".to_vec())
            .await
            .unwrap()
            .digest;
        let old_m = Manifest::new(crate::KIND_ROOTFS).with_entry("rootfs.ext4", old.clone(), 9);
        let old_md = store.put_manifest(&old_m).await.unwrap();
        let older = store.insert_bytes(b"older".to_vec()).await.unwrap().digest;

        // A push that deduplicated against the cache: manifest only.
        let m = Manifest::new(crate::KIND_GENERIC).with_entry("x", older.clone(), 5);
        us.reg.put_manifest(&m).await.unwrap();
        assert!(remote.head(&keys::blob(&older)).await.unwrap().is_some());

        // Tagging a manifest only this region had publishes it and its blobs.
        us.reg
            .set_tag(&tag("heyo/old:1"), &old_md, None)
            .await
            .unwrap();
        assert!(
            remote
                .head(&keys::manifest(&old_md))
                .await
                .unwrap()
                .is_some()
        );
        assert!(remote.head(&keys::blob(&old)).await.unwrap().is_some());

        // And another region can pull all of it.
        let (d, _) = eu.reg.get_tag(&tag("heyo/old:1")).await.unwrap();
        assert_eq!(eu.reg.manifest(&d).await.unwrap(), old_m);
        eu.reg.ensure_blob(&old).await.unwrap();

        // Labels and public markers promote too.
        let lone = store.insert_bytes(b"lone".to_vec()).await.unwrap().digest;
        us.reg.set_public(&lone).await.unwrap();
        assert!(remote.head(&keys::blob(&lone)).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn tags_move_across_regions_and_compare_and_swap_holds() {
        let (_b, remote) = shared();
        let us = region(&remote, opts());
        let eu = region(&remote, opts());
        let a = push(&us.reg, b"a").await;
        let b = push(&us.reg, b"b").await;
        let t = tag("heyo/app:live");

        let e1 = us.reg.set_tag(&t, &a, None).await.unwrap().unwrap();
        assert_eq!(eu.reg.get_tag(&t).await.unwrap().0, a);
        let _e2 = eu.reg.set_tag(&t, &b, Some(e1.clone())).await.unwrap();
        // us still holds e1, which is now stale.
        assert!(matches!(
            us.reg.set_tag(&t, &a, Some(e1)).await,
            Err(Error::PreconditionFailed(_))
        ));
        assert_eq!(us.reg.get_tag(&t).await.unwrap().0, b);

        // A delete in one region is a 404 in the other once revalidated.
        assert!(us.reg.remove_tag(&t).await.unwrap());
        assert!(matches!(
            eu.reg.get_tag(&t).await,
            Err(Error::TagNotFound(_))
        ));
        assert!(eu.reg.store().get_tag(&t).await.is_err());
    }

    #[tokio::test]
    async fn a_fresh_tag_is_served_without_asking_and_a_dead_remote_serves_stale() {
        let (bucket, remote) = shared();
        let us = region(
            &remote,
            RegistryOptions {
                tag_ttl: Duration::from_secs(3600),
                ..opts()
            },
        );
        let a = push(&us.reg, b"a").await;
        us.reg.set_tag(&tag("t"), &a, None).await.unwrap();
        // Make the remote unreachable; within the TTL nothing notices.
        std::fs::rename(bucket.path().join("bucket"), bucket.path().join("gone")).unwrap();
        std::fs::write(bucket.path().join("bucket"), b"not a directory").unwrap();
        assert_eq!(us.reg.get_tag(&tag("t")).await.unwrap().0, a);
        // Past the TTL, the failure is logged and the cache still answers.
        us.reg.inner.checked.lock().unwrap().clear();
        assert_eq!(us.reg.get_tag(&tag("t")).await.unwrap().0, a);
    }

    #[tokio::test]
    async fn concurrent_cold_reads_fetch_once() {
        let (_b, remote) = shared();
        let us = region(&remote, opts());
        let eu = region(&remote, opts());
        let d = push(&us.reg, &vec![3u8; 3 * 1024 * 1024]).await;
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let reg = eu.reg.clone();
            let d = d.clone();
            tasks.push(tokio::spawn(async move { reg.ensure_blob(&d).await }));
        }
        let mut deduped = 0;
        for t in tasks {
            let info = t.await.unwrap().unwrap();
            deduped += info.deduped as u32;
        }
        // Every caller got the blob, and no second fill raced the first into
        // a dedup.
        assert_eq!(deduped, 0);
        eu.reg.store().verify(&d).await.unwrap();
    }

    #[tokio::test]
    async fn the_mirror_copies_remote_state_and_leaves_local_only_tags_alone() {
        let (_b, remote) = shared();
        let us = region(&remote, opts());
        let eu = region(&remote, opts());
        let d = push(&us.reg, b"x").await;
        us.reg.set_tag(&tag("heyo/x:1"), &d, None).await.unwrap();
        us.reg
            .set_repo(
                &RepoName::parse("heyo/x").unwrap(),
                &RepoMeta {
                    public: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        us.reg
            .set_label(&d, &Label::new(Some("x".into()), None).unwrap())
            .await
            .unwrap();
        // A tag only eu has: written straight to its cache.
        let own = eu.reg.store().insert_bytes(b"mine".to_vec()).await.unwrap();
        eu.reg
            .store()
            .set_tag(&tag("local-only"), &own.digest)
            .await
            .unwrap();

        let r = eu.reg.sync().await.unwrap();
        assert_eq!(r.fetched, 3);
        assert_eq!(r.local_only, 1);
        assert_eq!(eu.reg.store().get_tag(&tag("heyo/x:1")).await.unwrap(), d);
        assert!(eu.reg.store().get_label(&d).await.unwrap().is_some());
        eu.reg.refresh_public_index().await.unwrap();
        assert!(eu.reg.public_index().digests.contains(&d));

        // Removed remotely: removed here on the next pass. The local-only tag
        // survives every pass.
        us.reg.remove_tag(&tag("heyo/x:1")).await.unwrap();
        let r = eu.reg.sync().await.unwrap();
        assert_eq!(r.removed, 1);
        assert!(eu.reg.store().get_tag(&tag("heyo/x:1")).await.is_err());
        assert!(eu.reg.store().get_tag(&tag("local-only")).await.is_ok());

        // The state survives a restart: a new registry on the same root knows
        // what it mirrored.
        let again = Registry::new(eu.reg.store().clone(), Some(remote.clone()), opts());
        assert!(
            again
                .known_etag(&keys::repo(&RepoName::parse("heyo/x").unwrap()))
                .is_some()
        );
    }

    #[tokio::test]
    async fn eviction_drops_only_what_the_remote_holds_and_nothing_pinned() {
        let (_b, remote) = shared();
        let us = region(
            &remote,
            RegistryOptions {
                cache_max_bytes: Some(1),
                ..opts()
            },
        );
        let published = push(&us.reg, &vec![1u8; 64 * 1024]).await;
        let unpublished = us
            .reg
            .store()
            .insert_bytes(vec![2u8; 64 * 1024])
            .await
            .unwrap()
            .digest;
        let pinned = push(&us.reg, &vec![3u8; 64 * 1024]).await;
        let dest = us._dir.path().join("pin");
        us.reg
            .store()
            .materialize(&pinned, &dest, crate::Materialize::ReadOnly)
            .await
            .unwrap();

        let r = us.reg.evict().await.unwrap();
        assert_eq!(r.evicted, 1);
        assert!(!us.reg.store().has(&published).await.unwrap());
        assert!(us.reg.store().has(&unpublished).await.unwrap());
        assert!(us.reg.store().has(&pinned).await.unwrap());
        // And it comes back on demand.
        us.reg.ensure_blob(&published).await.unwrap();
    }

    #[tokio::test]
    async fn a_corrupt_remote_blob_is_never_cached() {
        let (bucket, remote) = shared();
        let us = region(&remote, opts());
        let eu = region(&remote, opts());
        let d = push(&us.reg, b"genuine").await;
        let path = bucket.path().join("bucket").join(keys::blob(&d));
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 0xff;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            eu.reg.ensure_blob(&d).await,
            Err(Error::DigestMismatch { .. })
        ));
        assert!(!eu.reg.store().has(&d).await.unwrap());
    }
}
