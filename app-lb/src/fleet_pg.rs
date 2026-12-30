//! The shared fleet store: one PostgreSQL that every app-lb in a fleet reads
//! and writes (`docs/design/fleet-shared-state.md` § 2).
//!
//! Used only when `APP_LB_FLEET_DATABASE_URL` is set. A single-server app-lb
//! never opens a connection and never links a line of this into its behaviour.
//!
//! **One table.** Every kind of record lives in `fleet.records`, keyed by
//! `(kind, key)`, rather than a table per kind: the change feed is then one
//! ordered index scan, and a transaction spanning kinds needs no union. Bodies
//! are `bytea`, the exact bytes the stores write to their files, so the local
//! snapshot is byte-for-byte what a single server would have written.
//!
//! **Revisions** come from one sequence. Every write transaction first takes
//! one advisory lock and holds it to commit, so revisions become visible in the
//! order they were allocated: a reader that has seen revision N can never later
//! find a committed N-1. Without that, a slow transaction's change would be
//! skipped by every feed that had already moved past it. Writes are admin
//! mutations, so serializing them costs nothing that matters.
//!
//! **Deletes are tombstones** (`body IS NULL`) carrying a revision of their
//! own, so the feed reports them. They are kept seven days; a host away longer
//! than that resynchronizes in full when it starts, which it does anyway.
//!
//! **Calls from synchronous code.** The stores are synchronous and are called
//! from async handlers, from startup before any runtime exists, and from the
//! proxy. A dedicated thread owns a small runtime and the connection pool; a
//! call hands it a job and waits, bounded by `APP_LB_FLEET_TIMEOUT_MS`. On a
//! multi-thread runtime the wait goes through `block_in_place`, so a worker
//! thread is handed off rather than stalled.

use crate::fleet_store::{Change, Expect, Revision, StoreError, Transactional, Write};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const URL_ENV: &str = "APP_LB_FLEET_DATABASE_URL";
/// A CA bundle to verify the fleet database's certificate with, when the
/// system's is not where [`CA_BUNDLES`] looks.
pub const CA_ENV: &str = "APP_LB_FLEET_CA_FILE";
/// Where distributions keep the system CA bundle.
const CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// The TLS client for the fleet database. This binary's openssl is built from
/// source (`openssl-src`), so its default trust store is `/usr/local/ssl`,
/// which no distribution fills: every certificate would fail to verify. Trust
/// the system bundle instead, or `APP_LB_FLEET_CA_FILE`.
/// The CA bundle every TLS client in this binary verifies servers with:
/// `APP_LB_FLEET_CA_FILE`, else the first system bundle that exists.
pub fn ca_bundle() -> Option<String> {
    let explicit = std::env::var(CA_ENV).ok().filter(|p| !p.trim().is_empty());
    explicit.or_else(|| {
        CA_BUNDLES
            .iter()
            .find(|p| std::path::Path::new(p).exists())
            .map(|p| p.to_string())
    })
}

fn tls_connector() -> io::Result<openssl::ssl::SslConnector> {
    let mut builder = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
        .map_err(io::Error::other)?;
    match ca_bundle() {
        Some(path) => builder
            .set_ca_file(&path)
            .map_err(|e| io::Error::other(format!("{CA_ENV} {path}: {e}")))?,
        None => tracing::warn!(
            "no system CA bundle found; a fleet database reached over TLS will not verify (set {CA_ENV})"
        ),
    }
    Ok(builder.build())
}
pub const TIMEOUT_ENV: &str = "APP_LB_FLEET_TIMEOUT_MS";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// The schema every host shares. Tests use their own.
pub const SCHEMA: &str = "fleet";

/// Taken by every write transaction; see the module docs. Arbitrary, but
/// fixed: every app-lb in a fleet must agree on it.
const WRITE_LOCK: i64 = 0x6170_706c_6266_6c74; // "applbflt"
/// Taken while migrating, so two hosts starting together do not both try.
const MIGRATE_LOCK: i64 = 0x6170_706c_626d_6967; // "applbmig"
/// How long a tombstone outlives the delete it records.
pub const TOMBSTONE_DAYS: i32 = 7;

/// `{s}` is the schema.
const MIGRATIONS: &[(i32, &str)] = &[
    (
        1,
        r#"
CREATE SEQUENCE {s}.revision;
CREATE TABLE {s}.records (
    kind       text        NOT NULL,
    key        text        NOT NULL,
    body       bytea,
    revision   bigint      NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text        NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE INDEX records_by_revision ON {s}.records (revision);
CREATE TABLE {s}.leases (
    name       text        PRIMARY KEY,
    holder     text        NOT NULL,
    epoch      bigint      NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE TABLE {s}.meta (
    name       text        PRIMARY KEY,
    value      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION {s}.notify_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('{s}_changes', NEW.revision::text);
    RETURN NULL;
END $$;
CREATE TRIGGER records_notify AFTER INSERT OR UPDATE ON {s}.records
    FOR EACH ROW EXECUTE FUNCTION {s}.notify_change();
"#,
    ),
    (
        2,
        r#"
CREATE TABLE {s}.hosts (
    host         text        PRIMARY KEY,
    address      text,
    boot_id      text        NOT NULL,
    state        text        NOT NULL DEFAULT 'active',
    heartbeat_at timestamptz NOT NULL DEFAULT now()
);
"#,
    ),
    (
        3,
        r#"
CREATE TABLE {s}.host_demand (
    host        text        NOT NULL,
    deployment  text        NOT NULL,
    in_flight   bigint      NOT NULL,
    waiters     bigint      NOT NULL,
    ready       bigint      NOT NULL,
    booting     bigint      NOT NULL,
    idle_secs   bigint      NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (host, deployment)
);
CREATE TABLE {s}.placement_targets (
    deployment  text        NOT NULL,
    host        text        NOT NULL,
    desired     bigint      NOT NULL,
    generation  bigint      NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (deployment, host)
);
"#,
    ),
    (
        4,
        // Each host's capacity, written by that host alone with its
        // heartbeat. Nullable: a host on an older binary never writes it, and
        // the placement controller then splits evenly, as it always has.
        r#"
ALTER TABLE {s}.hosts
    ADD COLUMN cpus         bigint,
    ADD COLUMN mem_total_mb bigint,
    ADD COLUMN mem_free_mb  bigint,
    ADD COLUMN at_capacity  boolean NOT NULL DEFAULT false,
    ADD COLUMN capacity_at  timestamptz;
"#,
    ),
    (
        5,
        // What else a host publishes with its heartbeat (`HostFacts`): the VM
        // drivers it boots, its idle vCPUs, and its spread deployments' VMs.
        r#"
ALTER TABLE {s}.hosts ADD COLUMN facts text;
ALTER TABLE {s}.hosts ADD COLUMN facts_at timestamptz;
"#,
    ),
];

/// How old a host's report (its capacity and its facts, written together by
/// its heartbeat) may be before nothing believes it: its binary may predate
/// them, or it stopped heartbeating. Six heartbeats. A stale or missing
/// report means "unknown": the spread split falls back to even, and
/// placement never chooses that host automatically.
pub const REPORT_STALE_SECS: f64 = 30.0;

const UPSERT_ANY: &str = "INSERT INTO {s}.records (kind, key, body, revision, updated_by)
     VALUES ($1, $2, $3, nextval('{s}.revision'), $4)
     ON CONFLICT (kind, key) DO UPDATE
     SET body = EXCLUDED.body, revision = EXCLUDED.revision,
         updated_at = now(), updated_by = EXCLUDED.updated_by
     RETURNING revision";
const UPSERT_ABSENT: &str = "INSERT INTO {s}.records (kind, key, body, revision, updated_by)
     VALUES ($1, $2, $3, nextval('{s}.revision'), $4)
     ON CONFLICT (kind, key) DO UPDATE
     SET body = EXCLUDED.body, revision = EXCLUDED.revision,
         updated_at = now(), updated_by = EXCLUDED.updated_by
     WHERE {s}.records.body IS NULL
     RETURNING revision";
const UPDATE_AT: &str = "UPDATE {s}.records
     SET body = $3, revision = nextval('{s}.revision'), updated_at = now(), updated_by = $4
     WHERE kind = $1 AND key = $2 AND revision = $5 AND body IS NOT NULL
     RETURNING revision";
const TOMBSTONE_ANY: &str = "UPDATE {s}.records
     SET body = NULL, revision = nextval('{s}.revision'), updated_at = now(), updated_by = $3
     WHERE kind = $1 AND key = $2 AND body IS NOT NULL
     RETURNING revision";
const TOMBSTONE_AT: &str = "UPDATE {s}.records
     SET body = NULL, revision = nextval('{s}.revision'), updated_at = now(), updated_by = $3
     WHERE kind = $1 AND key = $2 AND revision = $4 AND body IS NOT NULL
     RETURNING revision";
const CURRENT: &str =
    "SELECT revision FROM {s}.records WHERE kind = $1 AND key = $2 AND body IS NOT NULL";
const GET: &str =
    "SELECT body, revision FROM {s}.records WHERE kind = $1 AND key = $2 AND body IS NOT NULL";
#[cfg_attr(not(test), allow(dead_code))]
const LIST: &str =
    "SELECT key, body, revision FROM {s}.records WHERE kind = $1 AND body IS NOT NULL";
const CHANGES: &str = "SELECT revision, kind, key, body FROM {s}.records
     WHERE revision > $1 ORDER BY revision LIMIT $2";
const FENCE: &str = "SELECT 1 FROM {s}.leases
     WHERE name = $1 AND holder = $2 AND epoch = $3 AND expires_at > now() FOR SHARE";
const ACQUIRE: &str = "INSERT INTO {s}.leases (name, holder, epoch, expires_at)
     VALUES ($1, $2, 1, now() + $3 * interval '1 millisecond')
     ON CONFLICT (name) DO UPDATE
     SET holder = EXCLUDED.holder, epoch = {s}.leases.epoch + 1, expires_at = EXCLUDED.expires_at
     WHERE {s}.leases.expires_at <= now()
     RETURNING epoch";
const RENEW: &str = "UPDATE {s}.leases SET expires_at = now() + $4 * interval '1 millisecond'
     WHERE name = $1 AND holder = $2 AND epoch = $3 AND expires_at > now()
     RETURNING epoch";
const RELEASE: &str = "UPDATE {s}.leases SET expires_at = now()
     WHERE name = $1 AND holder = $2 AND epoch = $3";
const GC: &str = "DELETE FROM {s}.records
     WHERE body IS NULL AND updated_at < now() - make_interval(days => $1)";

/// Every record of every kind, read in one consistent snapshot, with the
/// revision a feed should continue from.
#[derive(Debug, Default)]
pub struct Snapshot {
    pub cursor: Revision,
    /// `(kind, key, body, revision)`.
    pub records: Vec<(String, String, Vec<u8>, Revision)>,
    /// Whether some host has already seeded this database.
    pub seeded: Option<String>,
    /// The writer's WAL timeline when the snapshot was read ([`TIMELINE`]).
    pub timeline: Option<i64>,
    /// The kinds of record the fleet has been seeded with. A kind a newer
    /// app-lb adds is missing here until a host seeds it from its own files
    /// ([`PgStore::seed_kind`]), rather than having those files replaced by
    /// the nothing the fleet holds.
    pub kinds: std::collections::BTreeSet<String>,
}

/// One deployment's placement: `(deployment, generation, [(host, desired)])`.
pub type PlacementPlan = (String, u64, Vec<(String, u32)>);

/// One host's numbers for one `spread` deployment (`host_demand`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DemandReport {
    pub in_flight: u64,
    pub waiters: u64,
    pub ready: u64,
    pub booting: u64,
    /// Seconds since the pool last saw activity; `u32::MAX` for an empty one.
    pub idle_secs: u64,
}

/// One host's capacity, as it last reported it (`hosts`, migration 4).
///
/// Memory is what decides whether the host's VM daemon admits another VM, so
/// it is what placement weighs. `full` says the host should take no new
/// replicas: its daemon recently refused a create for capacity, or it has
/// almost no memory left.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capacity {
    pub cpus: u32,
    pub mem_total_mb: u64,
    pub mem_free_mb: u64,
    pub full: bool,
}

/// One fleet member as the hosts table has it.
#[derive(Debug, Clone, PartialEq)]
pub struct HostRow {
    pub host: String,
    /// Where peers reach its ingress (`APP_LB_FLEET_ADDRESS`); `None` when it
    /// takes no hops.
    pub address: Option<String>,
    pub state: String,
    pub boot_id: String,
    /// Seconds since its last heartbeat.
    pub age_secs: f64,
    /// Its capacity, while its report is fresh ([`REPORT_STALE_SECS`]).
    /// `None` for a host on an older binary, in file mode, or gone quiet.
    /// The one source of memory and `full` for both the spread split and
    /// the placement of new pools.
    pub capacity: Option<Capacity>,
    /// What else it said, under the same staleness rule: the drivers it can
    /// boot, its idle vCPUs, and its spread VMs. `None` for a host whose
    /// binary publishes none, which placement treats as unknown rather than
    /// incapable.
    pub facts: Option<HostFacts>,
}

/// What a host publishes with its heartbeat beside its [`Capacity`]
/// (`hosts.facts`, migration 5): the VM drivers it can boot, its idle vCPUs,
/// and which VMs of its `spread` deployments it holds. Additive JSON: a
/// field a newer binary adds is ignored here, and one this binary expects
/// and finds missing is empty. Memory is not here on purpose: it lives in
/// [`Capacity`], so placement and the spread split read the same numbers.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HostFacts {
    /// Driver names (`firecracker`, `kvm`, `libvirt`, `lxc`). `None` when
    /// the host could not tell, which is not the same as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drivers: Option<Vec<String>>,
    /// Idle vCPUs, estimated from the host's CPU use. A tie-break only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus_free: Option<f64>,
    /// `sandbox id -> deployment id` for the VMs this host runs for its
    /// `spread` deployments: where an admin call naming one of them goes.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub vms: std::collections::BTreeMap<String, String>,
    /// Every VM its daemon runs, app-lb's or not (cloud sandboxes, adopted
    /// VMs), from the daemon's usage snapshot. Weighs the placement of new
    /// pools; `None` before the first sample or from an older binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_count: Option<u32>,
    /// Whether its daemon can build images (a `build` block): heyvmd runs the
    /// `docker` CLI on its own host. `None` from an older binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builds_images: Option<bool>,
}

impl HostFacts {
    fn parse(body: Option<String>, age: Option<f64>) -> Option<Self> {
        if age.is_none_or(|a| a > REPORT_STALE_SECS) {
            return None;
        }
        serde_json::from_str(&body?).ok()
    }

    /// Whether this host says it can boot `driver`; `None` when it never said.
    pub fn supports(&self, driver: &str) -> Option<bool> {
        self.drivers.as_ref().map(|d| d.iter().any(|x| x == driver))
    }
}

/// A live record with its last writer: `(key, body, revision, updated_by)`.
pub type Written = (String, Vec<u8>, Revision, String);

/// Why a call failed.
#[derive(Debug)]
pub enum PgFailure {
    /// The database could not be reached, or did not answer in time.
    Unavailable(String),
    /// A compare-and-swap or a fence did not hold.
    Store(StoreError),
    /// The database answered with an error: a bug, or a schema this binary
    /// does not understand.
    Query(String),
}

impl std::fmt::Display for PgFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "fleet store unavailable: {m}"),
            Self::Store(e) => e.fmt(f),
            Self::Query(m) => write!(f, "fleet store query failed: {m}"),
        }
    }
}

/// The error a store sees when the database is out of reach. Recognisable with
/// [`is_unavailable`], so a handler can answer 503 rather than 500.
#[derive(Debug)]
pub struct Unavailable(pub String);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fleet store unavailable: {}", self.0)
    }
}

impl std::error::Error for Unavailable {}

#[cfg_attr(not(test), allow(dead_code))]
pub fn is_unavailable(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Unavailable>())
}

impl From<PgFailure> for StoreError {
    fn from(f: PgFailure) -> Self {
        match f {
            PgFailure::Store(e) => e,
            PgFailure::Unavailable(m) => StoreError::Io(io::Error::other(Unavailable(m))),
            PgFailure::Query(m) => StoreError::Io(io::Error::other(m)),
        }
    }
}

impl From<PgFailure> for io::Error {
    fn from(f: PgFailure) -> Self {
        StoreError::from(f).into()
    }
}

fn classify(e: tokio_postgres::Error) -> PgFailure {
    match e.as_db_error() {
        // Connection exceptions, operator intervention (shutdown, restart) and
        // too many connections are the database being away, not a bad query.
        Some(db) => {
            let code = db.code().code();
            // 25006: a write reached a read-only server — a standby, or a
            // demoted primary — so the writer is elsewhere, not the query bad.
            if code.starts_with("08")
                || code.starts_with("57")
                || code == "53300"
                || code == "25006"
            {
                PgFailure::Unavailable(db.to_string())
            } else {
                PgFailure::Query(db.to_string())
            }
        }
        None => PgFailure::Unavailable(e.to_string()),
    }
}

/// Errors on a server that cannot take writes, so a pooled connection to it is
/// discarded and the next one is opened against the URL's hosts again.
/// Allowed in a read-only transaction and on a hot standby: it writes nothing.
const READ_WRITE_CHECK: &str = "DO $$BEGIN IF pg_is_in_recovery() OR current_setting('transaction_read_only')::bool \
     THEN RAISE EXCEPTION 'the fleet store is read-only here'; END IF; END$$";

/// With one host there is nowhere else to go, so a pooled connection is
/// reused as is. With several (a primary and its standbys, with
/// `target_session_attrs=read-write`) a connection opened to the primary can
/// outlive its role: after a failover the old primary may come back
/// read-only, and the connection would keep reading its stale state. Each
/// reuse then checks the server still takes writes, one round trip.
fn recycling_for(config: &tokio_postgres::Config) -> RecyclingMethod {
    if config.get_hosts().len() > 1 {
        RecyclingMethod::Custom(READ_WRITE_CHECK.to_string())
    } else {
        RecyclingMethod::Fast
    }
}

/// The server's current WAL timeline: 1 from `initdb`, +1 at every promotion.
/// A change means another node became the writer and may be missing the old
/// writer's last changes, so revisions can repeat or go backwards.
const TIMELINE: &str =
    "SELECT ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::bigint";

type Job = Box<dyn FnOnce(Pool) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// A connection to the fleet database. Cheap to share; every call goes through
/// one worker thread's pool.
pub struct PgStore {
    jobs: tokio::sync::mpsc::UnboundedSender<Job>,
    config: tokio_postgres::Config,
    tls: postgres_openssl::MakeTlsConnector,
    schema: String,
    /// `updated_by` on every write, and the lease holder's name.
    host: String,
    timeout: Duration,
    /// Whether the last call reached the database. Read by the admin API to
    /// refuse mutations up front, and reported by `/whoami`.
    up: AtomicBool,
    last_error: Mutex<Option<String>>,
    /// Blocking calls so far, for tests of what a caller costs.
    #[cfg(test)]
    pub(crate) calls: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the config: it holds the password.
        f.debug_struct("PgStore")
            .field("schema", &self.schema)
            .field("host", &self.host)
            .field("up", &self.up.load(Ordering::Relaxed))
            .finish()
    }
}

impl PgStore {
    /// Parse the URL and start the worker. Connects nothing yet: the first
    /// call does, so a database that is down at startup is a failed call, not
    /// a failed start.
    pub fn open(url: &str, host: &str, timeout: Duration) -> io::Result<Arc<Self>> {
        Self::open_in(url, host, timeout, SCHEMA)
    }

    pub fn open_in(
        url: &str,
        host: &str,
        timeout: Duration,
        schema: &str,
    ) -> io::Result<Arc<Self>> {
        let mut config: tokio_postgres::Config = url.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{URL_ENV} is not a PostgreSQL URL: {e}"),
            )
        })?;
        if config.get_connect_timeout().is_none() {
            config.connect_timeout(timeout);
        }
        config.application_name(format!("app-lb {host}"));
        let tls = postgres_openssl::MakeTlsConnector::new(tls_connector()?);
        let manager = Manager::from_config(
            config.clone(),
            tls.clone(),
            ManagerConfig {
                recycling_method: recycling_for(&config),
            },
        );
        let pool = Pool::builder(manager)
            .max_size(4)
            .wait_timeout(Some(timeout))
            .create_timeout(Some(timeout))
            .recycle_timeout(Some(timeout))
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .build()
            .map_err(io::Error::other)?;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Job>();
        std::thread::Builder::new()
            .name("fleet-store".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("the fleet store's runtime");
                rt.block_on(async move {
                    while let Some(job) = rx.recv().await {
                        tokio::spawn(job(pool.clone()));
                    }
                });
            })?;
        Ok(Arc::new(Self {
            jobs: tx,
            config,
            tls,
            schema: schema.to_string(),
            host: host.to_string(),
            timeout,
            up: AtomicBool::new(false),
            last_error: Mutex::new(None),
            #[cfg(test)]
            calls: Default::default(),
        }))
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// The `LISTEN` channel the change trigger notifies.
    pub fn channel(&self) -> String {
        format!("{}_changes", self.schema)
    }

    pub fn available(&self) -> bool {
        self.up.load(Ordering::Relaxed)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn sql(&self, template: &str) -> String {
        template.replace("{s}", &self.schema)
    }

    fn observe<T>(&self, r: &Result<T, PgFailure>) {
        match r {
            Err(PgFailure::Unavailable(m)) => {
                if self.up.swap(false, Ordering::Relaxed) {
                    tracing::warn!(error = %m, "fleet store unreachable; serving from the local snapshot, mutations refused");
                }
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(m.clone());
            }
            _ => {
                if !self.up.swap(true, Ordering::Relaxed) {
                    tracing::info!("fleet store reachable");
                }
            }
        }
    }

    fn submit<T, F, Fut>(&self, f: F, reply: impl FnOnce(Result<T, PgFailure>) + Send + 'static)
    where
        T: Send + 'static,
        F: FnOnce(Pool) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, PgFailure>> + Send + 'static,
    {
        let timeout = self.timeout;
        let job: Job = Box::new(move |pool| {
            Box::pin(async move {
                let r = match tokio::time::timeout(timeout, f(pool)).await {
                    Ok(r) => r,
                    Err(_) => Err(PgFailure::Unavailable(format!(
                        "no answer within {} ms",
                        timeout.as_millis()
                    ))),
                };
                reply(r);
            })
        });
        // A send that fails drops the job, and the reply with it, which the
        // caller reads as the worker being gone.
        let _ = self.jobs.send(job);
    }

    /// Run `f` on the worker and wait for it, from any thread.
    pub fn call_blocking<T, F, Fut>(&self, f: F) -> Result<T, PgFailure>
    where
        T: Send + 'static,
        F: FnOnce(Pool) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, PgFailure>> + Send + 'static,
    {
        #[cfg(test)]
        self.calls.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.submit(f, move |r| {
            let _ = tx.send(r);
        });
        let deadline = self.timeout + Duration::from_secs(1);
        let wait = || rx.recv_timeout(deadline);
        let r = match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(wait)
            }
            _ => wait(),
        };
        let r = r.unwrap_or_else(|_| {
            Err(PgFailure::Unavailable(
                "the fleet store worker did not answer".into(),
            ))
        });
        self.observe(&r);
        r
    }

    /// Run `f` on the worker and await it.
    pub async fn call<T, F, Fut>(&self, f: F) -> Result<T, PgFailure>
    where
        T: Send + 'static,
        F: FnOnce(Pool) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, PgFailure>> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.submit(f, move |r| {
            let _ = tx.send(r);
        });
        let r = rx.await.unwrap_or_else(|_| {
            Err(PgFailure::Unavailable(
                "the fleet store worker did not answer".into(),
            ))
        });
        self.observe(&r);
        r
    }

    /// Create the schema, or bring it up to this binary's version.
    pub fn migrate(&self) -> Result<(), PgFailure> {
        let schema = self.schema.clone();
        self.call_blocking(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let tx = c.transaction().await.map_err(classify)?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATE_LOCK])
                .await
                .map_err(classify)?;
            tx.batch_execute(&format!(
                "CREATE SCHEMA IF NOT EXISTS {schema};
                 CREATE TABLE IF NOT EXISTS {schema}.migrations (
                     version    integer     PRIMARY KEY,
                     applied_at timestamptz NOT NULL DEFAULT now())"
            ))
            .await
            .map_err(classify)?;
            let applied: Vec<i32> = tx
                .query(&format!("SELECT version FROM {schema}.migrations"), &[])
                .await
                .map_err(classify)?
                .iter()
                .map(|r| r.get(0))
                .collect();
            for (version, sql) in MIGRATIONS {
                if applied.contains(version) {
                    continue;
                }
                tx.batch_execute(&sql.replace("{s}", &schema))
                    .await
                    .map_err(classify)?;
                tx.execute(
                    &format!("INSERT INTO {schema}.migrations (version) VALUES ($1)"),
                    &[version],
                )
                .await
                .map_err(classify)?;
                tracing::info!(version, schema = %schema, "fleet store migrated");
            }
            let newest = MIGRATIONS.last().map_or(0, |(v, _)| *v);
            if let Some(ahead) = applied.iter().copied().filter(|v| *v > newest).max() {
                tracing::warn!(
                    schema = %schema,
                    database = ahead,
                    binary = newest,
                    "the fleet store was migrated by a newer app-lb; this one only writes what it knows"
                );
            }
            tx.commit().await.map_err(classify)?;
            Ok(())
        })
    }

    pub fn get(&self, kind: &str, key: &str) -> Result<Option<(Vec<u8>, Revision)>, PgFailure> {
        let (sql, kind, key) = (self.sql(GET), kind.to_string(), key.to_string());
        self.call_blocking(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            // These reads run in lifecycle checks, often while a mutation
            // gate is held. Explicit parameter types avoid preparing and
            // closing a statement across regions for every lookup. Results
            // still come from the authority on every call; none are cached.
            let row = c.query_typed_opt(&sql, &[
                (&kind, tokio_postgres::types::Type::TEXT),
                (&key, tokio_postgres::types::Type::TEXT),
            ]).await.map_err(classify)?;
            Ok(row.map(|r| (r.get::<_, Vec<u8>>(0), r.get::<_, i64>(1) as Revision)))
        })
    }

    /// Which records of `kinds` exist, as `(kind, key)`. One read, and no
    /// bodies: for a caller that asks about many keys at once.
    pub fn keys(&self, kinds: &[&str]) -> Result<HashSet<(String, String)>, PgFailure> {
        let sql = self.sql("SELECT kind, key FROM {s}.records WHERE kind = ANY($1) AND body IS NOT NULL");
        let kinds: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
        self.call_blocking(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c.query_typed(&sql, &[(&kinds, tokio_postgres::types::Type::TEXT_ARRAY)])
                .await.map_err(classify)?;
            Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
        })
    }

    /// Every live record of `kind` with its last writer, for a writer that
    /// must tell its own records from everyone else's (the importer).
    #[allow(dead_code)]
    pub fn list_records(&self, kind: &str) -> Result<Vec<Written>, PgFailure> {
        let sql = self.sql(
            "SELECT key, body, revision, updated_by FROM {s}.records WHERE kind = $1 AND body IS NOT NULL",
        );
        let kind = kind.to_string();
        self.call_blocking(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c.query_typed(&sql, &[(&kind, tokio_postgres::types::Type::TEXT)])
                .await.map_err(classify)?;
            Ok(rows
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get::<_, i64>(2) as Revision, r.get(3)))
                .collect())
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn list(&self, kind: &str) -> Result<Vec<(String, Vec<u8>, Revision)>, PgFailure> {
        let (sql, kind) = (self.sql(LIST), kind.to_string());
        self.call_blocking(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c.query_typed(&sql, &[(&kind, tokio_postgres::types::Type::TEXT)])
                .await.map_err(classify)?;
            Ok(rows
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get::<_, i64>(2) as Revision))
                .collect())
        })
    }

    pub fn put(
        &self,
        kind: &str,
        key: &str,
        body: &[u8],
        expect: Expect,
        fence: Option<(&str, u64)>,
    ) -> Result<Revision, PgFailure> {
        let write = Write::Put {
            kind: kind.to_string(),
            key: key.to_string(),
            body: body.to_vec(),
            expect,
        };
        Ok(self.write_all(vec![write], fence)?[0])
    }

    /// The revision of the tombstone, or `None` when there was nothing to delete.
    pub fn delete(
        &self,
        kind: &str,
        key: &str,
        expect: Expect,
        fence: Option<(&str, u64)>,
    ) -> Result<Option<Revision>, PgFailure> {
        let write = Write::Delete {
            kind: kind.to_string(),
            key: key.to_string(),
            expect,
        };
        let rev = self.write_all(vec![write], fence)?[0];
        Ok((rev != 0).then_some(rev))
    }

    fn write_all(
        &self,
        writes: Vec<Write>,
        fence: Option<(&str, u64)>,
    ) -> Result<Vec<Revision>, PgFailure> {
        let ctx = WriteCtx::new(self);
        let fence = fence.map(|(n, e)| (n.to_string(), e as i64));
        self.call_blocking(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let tx = c.transaction().await.map_err(classify)?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&WRITE_LOCK])
                .await
                .map_err(classify)?;
            if let Some((lease, epoch)) = &fence {
                let held = tx
                    .query_opt(&ctx.fence, &[lease, &ctx.host, epoch])
                    .await
                    .map_err(classify)?;
                if held.is_none() {
                    return Err(PgFailure::Store(StoreError::Fenced {
                        lease: lease.clone(),
                    }));
                }
            }
            let mut revisions = Vec::with_capacity(writes.len());
            for w in &writes {
                revisions.push(ctx.apply(&tx, w).await?);
            }
            tx.commit().await.map_err(classify)?;
            Ok(revisions)
        })
    }

    /// Every live record in one consistent read, with the cursor to follow
    /// changes from.
    pub fn snapshot(&self) -> Result<Snapshot, PgFailure> {
        let schema = self.schema.clone();
        self.call_blocking(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let tx = c
                .build_transaction()
                .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await
                .map_err(classify)?;
            let cursor: i64 = tx
                .query_one(
                    &format!("SELECT coalesce(max(revision), 0) FROM {schema}.records"),
                    &[],
                )
                .await
                .map_err(classify)?
                .get(0);
            let records = tx
                .query(
                    &format!(
                        "SELECT kind, key, body, revision FROM {schema}.records WHERE body IS NOT NULL"
                    ),
                    &[],
                )
                .await
                .map_err(classify)?
                .iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get::<_, i64>(3) as Revision))
                .collect();
            let seeded = tx
                .query_opt(
                    &format!("SELECT value FROM {schema}.meta WHERE name = 'seeded'"),
                    &[],
                )
                .await
                .map_err(classify)?
                .map(|r| r.get(0));
            let mut kinds: std::collections::BTreeSet<String> = tx
                .query(
                    &format!("SELECT substr(name, 6) FROM {schema}.meta WHERE name LIKE 'kind:%'"),
                    &[],
                )
                .await
                .map_err(classify)?
                .iter()
                .map(|r| r.get(0))
                .collect();
            // A kind with any row, live or deleted, has been written to, so
            // seeded in effect — which also covers a store seeded before
            // kinds were recorded.
            kinds.extend(
                tx.query(&format!("SELECT DISTINCT kind FROM {schema}.records"), &[])
                    .await
                    .map_err(classify)?
                    .iter()
                    .map(|r| r.get::<_, String>(0)),
            );
            let timeline = tx
                .query_one(TIMELINE, &[])
                .await
                .map_err(classify)?
                .get(0);
            tx.commit().await.map_err(classify)?;
            Ok(Snapshot {
                cursor: cursor as Revision,
                records,
                kinds,
                seeded,
                timeline: Some(timeline),
            })
        })
    }

    /// Write a host's records into a database nobody has seeded yet, and mark
    /// it seeded, in one transaction. `Ok(false)` when another host got there
    /// first, in which case nothing was written.
    pub fn seed(&self, writes: Vec<Write>, kinds: Vec<String>) -> Result<bool, PgFailure> {
        let ctx = WriteCtx::new(self);
        let schema = self.schema.clone();
        self.call_blocking(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let tx = c.transaction().await.map_err(classify)?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&WRITE_LOCK])
                .await
                .map_err(classify)?;
            let claimed = tx
                .query_opt(
                    &format!(
                        "INSERT INTO {schema}.meta (name, value) VALUES ('seeded', $1)
                         ON CONFLICT (name) DO NOTHING RETURNING name"
                    ),
                    &[&ctx.host],
                )
                .await
                .map_err(classify)?;
            if claimed.is_none() {
                return Ok(false);
            }
            for w in &writes {
                ctx.apply(&tx, w).await?;
            }
            for kind in &kinds {
                tx.execute(
                    &format!(
                        "INSERT INTO {schema}.meta (name, value) VALUES ('kind:' || $1, $2)
                         ON CONFLICT (name) DO NOTHING"
                    ),
                    &[kind, &ctx.host],
                )
                .await
                .map_err(classify)?;
            }
            tx.commit().await.map_err(classify)?;
            Ok(true)
        })
    }

    /// Seed one kind the fleet has never held, from this host's records:
    /// each is inserted only where the fleet has no row for its key at all,
    /// live or deleted, so nothing is overwritten or resurrected. `None`
    /// when another host seeded the kind first.
    pub fn seed_kind(
        &self,
        kind: &str,
        records: Vec<(String, Vec<u8>)>,
    ) -> Result<Option<usize>, PgFailure> {
        let schema = self.schema.clone();
        let host = self.host.clone();
        let kind = kind.to_string();
        self.call_blocking(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let tx = c.transaction().await.map_err(classify)?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&WRITE_LOCK])
                .await
                .map_err(classify)?;
            let claimed = tx
                .query_opt(
                    &format!(
                        "INSERT INTO {schema}.meta (name, value) VALUES ('kind:' || $1, $2)
                         ON CONFLICT (name) DO NOTHING RETURNING name"
                    ),
                    &[&kind, &host],
                )
                .await
                .map_err(classify)?;
            if claimed.is_none() {
                return Ok(None);
            }
            let mut inserted = 0;
            for (key, body) in &records {
                let row = tx
                    .query_opt(
                        &format!(
                            "INSERT INTO {schema}.records (kind, key, body, revision, updated_by)
                             VALUES ($1, $2, $3, nextval('{schema}.revision'), $4)
                             ON CONFLICT (kind, key) DO NOTHING RETURNING revision"
                        ),
                        &[&kind, key, body, &host],
                    )
                    .await
                    .map_err(classify)?;
                inserted += usize::from(row.is_some());
            }
            tx.commit().await.map_err(classify)?;
            Ok(Some(inserted))
        })
    }

    /// The writer's current WAL timeline ([`TIMELINE`]).
    pub async fn timeline(&self) -> Result<i64, PgFailure> {
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            Ok(c.query_one(TIMELINE, &[]).await.map_err(classify)?.get(0))
        })
        .await
    }

    pub async fn changes_after(
        &self,
        cursor: Revision,
        limit: usize,
    ) -> Result<Vec<Change>, PgFailure> {
        let sql = self.sql(CHANGES);
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c
                .query(&sql, &[&(cursor as i64), &(limit as i64)])
                .await
                .map_err(classify)?;
            Ok(rows.iter().map(change_from_row).collect())
        })
        .await
    }

    /// Take the lease if it is free or expired. `Some(epoch)` on success.
    pub async fn acquire(&self, lease: &str, ttl: Duration) -> Result<Option<u64>, PgFailure> {
        let (sql, lease, holder) = (self.sql(ACQUIRE), lease.to_string(), self.host.clone());
        let ms = ttl.as_millis() as f64;
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let row = c
                .query_opt(&sql, &[&lease, &holder, &ms])
                .await
                .map_err(classify)?;
            Ok(row.map(|r| r.get::<_, i64>(0) as u64))
        })
        .await
    }

    /// Extend a lease still held at `epoch`. `false` when it was lost.
    pub async fn renew(&self, lease: &str, epoch: u64, ttl: Duration) -> Result<bool, PgFailure> {
        let (sql, lease, holder) = (self.sql(RENEW), lease.to_string(), self.host.clone());
        let ms = ttl.as_millis() as f64;
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let row = c
                .query_opt(&sql, &[&lease, &holder, &(epoch as i64), &ms])
                .await
                .map_err(classify)?;
            Ok(row.is_some())
        })
        .await
    }

    pub async fn release(&self, lease: &str, epoch: u64) -> Result<(), PgFailure> {
        let (sql, lease, holder) = (self.sql(RELEASE), lease.to_string(), self.host.clone());
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            c.execute(&sql, &[&lease, &holder, &(epoch as i64)])
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await
    }

    /// Say this host is alive, and where its peers reach it. Its own row, so
    /// a heartbeat never touches the change feed.
    ///
    /// This is the host's one report: `capacity` and `facts` (a
    /// [`HostFacts`] as JSON) are written in the same statement, stamped
    /// with the same time, so every reader sees them together and ages them
    /// by one rule ([`REPORT_STALE_SECS`]). Either `None` leaves what the
    /// row published before, which then goes stale on its own.
    pub async fn heartbeat(
        &self,
        host: &str,
        address: Option<&str>,
        boot_id: &str,
        capacity: Option<Capacity>,
        facts: Option<&str>,
    ) -> Result<(), PgFailure> {
        let sql = self.sql(
            "INSERT INTO {s}.hosts (host, address, boot_id, heartbeat_at,
                                    cpus, mem_total_mb, mem_free_mb, at_capacity, capacity_at,
                                    facts, facts_at)
             VALUES ($1, $2, $3, now(),
                     $4, $5, $6, COALESCE($7, false), CASE WHEN $5::bigint IS NULL THEN NULL ELSE now() END,
                     $8, CASE WHEN $8::text IS NULL THEN NULL ELSE now() END)
             ON CONFLICT (host) DO UPDATE
             SET address = EXCLUDED.address, boot_id = EXCLUDED.boot_id, heartbeat_at = now(),
                 cpus = COALESCE(EXCLUDED.cpus, {s}.hosts.cpus),
                 mem_total_mb = COALESCE(EXCLUDED.mem_total_mb, {s}.hosts.mem_total_mb),
                 mem_free_mb = COALESCE(EXCLUDED.mem_free_mb, {s}.hosts.mem_free_mb),
                 at_capacity = CASE WHEN $5::bigint IS NULL THEN {s}.hosts.at_capacity ELSE EXCLUDED.at_capacity END,
                 capacity_at = COALESCE(EXCLUDED.capacity_at, {s}.hosts.capacity_at),
                 facts = COALESCE(EXCLUDED.facts, {s}.hosts.facts),
                 facts_at = COALESCE(EXCLUDED.facts_at, {s}.hosts.facts_at)",
        );
        let n = |v: u64| v.min(i64::MAX as u64) as i64;
        let (host, address, boot_id, facts) = (
            host.to_string(),
            address.map(str::to_string),
            boot_id.to_string(),
            facts.map(str::to_string),
        );
        let cpus = capacity.map(|c| i64::from(c.cpus));
        let total = capacity.map(|c| n(c.mem_total_mb));
        let free = capacity.map(|c| n(c.mem_free_mb));
        let full = capacity.map(|c| c.full);
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            c.execute(&sql, &[&host, &address, &boot_id, &cpus, &total, &free, &full, &facts])
                .await
                .map_err(classify)?;
            Ok(())
        })
        .await
    }

    /// Set `host`'s lifecycle state (`active`, `draining`, `maintenance`).
    /// The heartbeat never writes it, so it outlives a restart. False when no
    /// such host has ever heartbeated.
    pub async fn set_host_state(&self, host: &str, state: &str) -> Result<bool, PgFailure> {
        let sql = self.sql("UPDATE {s}.hosts SET state = $2 WHERE host = $1");
        let (host, state) = (host.to_string(), state.to_string());
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let n = c.execute(&sql, &[&host, &state]).await.map_err(classify)?;
            Ok(n > 0)
        })
        .await
    }

    /// Every host that has ever heartbeated, with how long ago, by the
    /// database's clock so hosts' clocks never need to agree.
    pub async fn hosts(&self) -> Result<Vec<HostRow>, PgFailure> {
        let sql = self.sql(
            "SELECT host, address, state, boot_id,
                    extract(epoch FROM now() - heartbeat_at)::float8,
                    cpus, mem_total_mb, mem_free_mb, at_capacity,
                    extract(epoch FROM now() - capacity_at)::float8,
                    facts, extract(epoch FROM now() - facts_at)::float8
             FROM {s}.hosts ORDER BY host",
        );
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c.query(&sql, &[]).await.map_err(classify)?;
            Ok(rows
                .iter()
                .map(|r| {
                    let capacity = match (
                        r.get::<_, Option<i64>>(5),
                        r.get::<_, Option<i64>>(6),
                        r.get::<_, Option<i64>>(7),
                        r.get::<_, Option<f64>>(9),
                    ) {
                        (Some(cpus), Some(total), Some(free), Some(age))
                            if age <= REPORT_STALE_SECS && total > 0 =>
                        {
                            Some(Capacity {
                                cpus: cpus.clamp(0, u32::MAX as i64) as u32,
                                mem_total_mb: total.max(0) as u64,
                                mem_free_mb: free.max(0) as u64,
                                full: r.get(8),
                            })
                        }
                        _ => None,
                    };
                    HostRow {
                        host: r.get(0),
                        address: r.get(1),
                        state: r.get(2),
                        boot_id: r.get(3),
                        age_secs: r.get::<_, f64>(4).max(0.0),
                        capacity,
                        facts: HostFacts::parse(r.get(10), r.get(11)),
                    }
                })
                .collect())
        })
        .await
    }

    /// Replace this host's demand rows: `rows` are upserted, `gone` deleted.
    /// `clear` first drops every row this host has, for a fresh start.
    pub async fn report_demand(
        &self,
        host: &str,
        rows: Vec<(String, DemandReport)>,
        gone: Vec<String>,
        clear: bool,
    ) -> Result<(), PgFailure> {
        let upsert = self.sql(
            "INSERT INTO {s}.host_demand (host, deployment, in_flight, waiters, ready, booting, idle_secs, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, now())
             ON CONFLICT (host, deployment) DO UPDATE
             SET in_flight = EXCLUDED.in_flight, waiters = EXCLUDED.waiters, ready = EXCLUDED.ready,
                 booting = EXCLUDED.booting, idle_secs = EXCLUDED.idle_secs, updated_at = now()",
        );
        let delete = self.sql("DELETE FROM {s}.host_demand WHERE host = $1 AND deployment = $2");
        let wipe = self.sql("DELETE FROM {s}.host_demand WHERE host = $1");
        let host = host.to_string();
        self.call(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let t = c.transaction().await.map_err(classify)?;
            if clear {
                t.execute(&wipe, &[&host]).await.map_err(classify)?;
            }
            for id in &gone {
                t.execute(&delete, &[&host, id]).await.map_err(classify)?;
            }
            for (id, r) in &rows {
                let n = |v: u64| v.min(i64::MAX as u64) as i64;
                t.execute(
                    &upsert,
                    &[
                        &host,
                        id,
                        &n(r.in_flight),
                        &n(r.waiters),
                        &n(r.ready),
                        &n(r.booting),
                        &n(r.idle_secs),
                    ],
                )
                .await
                .map_err(classify)?;
            }
            t.commit().await.map_err(classify)
        })
        .await
    }

    /// Every host's demand rows: `(host, deployment, report)`.
    pub async fn demand(&self) -> Result<Vec<(String, String, DemandReport)>, PgFailure> {
        let sql = self.sql(
            "SELECT host, deployment, in_flight, waiters, ready, booting, idle_secs FROM {s}.host_demand",
        );
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c.query(&sql, &[]).await.map_err(classify)?;
            let n = |r: &tokio_postgres::Row, i: usize| r.get::<_, i64>(i).max(0) as u64;
            Ok(rows
                .iter()
                .map(|r| {
                    (
                        r.get(0),
                        r.get(1),
                        DemandReport {
                            in_flight: n(r, 2),
                            waiters: n(r, 3),
                            ready: n(r, 4),
                            booting: n(r, 5),
                            idle_secs: n(r, 6),
                        },
                    )
                })
                .collect())
        })
        .await
    }

    /// Every placement target: `(deployment, host, desired, generation)`.
    pub async fn targets(&self) -> Result<Vec<(String, String, u32, u64)>, PgFailure> {
        let sql =
            self.sql("SELECT deployment, host, desired, generation FROM {s}.placement_targets");
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c.query(&sql, &[]).await.map_err(classify)?;
            Ok(rows
                .iter()
                .map(|r| {
                    (
                        r.get(0),
                        r.get(1),
                        r.get::<_, i64>(2).clamp(0, u32::MAX as i64) as u32,
                        r.get::<_, i64>(3).max(0) as u64,
                    )
                })
                .collect())
        })
        .await
    }

    /// Write the placement controller's plan, fenced by `lease` at `epoch`:
    /// one row per (deployment, host), replacing each deployment's rows, and
    /// every target for a deployment not in `plan` dropped. `Ok(false)` when
    /// the lease is no longer this host's, in which case nothing was written.
    pub async fn write_targets(
        &self,
        lease: &str,
        epoch: u64,
        plan: Vec<PlacementPlan>,
    ) -> Result<bool, PgFailure> {
        let fence = self.sql(FENCE);
        let clear = self.sql("DELETE FROM {s}.placement_targets WHERE deployment = $1");
        let insert = self.sql(
            "INSERT INTO {s}.placement_targets (deployment, host, desired, generation) VALUES ($1, $2, $3, $4)",
        );
        let prune = self.sql("DELETE FROM {s}.placement_targets WHERE NOT (deployment = ANY($1))");
        let (lease, holder) = (lease.to_string(), self.host.clone());
        self.call(move |pool| async move {
            let mut c = pool.get().await.map_err(pool_failure)?;
            let t = c.transaction().await.map_err(classify)?;
            if t.query_opt(&fence, &[&lease, &holder, &(epoch as i64)])
                .await
                .map_err(classify)?
                .is_none()
            {
                return Ok(false);
            }
            let ids: Vec<String> = plan.iter().map(|(id, _, _)| id.clone()).collect();
            t.execute(&prune, &[&ids]).await.map_err(classify)?;
            for (id, generation, hosts) in &plan {
                t.execute(&clear, &[id]).await.map_err(classify)?;
                for (host, desired) in hosts {
                    t.execute(
                        &insert,
                        &[id, host, &(*desired as i64), &(*generation as i64)],
                    )
                    .await
                    .map_err(classify)?;
                }
            }
            t.commit().await.map_err(classify)?;
            Ok(true)
        })
        .await
    }

    /// Drop tombstones older than [`TOMBSTONE_DAYS`]. Returns how many.
    pub async fn collect_tombstones(&self) -> Result<u64, PgFailure> {
        let sql = self.sql(GC);
        self.call(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            c.execute(&sql, &[&TOMBSTONE_DAYS]).await.map_err(classify)
        })
        .await
    }

    /// A connection of its own that hears the change trigger. The receiver
    /// yields once per notification and ends when the connection does. Runs
    /// on the caller's runtime, not the worker's: it lives as long as the feed.
    pub async fn listen(
        &self,
    ) -> Result<
        (
            tokio_postgres::Client,
            tokio::sync::mpsc::UnboundedReceiver<()>,
        ),
        PgFailure,
    > {
        use futures::StreamExt;
        let (client, mut conn) =
            tokio::time::timeout(self.timeout, self.config.connect(self.tls.clone()))
                .await
                .map_err(|_| PgFailure::Unavailable("LISTEN connection timed out".into()))?
                .map_err(classify)?;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut messages = futures::stream::poll_fn(move |cx| conn.poll_message(cx));
            while let Some(message) = messages.next().await {
                match message {
                    Ok(tokio_postgres::AsyncMessage::Notification(_)) => {
                        if tx.send(()).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        client
            .batch_execute(&format!("LISTEN {}", self.channel()))
            .await
            .map_err(classify)?;
        Ok((client, rx))
    }
}

impl Transactional for PgStore {
    fn transaction(
        &self,
        writes: &[Write],
        fence: Option<(&str, u64)>,
    ) -> Result<Vec<Revision>, StoreError> {
        Ok(self.write_all(writes.to_vec(), fence)?)
    }

    fn changes_since(&self, cursor: Revision, limit: usize) -> io::Result<Vec<Change>> {
        let sql = self.sql(CHANGES);
        Ok(self.call_blocking(move |pool| async move {
            let c = pool.get().await.map_err(pool_failure)?;
            let rows = c
                .query(&sql, &[&(cursor as i64), &(limit as i64)])
                .await
                .map_err(classify)?;
            Ok(rows.iter().map(change_from_row).collect())
        })?)
    }
}

fn change_from_row(r: &tokio_postgres::Row) -> Change {
    Change {
        revision: r.get::<_, i64>(0) as Revision,
        kind: r.get(1),
        key: r.get(2),
        body: r.get(3),
    }
}

fn pool_failure(e: deadpool_postgres::PoolError) -> PgFailure {
    match e {
        deadpool_postgres::PoolError::Backend(e) => classify(e),
        other => PgFailure::Unavailable(other.to_string()),
    }
}

/// The SQL and identity a write transaction needs, moved onto the worker.
struct WriteCtx {
    host: String,
    upsert_any: String,
    upsert_absent: String,
    update_at: String,
    tombstone_any: String,
    tombstone_at: String,
    current: String,
    fence: String,
}

impl WriteCtx {
    fn new(store: &PgStore) -> Self {
        Self {
            host: store.host.clone(),
            upsert_any: store.sql(UPSERT_ANY),
            upsert_absent: store.sql(UPSERT_ABSENT),
            update_at: store.sql(UPDATE_AT),
            tombstone_any: store.sql(TOMBSTONE_ANY),
            tombstone_at: store.sql(TOMBSTONE_AT),
            current: store.sql(CURRENT),
            fence: store.sql(FENCE),
        }
    }

    async fn apply(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        w: &Write,
    ) -> Result<Revision, PgFailure> {
        let revision =
            |row: Option<tokio_postgres::Row>| row.map(|r| r.get::<_, i64>(0) as Revision);
        match w {
            Write::Put {
                kind,
                key,
                body,
                expect,
            } => {
                let row = match expect {
                    Expect::Any => {
                        tx.query_opt(&self.upsert_any, &[kind, key, body, &self.host])
                            .await
                    }
                    Expect::Absent => {
                        tx.query_opt(&self.upsert_absent, &[kind, key, body, &self.host])
                            .await
                    }
                    Expect::Revision(r) => {
                        tx.query_opt(
                            &self.update_at,
                            &[kind, key, body, &self.host, &(*r as i64)],
                        )
                        .await
                    }
                }
                .map_err(classify)?;
                match revision(row) {
                    Some(r) => Ok(r),
                    None => Err(self.conflict(tx, kind, key).await),
                }
            }
            Write::Delete { kind, key, expect } => match expect {
                Expect::Any => {
                    let row = tx
                        .query_opt(&self.tombstone_any, &[kind, key, &self.host])
                        .await
                        .map_err(classify)?;
                    Ok(revision(row).unwrap_or(0))
                }
                Expect::Absent => match self.current_revision(tx, kind, key).await? {
                    Some(_) => Err(self.conflict(tx, kind, key).await),
                    None => Ok(0),
                },
                Expect::Revision(r) => {
                    let row = tx
                        .query_opt(&self.tombstone_at, &[kind, key, &self.host, &(*r as i64)])
                        .await
                        .map_err(classify)?;
                    match revision(row) {
                        Some(r) => Ok(r),
                        None => Err(self.conflict(tx, kind, key).await),
                    }
                }
            },
        }
    }

    async fn current_revision(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        kind: &str,
        key: &str,
    ) -> Result<Option<Revision>, PgFailure> {
        let row = tx
            .query_opt(&self.current, &[&kind, &key])
            .await
            .map_err(classify)?;
        Ok(row.map(|r| r.get::<_, i64>(0) as Revision))
    }

    async fn conflict(
        &self,
        tx: &deadpool_postgres::Transaction<'_>,
        kind: &str,
        key: &str,
    ) -> PgFailure {
        match self.current_revision(tx, kind, key).await {
            Ok(current) => PgFailure::Store(StoreError::Conflict {
                key: format!("{kind}/{key}"),
                current,
            }),
            Err(e) => e,
        }
    }
}

/// The timeout from the environment, or the default.
pub fn timeout_from_env() -> Duration {
    std::env::var(TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| *ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_TIMEOUT)
}

#[cfg(test)]
pub(crate) mod tests {
    //! Against a real PostgreSQL, when `APP_LB_FLEET_TEST_DATABASE_URL` names
    //! one; skipped otherwise. Each test works in a schema of its own, so they
    //! run concurrently against one database.
    use super::*;

    pub(crate) const TEST_URL_ENV: &str = "APP_LB_FLEET_TEST_DATABASE_URL";

    pub(crate) fn test_store(name: &str, host: &str) -> Option<Arc<PgStore>> {
        let url = std::env::var(TEST_URL_ENV).ok()?;
        let schema = format!(
            "t_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        );
        let store = PgStore::open_in(&url, host, Duration::from_secs(5), &schema).unwrap();
        store.migrate().unwrap();
        Some(store)
    }

    /// A second host on the same schema.
    pub(crate) fn peer(store: &PgStore, host: &str) -> Arc<PgStore> {
        let url = std::env::var(TEST_URL_ENV).unwrap();
        let peer = PgStore::open_in(&url, host, Duration::from_secs(5), store.schema()).unwrap();
        peer.migrate().unwrap();
        peer
    }

    macro_rules! store_or_skip {
        ($name:expr) => {
            match test_store($name, "host-a") {
                Some(s) => s,
                None => {
                    eprintln!("skipped: {TEST_URL_ENV} is not set");
                    return;
                }
            }
        };
    }

    /// The test database's connection settings as libpq keywords, with
    /// `hosts`/`ports` in front of it and `extra` appended, so a test can
    /// list a dead or read-only server alongside the real one.
    fn keyword_url(extra: &str, dead_first: bool) -> Option<String> {
        let url = std::env::var(TEST_URL_ENV).ok()?;
        let c: tokio_postgres::Config = url.parse().unwrap();
        let host = match &c.get_hosts()[0] {
            tokio_postgres::config::Host::Tcp(h) => h.clone(),
            #[cfg(unix)]
            tokio_postgres::config::Host::Unix(p) => p.display().to_string(),
        };
        let port = c.get_ports().first().copied().unwrap_or(5432);
        let (hosts, ports) = if dead_first {
            // Port 1 on loopback refuses at once: a primary that is gone.
            (format!("127.0.0.1,{host}"), format!("1,{port}"))
        } else {
            (host, port.to_string())
        };
        let mut kw = format!("host={hosts} port={ports}");
        if let Some(u) = c.get_user() {
            kw.push_str(&format!(" user='{u}'"));
        }
        if let Some(p) = c.get_password() {
            kw.push_str(&format!(" password='{}'", String::from_utf8_lossy(p)));
        }
        if let Some(d) = c.get_dbname() {
            kw.push_str(&format!(" dbname='{d}'"));
        }
        kw.push_str(&format!(" sslmode=disable {extra}"));
        Some(kw)
    }

    #[test]
    fn several_hosts_check_every_reuse_and_one_host_does_not() {
        let one: tokio_postgres::Config = "postgres://u@a:5432/fleet".parse().unwrap();
        assert!(matches!(recycling_for(&one), RecyclingMethod::Fast));
        let two: tokio_postgres::Config =
            "postgres://u@a:5432,b:5432/fleet?target_session_attrs=read-write"
                .parse()
                .unwrap();
        assert!(matches!(recycling_for(&two), RecyclingMethod::Custom(_)));
    }

    /// The URL lists the old primary first; with it gone, the store reaches
    /// the next host and works.
    #[test]
    fn a_dead_first_host_is_passed_over_for_the_next() {
        let s = store_or_skip!("deadfirst");
        let Some(url) = keyword_url("target_session_attrs=read-write", true) else {
            return;
        };
        let both = PgStore::open_in(&url, "host-b", Duration::from_secs(5), s.schema()).unwrap();
        let r = both.put("ns", "a", b"one", Expect::Absent, None).unwrap();
        assert_eq!(s.get("ns", "a").unwrap(), Some((b"one".to_vec(), r)));
        assert!(both.snapshot().unwrap().timeline.is_some_and(|t| t >= 1));
    }

    /// A server that cannot take writes is never the fleet's writer: listed
    /// with `target_session_attrs=read-write` it is not connected to at all,
    /// and reached without it, a write is the store being unavailable (so the
    /// admin API answers 503 and retries) rather than a failed query.
    #[test]
    fn a_read_only_server_is_unavailable_not_a_bad_query() {
        let s = store_or_skip!("readonly");
        let read_only = "options='-c default_transaction_read_only=on'";
        let Some(url) = keyword_url(
            &format!("{read_only} target_session_attrs=read-write"),
            false,
        ) else {
            return;
        };
        let skipped = PgStore::open_in(&url, "host-b", Duration::from_secs(5), s.schema()).unwrap();
        assert!(matches!(skipped.snapshot(), Err(PgFailure::Unavailable(_))));
        let url = keyword_url(read_only, false).unwrap();
        let direct = PgStore::open_in(&url, "host-b", Duration::from_secs(5), s.schema()).unwrap();
        match direct.put("ns", "a", b"one", Expect::Absent, None) {
            Err(PgFailure::Unavailable(m)) => assert!(m.contains("read-only"), "{m}"),
            other => panic!("expected the store to be unavailable, got {other:?}"),
        }
    }

    #[test]
    fn put_get_list_delete_round_trip() {
        let s = store_or_skip!("rt");
        let r1 = s.put("ns", "a", b"one", Expect::Absent, None).unwrap();
        assert_eq!(s.get("ns", "a").unwrap(), Some((b"one".to_vec(), r1)));
        let r2 = s
            .put("ns", "a", b"two", Expect::Revision(r1), None)
            .unwrap();
        assert!(r2 > r1);
        s.put("ns", "b", b"bee", Expect::Any, None).unwrap();
        s.put("other", "a", b"x", Expect::Any, None).unwrap();
        let mut keys: Vec<_> = s.list("ns").unwrap().into_iter().map(|(k, ..)| k).collect();
        keys.sort();
        assert_eq!(keys, ["a", "b"]);
        assert!(
            s.delete("ns", "a", Expect::Revision(r2), None)
                .unwrap()
                .is_some()
        );
        assert_eq!(s.get("ns", "a").unwrap(), None);
        assert_eq!(
            s.delete("ns", "a", Expect::Any, None).unwrap(),
            None,
            "already gone"
        );
        // A tombstone is absent: it can be created again.
        s.put("ns", "a", b"three", Expect::Absent, None).unwrap();
        assert!(s.available());
    }

    #[test]
    fn a_stale_revision_is_a_conflict_that_names_the_current_one() {
        let s = store_or_skip!("cas");
        let r1 = s.put("ns", "a", b"one", Expect::Any, None).unwrap();
        let r2 = s
            .put("ns", "a", b"two", Expect::Revision(r1), None)
            .unwrap();
        match s.put("ns", "a", b"lost", Expect::Revision(r1), None) {
            Err(PgFailure::Store(StoreError::Conflict { current, .. })) => {
                assert_eq!(current, Some(r2))
            }
            other => panic!("expected a conflict, got {other:?}"),
        }
        match s.put("ns", "a", b"dup", Expect::Absent, None) {
            Err(PgFailure::Store(StoreError::Conflict { .. })) => {}
            other => panic!("expected a conflict, got {other:?}"),
        }
        assert_eq!(s.get("ns", "a").unwrap().unwrap().0, b"two");
    }

    #[test]
    fn a_transaction_lands_whole_or_not_at_all() {
        let s = store_or_skip!("txn");
        let r = s.put("ns", "a", b"one", Expect::Any, None).unwrap();
        let writes = vec![
            Write::Put {
                kind: "ns".into(),
                key: "b".into(),
                body: b"bee".to_vec(),
                expect: Expect::Absent,
            },
            Write::Put {
                kind: "ns".into(),
                key: "a".into(),
                body: b"stale".to_vec(),
                expect: Expect::Revision(r + 100),
            },
        ];
        assert!(s.transaction(&writes, None).is_err());
        assert_eq!(
            s.get("ns", "b").unwrap(),
            None,
            "the first write rolled back"
        );
        let ok = vec![
            Write::Put {
                kind: "ns".into(),
                key: "b".into(),
                body: b"bee".to_vec(),
                expect: Expect::Absent,
            },
            Write::Delete {
                kind: "ns".into(),
                key: "a".into(),
                expect: Expect::Revision(r),
            },
        ];
        let revs = s.transaction(&ok, None).unwrap();
        assert_eq!(revs.len(), 2);
        assert!(s.get("ns", "a").unwrap().is_none());
    }

    #[test]
    fn the_feed_reports_puts_and_deletes_in_revision_order() {
        let s = store_or_skip!("feed");
        let base = s.snapshot().unwrap().cursor;
        let a = s.put("ns", "a", b"one", Expect::Any, None).unwrap();
        let b = s.put("ns", "b", b"bee", Expect::Any, None).unwrap();
        let gone = s.delete("ns", "a", Expect::Any, None).unwrap().unwrap();
        let changes = s.changes_since(base, 100).unwrap();
        // `a` changed twice and appears once, as its tombstone.
        assert_eq!(
            changes
                .iter()
                .map(|c| (c.key.as_str(), c.revision, c.body.is_some()))
                .collect::<Vec<_>>(),
            [("b", b, true), ("a", gone, false)]
        );
        assert!(a < b && b < gone);
        assert!(s.changes_since(gone, 100).unwrap().is_empty());
        assert_eq!(s.changes_since(base, 1).unwrap().len(), 1, "limit holds");
    }

    #[test]
    fn seeding_happens_once() {
        let s = store_or_skip!("seed");
        let write = |key: &str| Write::Put {
            kind: "ns".into(),
            key: key.into(),
            body: b"x".to_vec(),
            expect: Expect::Absent,
        };
        assert!(s.seed(vec![write("a")], vec!["ns".into()]).unwrap());
        let other = peer(&s, "host-b");
        assert!(
            !other.seed(vec![write("b")], vec!["ns".into()]).unwrap(),
            "already seeded"
        );
        let snap = other.snapshot().unwrap();
        assert_eq!(snap.seeded.as_deref(), Some("host-a"));
        assert_eq!(snap.records.len(), 1);
        assert_eq!(snap.cursor, snap.records[0].3);
        assert_eq!(snap.kinds.iter().collect::<Vec<_>>(), ["ns"]);

        // A kind added later: seeded once, inserting only keys the fleet has
        // never had a row for.
        s.delete("ns", "a", Expect::Any, None).unwrap();
        s.put("later", "kept", b"fleet's", Expect::Any, None)
            .unwrap();
        let mine = vec![
            ("kept".to_string(), b"mine".to_vec()),
            ("new".to_string(), b"n".to_vec()),
        ];
        assert_eq!(s.seed_kind("later", mine.clone()).unwrap(), Some(1));
        assert_eq!(s.get("later", "kept").unwrap().unwrap().0, b"fleet's");
        assert_eq!(s.seed_kind("later", mine).unwrap(), None, "seeded once");
        assert_eq!(
            s.seed_kind("ns", vec![("a".into(), b"back".to_vec())])
                .unwrap(),
            None,
            "a seeded kind is never re-seeded"
        );
        assert!(
            s.get("ns", "a").unwrap().is_none(),
            "and a deleted record stays deleted"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lease_has_one_holder_and_fences_the_last_one() {
        let Some(a) = test_store("lease", "host-a") else {
            eprintln!("skipped: {TEST_URL_ENV} is not set");
            return;
        };
        let b = peer(&a, "host-b");
        let ttl = Duration::from_millis(400);
        let epoch = a.acquire("acme", ttl).await.unwrap().expect("free lease");
        assert_eq!(b.acquire("acme", ttl).await.unwrap(), None, "held by a");
        assert!(a.renew("acme", epoch, ttl).await.unwrap());
        a.put("certs", "x", b"chain", Expect::Any, Some(("acme", epoch)))
            .unwrap();

        // a stops renewing; b takes over once it lapses, under a new epoch.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let next = b
            .acquire("acme", ttl)
            .await
            .unwrap()
            .expect("expired lease");
        assert!(next > epoch);
        assert!(!a.renew("acme", epoch, ttl).await.unwrap(), "a lost it");
        match a.put("certs", "x", b"stale", Expect::Any, Some(("acme", epoch))) {
            Err(PgFailure::Store(StoreError::Fenced { lease })) => assert_eq!(lease, "acme"),
            other => panic!("the old holder must be fenced, got {other:?}"),
        }
        b.put("certs", "x", b"fresh", Expect::Any, Some(("acme", next)))
            .unwrap();
        assert_eq!(a.get("certs", "x").unwrap().unwrap().0, b"fresh");
        b.release("acme", next).await.unwrap();
        assert!(a.acquire("acme", ttl).await.unwrap().is_some(), "released");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn hosts_heartbeat_into_their_own_rows() {
        let Some(a) = test_store("hosts", "us5/1") else {
            eprintln!("skipped: {TEST_URL_ENV} is not set");
            return;
        };
        let cursor = a.snapshot().unwrap().cursor;
        a.heartbeat("us5", Some("203.0.113.5"), "boot-1", None, None)
            .await
            .unwrap();
        a.heartbeat("us4", None, "boot-2", None, Some(r#"{"drivers":["libvirt"],"vcpus_free":3.5,"vms":{"sb-1":"web"}}"#)).await.unwrap();
        a.heartbeat("us5", Some("203.0.113.6"), "boot-3", None, None)
            .await
            .unwrap();
        let hosts = a.hosts().await.unwrap();
        assert_eq!(
            hosts.iter().map(|h| h.host.as_str()).collect::<Vec<_>>(),
            ["us4", "us5"]
        );
        assert_eq!(hosts[1].address.as_deref(), Some("203.0.113.6"));
        assert_eq!(hosts[1].boot_id, "boot-3");
        assert!(hosts[1].age_secs < 5.0);
        assert_eq!(hosts[1].facts, None, "us5 never published facts");
        let us4 = hosts[0].facts.clone().expect("us4's facts");
        assert_eq!(us4.supports("libvirt"), Some(true));
        assert_eq!(us4.supports("firecracker"), Some(false));
        assert_eq!(us4.vcpus_free, Some(3.5));
        assert_eq!(us4.vms.get("sb-1").map(String::as_str), Some("web"));
        // A heartbeat without facts keeps the last ones.
        a.heartbeat("us4", None, "boot-2", None, None).await.unwrap();
        assert_eq!(a.hosts().await.unwrap()[0].facts.as_ref(), Some(&us4));
        assert_eq!(
            a.snapshot().unwrap().cursor,
            cursor,
            "heartbeats never reach the feed"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn capacity_and_facts_are_one_report_on_the_heartbeat() {
        let Some(a) = test_store("capacity", "us5/1") else {
            eprintln!("skipped: {TEST_URL_ENV} is not set");
            return;
        };
        let cursor = a.snapshot().unwrap().cursor;
        let cap = Capacity {
            cpus: 56,
            mem_total_mb: 128_000,
            mem_free_mb: 64_000,
            full: false,
        };
        a.heartbeat("us5", None, "boot-1", None, None).await.unwrap();
        a.heartbeat("us4", None, "boot-2", None, None).await.unwrap();
        assert!(
            a.hosts()
                .await
                .unwrap()
                .iter()
                .all(|h| h.capacity.is_none() && h.facts.is_none()),
            "an older binary reports nothing"
        );
        a.heartbeat("us5", None, "boot-1", Some(cap), Some(r#"{"drivers":["firecracker"]}"#))
            .await
            .unwrap();
        let hosts = a.hosts().await.unwrap();
        assert_eq!(hosts[0].capacity, None, "us4 never reported");
        assert_eq!(hosts[1].capacity, Some(cap));
        assert_eq!(hosts[1].facts.as_ref().and_then(|f| f.supports("firecracker")), Some(true));
        let full = Capacity {
            full: true,
            mem_free_mb: 100,
            ..cap
        };
        a.heartbeat("us5", None, "boot-1", Some(full), None).await.unwrap();
        assert_eq!(a.hosts().await.unwrap()[1].capacity, Some(full));
        // A heartbeat that has no fresh numbers keeps the last ones (they
        // age out on their own after REPORT_STALE_SECS), `full` included.
        a.heartbeat("us5", None, "boot-3", None, None).await.unwrap();
        let us5 = &a.hosts().await.unwrap()[1];
        assert_eq!(us5.capacity, Some(full), "a bare heartbeat keeps the capacity");
        assert!(us5.facts.is_some(), "and the facts");
        assert_eq!(
            a.snapshot().unwrap().cursor,
            cursor,
            "the report never reaches the feed"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn demand_and_targets_round_trip_and_targets_are_fenced() {
        let Some(a) = test_store("placement", "us5/1") else {
            eprintln!("skipped: {TEST_URL_ENV} is not set");
            return;
        };
        let report = DemandReport {
            in_flight: 2,
            waiters: 1,
            ready: 1,
            booting: 0,
            idle_secs: 0,
        };
        a.report_demand(
            "us5",
            vec![("web".into(), report), ("api".into(), report)],
            vec![],
            true,
        )
        .await
        .unwrap();
        a.report_demand("us5", vec![], vec!["api".into()], false)
            .await
            .unwrap();
        let rows = a.demand().await.unwrap();
        assert_eq!(rows, vec![("us5".to_string(), "web".to_string(), report)]);
        a.report_demand("us5", vec![], vec![], true).await.unwrap();
        assert!(
            a.demand().await.unwrap().is_empty(),
            "a fresh start clears this host's rows"
        );

        let plan = |n: u32| {
            vec![(
                "web".to_string(),
                1,
                vec![("us4".to_string(), n), ("us5".to_string(), 1)],
            )]
        };
        assert!(
            !a.write_targets("placement", 1, plan(1)).await.unwrap(),
            "no lease, no write"
        );
        let epoch = a
            .acquire("placement", Duration::from_secs(15))
            .await
            .unwrap()
            .unwrap();
        assert!(a.write_targets("placement", epoch, plan(2)).await.unwrap());
        let mut t = a.targets().await.unwrap();
        t.sort();
        assert_eq!(
            t,
            vec![
                ("web".into(), "us4".into(), 2, 1),
                ("web".into(), "us5".into(), 1, 1)
            ]
        );
        assert!(a.write_targets("placement", epoch, vec![]).await.unwrap());
        assert!(
            a.targets().await.unwrap().is_empty(),
            "a deployment gone from the plan loses its targets"
        );
        assert!(
            !a.write_targets("placement", epoch + 1, plan(1))
                .await
                .unwrap(),
            "a stale epoch is fenced"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn listen_hears_a_write() {
        let Some(s) = test_store("listen", "host-a") else {
            eprintln!("skipped: {TEST_URL_ENV} is not set");
            return;
        };
        let (_client, mut rx) = s.listen().await.unwrap();
        s.put("ns", "a", b"one", Expect::Any, None).unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a notification")
            .expect("the channel is open");
    }

    #[test]
    fn the_tls_client_trusts_the_system_bundle() {
        // Building it loads a bundle; on a host without one it still builds.
        assert!(tls_connector().is_ok());
        if CA_BUNDLES.iter().any(|p| std::path::Path::new(p).exists()) {
            let store = tls_connector().unwrap();
            let ssl = store.configure().unwrap().into_ssl("example.com").unwrap();
            assert!(
                ssl.ssl_context().cert_store().all_certificates().len() > 10,
                "the system's roots are loaded"
            );
        }
    }

    #[test]
    fn an_unreachable_database_is_unavailable_not_a_crash() {
        // Port 9 (discard) is closed on any test machine worth the name.
        let s = PgStore::open_in(
            "postgres://u:p@127.0.0.1:9/db?connect_timeout=1",
            "host-a",
            Duration::from_secs(2),
            "fleet",
        )
        .unwrap();
        match s.get("ns", "a") {
            Err(PgFailure::Unavailable(_)) => {}
            other => panic!("expected unavailable, got {other:?}"),
        }
        assert!(!s.available());
        let e: io::Error = s
            .put("ns", "a", b"x", Expect::Any, None)
            .unwrap_err()
            .into();
        assert!(is_unavailable(&e));
    }
}
