//! The heyo-sdk boundary.
//!
//! Everything that knows about sandboxes lives here so the traps are in one
//! place. Two are worth stating up front, because both fail silently:
//!
//! 1. `Sandbox::wait_for_ready` returning `Ok` does **not** mean the VM is
//!    usable — its match has a `_ => return Ok(info)` arm, so `Stopped`,
//!    `Paused`, and `ColdStored` all come back `Ok`. Against a local daemon a
//!    broken VM surfaces as `Stopped`, never `Failed`. Always check the status.
//! 2. `guest_ip` is only populated for tap-networked Firecracker/KVM on a local
//!    daemon. A libvirt guest has none, and is reached through the host port
//!    the daemon forwards to it (`port_mappings`). A VM with neither is
//!    unroutable, which is a hard error, not something to retry — see
//!    [`routable_addr`].
//! 3. `SandboxCreateOptions` cannot express guest mounts, so [`VmManager::create`]
//!    posts the create body itself rather than calling `Sandbox::create`. The
//!    body is still the SDK's own serialization of that struct — only the
//!    `mounts` array and the four defaults the SDK would have filled in are
//!    added here. See [`sdk_create_defaults`].

use crate::config::{DeploymentSpec, Driver, VmSpec};
use crate::mounts::MountStore;
use heyo_sdk::{
    BindRequest, CommandResult, CommandRunOptions, Daemon, DaemonCreateRequest, DaemonMount,
    HeyoClient, HeyoClientOptions, ImageInfo, ImageUploadOptions, InactiveSandbox, LogEntry,
    LogsQuery, PurgeOutcome, PurgeParts, Sandbox, SandboxInfo, SandboxStatus,
    ShellOptions, ShellSession, StorageInventory, TreeInfo, UploadStream,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Marks a sandbox as ours and records which deployment owns it, so VMs can be
/// re-adopted after an LB restart instead of being orphaned or duplicated.
pub const OWNER_PREFIX: &str = "applb";

/// Sandbox name for a replica: `applb-<deployment>-<nonce>`.
///
/// The nonce is *hex* on purpose. The daemon derives a VM's tap subnet from the
/// sandbox id via `from_str_radix(hex, 16).unwrap_or(0)`, so an id that isn't
/// valid hex silently collapses to `172.16.0.2` and collides with every other
/// non-hex VM. The daemon assigns the id, not us, but keeping our names hex-safe
/// avoids feeding it anything pathological.
pub fn replica_name(deployment_id: &str, nonce: u64) -> String {
    format!("{OWNER_PREFIX}-{deployment_id}-{nonce:012x}")
}

/// Which deployment a sandbox belongs to, or `None` if it isn't ours.
///
/// Only names app-lb itself produces count, nonce and all. Every path that
/// treats a sandbox as a deployment's — startup adoption, the untracked sweep,
/// the stopped-VM sweep — may destroy it, and on a host shared with the cloud
/// anyone can name a sandbox `applb-web-1`. A name is ours only when its last
/// segment is a [`replica_name`] nonce (12+ lowercase hex) or a rollout
/// candidate's (`r` and 72+ lowercase hex: a 64-hex digest and an index).
pub fn owner_of(sandbox_name: &str) -> Option<&str> {
    let rest = sandbox_name.strip_prefix(OWNER_PREFIX)?.strip_prefix('-')?;
    // Trailing `-<nonce>` is ours; everything before it is the deployment id,
    // which may itself contain dashes.
    let (id, nonce) = rest.rsplit_once('-')?;
    (!id.is_empty() && is_owner_nonce(nonce)).then_some(id)
}

fn is_owner_nonce(nonce: &str) -> bool {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (nonce.len() >= 12 && hex(nonce))
        || nonce.strip_prefix('r').is_some_and(|digest| digest.len() >= 72 && hex(digest))
}

#[derive(Debug)]
pub enum VmError {
    Sdk(heyo_sdk::HeyoError),
    /// The daemon reported a state that means this VM will never serve.
    NotRunning {
        sandbox_id: String,
        status: SandboxStatus,
        reason: Option<String>,
    },
    /// Neither a `guest_ip` nor a host port forwarded to `port`: the VM is
    /// unroutable by us. Happens for a remote daemon, a libvirt VM whose create
    /// did not ask for the port, or a daemon too old to report its forwards.
    NoGuestIp {
        sandbox_id: String,
        port: u16,
    },
    /// `guest_ip` was not parseable as an IP address.
    BadGuestIp {
        sandbox_id: String,
        value: String,
    },
    /// A guest mount has no tree on this host, so the VM would boot without the
    /// data its spec says it has. Refused rather than created: a replica missing
    /// a mount is a replica that answers health checks and then fails on the
    /// first request that needs the data, which is the failure mode this whole
    /// path exists to avoid.
    /// A template's `env_from` names a secret (or key) the store does not
    /// hold in the deployment's namespace. Refused before the daemon is asked,
    /// for the same reason a missing mount is.
    SecretUnresolved {
        env: String,
        detail: String,
    },
    MountNotPulled {
        path: String,
        digest: Option<String>,
    },
    /// A spec whose driver this manager cannot boot reached it anyway. heyvmd
    /// has no name for `lxc`, so the create body could not even be addressed.
    WrongRuntime {
        driver: String,
    },
    /// The runtime a deployment names exists, but not on this host — an `lxc`
    /// deployment on a host with no Incus. Distinct from [`Self::Runtime`],
    /// which is that runtime saying no: this one is fixed by the *operator*,
    /// not by the spec.
    RuntimeUnavailable {
        driver: String,
        detail: String,
    },
    /// A runtime other than heyvmd failed. Carried as a string because the
    /// error is that runtime's own type and nothing here can act on it beyond
    /// reporting it.
    Runtime(String),
    /// The sandbox is adopted and protected: app-lb took it over in place, and
    /// may route to it but never destroy, stop, purge, re-TTL or rebind it.
    /// Refused here, before the daemon is asked, so no caller can get it wrong.
    Protected {
        sandbox_id: String,
        action: &'static str,
    },
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sdk(e) => write!(f, "{}", without_image_inventory(&e.to_string())),
            Self::NotRunning {
                sandbox_id,
                status,
                reason,
            } => {
                write!(f, "sandbox {sandbox_id} is {status:?}, not running")?;
                if let Some(r) = reason {
                    write!(f, ": {}", without_image_inventory(r))?;
                }
                Ok(())
            }
            Self::NoGuestIp { sandbox_id, port } => write!(
                f,
                "sandbox {sandbox_id} has no guest_ip and no host port forwarded to guest port \
                 {port}; the daemon exposes the first for tap-networked firecracker/kvm backends \
                 and reports the second (port_mappings, heyvm 0.54+) for libvirt"
            ),
            Self::BadGuestIp { sandbox_id, value } => {
                write!(
                    f,
                    "sandbox {sandbox_id} reported unparseable guest_ip {value:?}"
                )
            }
            Self::SecretUnresolved { env, detail } => write!(
                f,
                "env_from for {env}: {detail} — `heyctl get secrets` lists what this namespace holds"
            ),
            Self::RuntimeUnavailable { driver, detail } => write!(
                f,
                "no {driver} runtime on this host: {detail}"
            ),
            Self::Runtime(detail) => write!(f, "{detail}"),
            Self::Protected { sandbox_id, action } => write!(
                f,
                "sandbox {sandbox_id} is adopted and protected; app-lb will not {action} it \
                 (release the adoption first)"
            ),
            Self::WrongRuntime { driver } => write!(
                f,
                "driver {driver} is not a heyvm driver; this sandbox cannot be created \
                 through the daemon"
            ),
            Self::MountNotPulled { path, digest } => match digest {
                Some(d) => write!(
                    f,
                    "the tree for guest mount {path} ({d}) is not on this host; run \
                     `POST /deployments/<id>/mounts/pull` to fetch it, or point the mount at \
                     a digest this host still holds"
                ),
                None => write!(
                    f,
                    "guest mount {path} has never been pulled; run \
                     `POST /deployments/<id>/mounts/pull` to resolve its ref and unpack it"
                ),
            },
        }
    }
}

/// `text` without the daemon's list of the images on its host.
///
/// heyvm answers a create that names a missing image with every image it does
/// have. Image names carry deployment ids, and one host serves many
/// namespaces, while a boot error is shown to the namespace whose VM failed:
/// in `/metrics`, its feed and its alerts. The rest of the message, the image
/// that is missing included, is kept. `heyctl images` lists the catalog for an
/// operator.
pub fn without_image_inventory(text: &str) -> std::borrow::Cow<'_, str> {
    const MARKER: &str = "Available local images:";
    let Some(start) = text.find(MARKER) else {
        return text.into();
    };
    // Image names hold no `]`. A message cut short has no end to find, and
    // then everything after the marker goes.
    let after = &text[start + MARKER.len()..];
    let rest = after.find(']').map_or("", |end| &after[end + 1..]);
    let mut out = text[..start].trim_end().to_string();
    // The newline before the marker, when the text is still JSON-escaped.
    while let Some(cut) = out.strip_suffix("\\n").map(|s| s.trim_end().len()) {
        out.truncate(cut);
    }
    out.push_str(&without_image_inventory(rest));
    out.into()
}

impl std::error::Error for VmError {}

impl From<heyo_sdk::HeyoError> for VmError {
    fn from(e: heyo_sdk::HeyoError) -> Self {
        Self::Sdk(e)
    }
}

impl VmError {
    /// Whether the request certainly never reached the daemon: the connection
    /// itself could not be made, so nothing was created.
    ///
    /// The SDK flattens transport failures into `Api { status: 0 }` and tags
    /// the phase reqwest failed in, `[connect]` among them. Only that tag
    /// counts. A timeout or a body that stopped arriving may have landed a
    /// create the daemon then finished, and must stay ambiguous.
    pub fn never_reached_the_daemon(&self) -> bool {
        let Self::Sdk(heyo_sdk::HeyoError::Api { status: 0, message, .. }) = self else {
            return false;
        };
        message
            .split_once(" [")
            .and_then(|(_, rest)| rest.split_once("]:"))
            .is_some_and(|(tags, _)| tags.split(',').any(|t| t == "connect"))
    }
}

/// A daemon-side proxy bind of a VM port and the deployment it belongs to,
/// as the SDK types them.
pub use heyo_sdk::{ProxyBind, ProxyDeployment};

/// Live host + per-sandbox resource usage from the daemon's `GET /system/usage`,
/// as the SDK types it. Cheap to fetch — a cache read, not a per-VM probe —
/// and safe to poll on the reconcile tick.
pub use heyo_sdk::{SandboxUsage, SystemUsage};

/// How long to wait on the daemon for a guest's captured output.
///
/// Short, and much shorter than the SDK's 30s: this runs inside a reconcile
/// tick, and a diagnostic is not worth stalling the autoscaler for. Missing the
/// log costs one field on one error line; blocking the tick costs every
/// deployment on the host.
const GUEST_LOG_TIMEOUT: Duration = Duration::from_secs(3);

/// Cap on the rendered tail. A boot-timeout line becomes one record at the log
/// shipper, and a guest that spent five minutes printing a stack trace a second
/// must not turn one diagnostic into a megabyte.
const GUEST_LOG_MAX_CHARS: usize = 2000;


/// The defaults `heyo_sdk::Sandbox::create` fills in before posting, applied
/// here because this posts the body itself.
///
/// Replicated rather than skipped, and it is not cosmetic. `size_class` is the
/// one that bites: the daemon treats an absent size class as "no size class",
/// falls through to `cpus`/`memory` — which app-lb never sends — and boots a
/// Firecracker guest at **1 vCPU and 128 MB**. A spec that simply omitted
/// `size_class` would go from `small` to unusable, and the only symptom would be
/// guests that OOM under load.
///
/// `image` matters for the same reason in a quieter way: the SDK's default is
/// `ubuntu:24.04` and the daemon's own is `microsandbox/python`, so a spec with
/// no image would silently change operating systems.
///
/// Keep this in step with `augment_create_body` in the SDK.
/// Who a VM is metered to: the deployment's owner, as stamped on its spec by
/// the admin API (see `DeploymentSpec::account_id`).
///
/// Carried to the daemon as top-level `account_id` / `user_id` on the create
/// body, which a daemon that meters honours from a trusted caller and an older
/// one ignores. Both optional: a self-hosted app-lb stamps nothing and sends
/// nothing, so its create bodies are byte-for-byte what they were.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmOwner {
    pub account_id: Option<String>,
    pub user_id: Option<String>,
    pub namespace: Option<String>,
}

impl VmOwner {
    pub fn of(spec: &DeploymentSpec) -> Self {
        Self {
            account_id: spec.account_id.clone(),
            user_id: spec.user_id.clone(),
            namespace: Some(spec.namespace.clone()),
        }
    }
}

/// heyvmd's opt-out from its memory-admission idle eviction
/// (`mvm-ctrl/src/host_pressure.rs`, `HEYO_IDLE_EXEMPT`).
pub(crate) const IDLE_EXEMPT_ENV: &str = "HEYO_IDLE_EXEMPT";

/// Every VM app-lb creates is exempt from heyvmd's idle eviction. app-lb owns
/// these VMs' lifecycle (scale-to-zero, drain, replacement); heyvmd judges
/// "idle" by CPU since its own start, so under memory pressure it stopped
/// serving replicas behind app-lb's back. A full host must refuse the create,
/// so placement can choose another host, rather than displace a live replica.
/// An explicit value in the spec is kept.
fn idle_exempt(env_vars: Option<HashMap<String, String>>) -> HashMap<String, String> {
    let mut env = env_vars.unwrap_or_default();
    env.entry(IDLE_EXEMPT_ENV.to_string())
        .or_insert_with(|| "true".to_string());
    env
}

/// The daemon's create body for one replica: the template, the mounts as
/// trees the daemon holds, the owner, and — when the template names them —
/// the catalog image source and the workspace archive. Everything the SDK
/// types; the defaults every SDK create applies (`size_class: small` above
/// all — without it a Firecracker guest boots at 1 vCPU and 128 MB) are
/// [`Daemon::create`]'s to add.
fn create_request(
    spec: &VmSpec,
    name: String,
    open_ports: Vec<u16>,
    env_vars: Option<HashMap<String, String>>,
    mounts: Vec<DaemonMount>,
    owner: &VmOwner,
) -> DaemonCreateRequest {
    // A workspace archive turns the create into the daemon's from-archive
    // create: same body, plus the object key and the guest path to unpack at.
    // `DeploymentSpec::validate` has already refused an archive with no key.
    let archive_key = spec.workspace_archive.as_ref().and_then(|a| a.key().map(str::to_string));
    DaemonCreateRequest {
        name,
        driver: spec.driver.heyvm(),
        image: spec.image.clone(),
        start_command: spec.start_command.clone(),
        size_class: spec.size_class.map(|s| serde_json::to_value(s).ok()).flatten().and_then(|v| v.as_str().map(str::to_string)),
        disk_size_gb: spec.disk_size_gb.map(u64::from),
        working_directory: spec.working_directory.clone(),
        env_vars: Some(idle_exempt(env_vars)),
        setup_hooks: spec.setup_hooks.clone(),
        open_ports,
        // Backstop: if this LB dies without reaping, the VM still expires.
        ttl_seconds: Some(spec.ttl_seconds),
        mounts,
        account_id: owner.account_id.clone(),
        user_id: owner.user_id.clone(),
        // Where the daemon may fetch the image from when it does not hold it.
        // The daemon verifies the download against the size and digest; a
        // URL alone is still accepted, it just cannot be checked.
        image_download_url: spec.image_download_url.clone(),
        image_size_bytes: spec.image_download_url.as_ref().and(spec.image_size_bytes),
        image_sha256: spec.image_download_url.as_ref().and(spec.image_sha256.clone()),
        sandbox_path: archive_key.as_ref().map(|_| crate::config::DEFAULT_WORKSPACE_PATH.to_string()),
        s3_archive_key: archive_key,
        extra: {
            let mut extra = rootfs_extra(spec);
            if let Some(namespace) = &owner.namespace {
                extra.insert("namespace".into(), serde_json::Value::from(namespace.clone()));
            }
            if let Some(policy) = &spec.company_policy {
                extra.insert("company_policy".into(), serde_json::json!(policy));
            }
            if let Some(network) = &spec.private_network {
                extra.insert("private_network".into(), serde_json::json!(network));
            }
            extra
        },
        ..DaemonCreateRequest::default()
    }
}

/// Fields heyo-sdk 0.1.11's typed create body has no slot for yet, carried in
/// its flattened `extra` map. `rootfs_mode` is absent for the default, so a
/// copy-mode body is unchanged; a heyvm without per-sandbox rootfs modes
/// ignores the field and copies, which is the behaviour it already had.
fn rootfs_extra(spec: &VmSpec) -> serde_json::Map<String, serde_json::Value> {
    let mut extra = serde_json::Map::new();
    if let Some(mode) = spec.rootfs.daemon_mode() {
        extra.insert("rootfs_mode".into(), serde_json::Value::from(mode));
    }
    extra
}

/// What `DELETE /images/:name` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageDelete {
    /// Gone from the catalog (or never there).
    Deleted,
    /// The daemon had no such image.
    Missing,
    /// Still referenced by these sandboxes, live or inactive.
    InUse(Vec<String>),
    /// This heyvm has no image-delete route (`404`/`405` on the route itself).
    Unsupported,
}

/// A guest mount, resolved: the tree on this host, the id it is known to
/// the daemon by, and the mount the create body carries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedMount {
    tree_id: String,
    tree: PathBuf,
    mount: DaemonMount,
}

/// A workspace tree to seed a replica from: where it is on this host, and
/// the id the daemon holds it under. See `workspace::Workspaces::seed_for_create`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSeed {
    pub tree_id: String,
    pub tree: PathBuf,
}

/// The daemon-side id of a tree on this host: its directory name, which the
/// mount store already makes content-addressed (`<digest>[-s<strip>]`).
fn tree_id_of(tree: &Path) -> String {
    tree.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A directory as a `tar.gz` stream, produced on a blocking thread as the
/// upload reads it. Symlinks are kept as symlinks — a workspace has them.
pub fn tar_gz_stream(dir: PathBuf) -> UploadStream {
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(16);
    tokio::task::spawn_blocking(move || {
        struct ChannelWriter(tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>);
        impl std::io::Write for ChannelWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .blocking_send(Ok(bytes::Bytes::copy_from_slice(buf)))
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "upload closed"))?;
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let result = (|| -> std::io::Result<()> {
            let writer = std::io::BufWriter::with_capacity(1 << 20, ChannelWriter(tx.clone()));
            let gz = flate2::write::GzEncoder::new(writer, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            tar.follow_symlinks(false);
            tar.append_dir_all(".", &dir)?;
            let gz = tar.into_inner()?;
            let mut writer = gz.finish()?;
            std::io::Write::flush(&mut writer)?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = tx.blocking_send(Err(e));
        }
    });
    Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

/// The last `lines` of guest output on one line, bounded.
///
/// One line because this becomes a tracing *field*, and a field that spans
/// twenty lines breaks every consumer that reads a record per line. The stream
/// is kept because which one a message came out of is most of the diagnosis: a
/// server announcing its port on stdout and a stack trace on stderr mean
/// opposite things about the same boot.
fn render_guest_log(logs: &[LogEntry], lines: usize) -> String {
    let start = logs.len().saturating_sub(lines);
    let mut out = String::new();
    for entry in &logs[start..] {
        let text = entry.message.trim();
        if text.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(" | ");
        }
        if !entry.source.is_empty() {
            out.push_str(&entry.source);
            out.push_str(": ");
        }
        out.push_str(text);
        // Checked as it grows rather than truncated at the end, so the cap
        // cannot be overshot by one enormous final line.
        if out.chars().count() >= GUEST_LOG_MAX_CHARS {
            let kept: String = out.chars().take(GUEST_LOG_MAX_CHARS).collect();
            return format!("{kept}… (truncated)");
        }
    }
    out
}

/// How long a daemon call may take before it is abandoned. Unchanged from the
/// TCP-only client this replaced; a socket is faster, not more patient.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(30);

/// The daemon's log stream for one sandbox, whatever transport carried it.
/// Read-only: app-lb never writes to it, and dropping it closes it.
pub type DaemonLogStream = std::pin::Pin<
    Box<
        dyn futures::Stream<Item = Result<tokio_tungstenite::tungstenite::Message, tokio_tungstenite::tungstenite::Error>>
            + Send,
    >,
>;

/// Talks to the heyvm daemon.
#[derive(Clone)]
pub struct VmManager {
    /// The daemon transport, built once and shared by every call here.
    ///
    /// One client rather than an options struct each call site rebuilds: a unix
    /// socket cannot be described by [`HeyoClientOptions`] — it has a URL and a
    /// socket has a path — so a client built by `local_auto_with` has to be
    /// passed through. Sharing it is also what makes the bearer uniform: the
    /// routes the SDK does not wrap used to carry their own copy of the key,
    /// which is a 401 on the diagnostics the moment the two drift apart.
    client: HeyoClient,
    /// The same client, as the daemon's typed routes.
    daemon: Daemon,
    /// What `client` ended up dialing, for the startup log. `base_url` cannot
    /// answer it — a socket client reports `http://localhost`.
    transport: String,
    /// Where a guest mount's tree lives on this host. Held here rather than
    /// passed in by the autoscaler so that a mount that has not been pulled
    /// fails the *create*, and therefore travels the create-failure path that
    /// already counts, reports and backs off — instead of needing a second one.
    mounts: MountStore,
    /// Sandboxes adopted in place (see [`crate::deployment::Adoption`]). Every
    /// destructive call checks this before it reaches the daemon: an adopted VM
    /// is somebody's running machine, and no autoscaler, sweep, rollout or
    /// purge path may destroy it, whatever it believes. Shared by every clone,
    /// and kept in step with the registry by the autoscaler.
    protected: Arc<std::sync::RwLock<Protected>>,
}

/// The sandboxes [`VmManager`] refuses to destroy, from two sources so neither
/// can open a gap in the other: `synced` is the registry's adoptions, replaced
/// wholesale each tick; `pinned` is what the adoption API protected directly,
/// ahead of its record, and only a release clears. A tick that read the
/// registry a moment before an adoption landed therefore cannot unprotect it.
#[derive(Debug, Default)]
struct Protected {
    synced: HashSet<String>,
    pinned: HashSet<String>,
}

/// `HeyoClient` is not `Debug`, and which daemon was reached is the half of
/// this struct worth printing anyway.
impl std::fmt::Debug for VmManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmManager")
            .field("transport", &self.transport)
            .field("mounts", &self.mounts)
            .finish()
    }
}

impl VmManager {
    /// Targets the local daemon, which is the only place `guest_ip` is
    /// available.
    ///
    /// With no `daemon_url`, prefers a unix socket: `HEYVM_SOCKET`, then
    /// `socket_path` from `~/.heyo/daemon.json`, each connect-verified before
    /// it is trusted — the daemon only clears that field on a graceful
    /// shutdown, so a crash leaves a path pointing at nothing. Falling back to
    /// `http://127.0.0.1:34099` costs nothing, because socket mode is additive
    /// on the daemon side: the TCP listener is there either way.
    ///
    /// An explicit `daemon_url` is an instruction, not a hint, and is honoured
    /// as given. It is how a non-default or remote daemon is named, and a
    /// local socket silently winning over it would quietly talk to the wrong
    /// machine.
    pub fn new(
        daemon_url: Option<String>,
        api_key: Option<String>,
        mounts: MountStore,
    ) -> Result<Self, VmError> {
        let explicit = daemon_url.is_some();
        let opts = HeyoClientOptions {
            base_url: daemon_url,
            api_key,
            timeout: Some(DAEMON_TIMEOUT),
        };
        let client = if explicit {
            HeyoClient::new(opts)?
        } else {
            HeyoClient::local_auto_with(opts)?
        };
        let transport = match client.socket_path() {
            Some(path) => format!("unix:{}", path.display()),
            None => client.base_url().to_string(),
        };
        Ok(Self {
            daemon: Daemon::new(client.clone()),
            client,
            transport,
            mounts,
            protected: Arc::default(),
        })
    }

    /// Replace the protected set with exactly `ids` — the adoptions every
    /// deployment on this host records.
    pub fn set_protected(&self, ids: HashSet<String>) {
        self.protected.write().unwrap_or_else(|e| e.into_inner()).synced = ids;
    }

    /// Protect one sandbox now, ahead of the record that will say so. Held
    /// until [`unprotect`](Self::unprotect), whatever the registry says.
    pub fn protect(&self, sandbox_id: &str) {
        self.protected.write().unwrap_or_else(|e| e.into_inner()).pinned.insert(sandbox_id.to_string());
    }

    /// Stop protecting one sandbox, once its adoption is released.
    pub fn unprotect(&self, sandbox_id: &str) {
        let mut protected = self.protected.write().unwrap_or_else(|e| e.into_inner());
        protected.pinned.remove(sandbox_id);
        protected.synced.remove(sandbox_id);
    }

    pub fn is_protected(&self, sandbox_id: &str) -> bool {
        let protected = self.protected.read().unwrap_or_else(|e| e.into_inner());
        protected.synced.contains(sandbox_id) || protected.pinned.contains(sandbox_id)
    }

    fn refuse_if_protected(&self, sandbox_id: &str, action: &'static str) -> Result<(), VmError> {
        if self.is_protected(sandbox_id) {
            tracing::warn!(sandbox = %sandbox_id, action, "refused: the sandbox is adopted and protected");
            return Err(VmError::Protected { sandbox_id: sandbox_id.to_string(), action });
        }
        Ok(())
    }

    /// The daemon client itself, for routes `heyo_sdk` has no typed wrapper
    /// for (the tunnel plugin's `/tunnels`).
    pub fn client(&self) -> &HeyoClient {
        &self.client
    }

    /// Where this host keeps its mount trees.
    pub fn mount_store(&self) -> &MountStore {
        &self.mounts
    }

    /// Which daemon endpoint this manager reached — a socket path or a URL.
    pub fn transport(&self) -> &str {
        &self.transport
    }

    pub(crate) fn prepare_allocation(&self, request: &DaemonCreateRequest, scope: &str) -> Result<crate::allocation::Prepared, VmError> {
        if self.client.api_key().is_none_or(|key| key.is_empty()) {
            return Err(VmError::Runtime("correlated creation requires internal service authentication".into()));
        }
        crate::allocation::prepare(request, &self.transport, scope).map_err(VmError::Runtime)
    }

    pub(crate) async fn submit_allocation(&self, prepared: &crate::allocation::Prepared) -> Result<crate::allocation::Receipt, VmError> {
        crate::allocation::submit(&self.client, &self.transport, prepared).await.map_err(VmError::Runtime)
    }

    pub(crate) async fn recover_allocation(&self, intent: &crate::allocation::Intent) -> Result<crate::allocation::Receipt, VmError> {
        crate::allocation::recover(&self.client, &self.transport, intent).await.map_err(VmError::Runtime)
    }

    pub(crate) async fn disk_tombstone_request(&self, sandbox: &str, request: Option<&crate::disk_tombstone::Request>) -> Result<serde_json::Value, String> {
        if !crate::disks::valid_sandbox_id(sandbox) { return Err("invalid sandbox identity".into()); }
        let body=request.map(serde_json::to_value).transpose().map_err(|e|e.to_string())?;
        self.native_tombstone_request(&format!("storage/sandboxes/{sandbox}/tombstone"),body.as_ref()).await
    }

    pub(crate) async fn image_tombstone_request(&self,name:&str,request:Option<&serde_json::Value>)->Result<serde_json::Value,String> {
        if !crate::images::is_catalog_name(name){return Err("invalid image identity".into());}
        self.native_tombstone_request(&format!("storage/images/{name}/tombstone"),request).await
    }

    async fn native_tombstone_request(&self,path:&str,request:Option<&serde_json::Value>)->Result<serde_json::Value,String> {
        let key = self.client.api_key().filter(|v| !v.is_empty()).ok_or("disk tombstones require internal service authentication")?;
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never()).timeout(Duration::from_secs(30));
        #[cfg(unix)]
        if let Some(socket) = self.client.socket_path() { builder = builder.unix_socket(socket.to_path_buf()); }
        let client = builder.build().map_err(|_| "cannot build exact tombstone transport")?;
        let url = format!("{}/{path}", self.client.base_url().trim_end_matches('/'));
        let call = match request { Some(body) => client.post(&url).json(body), None => client.get(&url) };
        let mut response = call.bearer_auth(key).send().await.map_err(|_| "native tombstone outcome unknown; retry the same request")?;
        if !response.status().is_success() { return Err("native tombstone not confirmed; exclusion retained if admitted locally".into()); }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "native tombstone response incomplete")? {
            if bytes.len() + chunk.len() > 65536 { return Err("native tombstone response exceeds limit".into()); }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| "invalid native tombstone response".into())
    }

    async fn retirement_request(&self,target:&crate::retirement::Target,operation:Option<&str>) -> Result<serde_json::Value,String> {
        let key=self.client.api_key().filter(|v|!v.is_empty()).ok_or("backend retirement requires service authentication")?;
        let mut builder=reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never()).timeout(std::time::Duration::from_secs(30));
        #[cfg(unix)]
        if let Some(socket)=self.client.socket_path() {builder=builder.unix_socket(socket.to_path_buf());}
        let client=builder.build().map_err(|_|"cannot build exact retirement transport")?;
        let url=format!("{}/sandboxes/{}/retirement",self.client.base_url().trim_end_matches('/'),target.backend_sandbox_id);
        let request=match operation {
            Some(id)=>client.post(&url).json(&serde_json::json!({"operationId":id,"target":target})),
            None=>client.get(&url),
        };
        let mut response=request.bearer_auth(key).send().await.map_err(|_|"retirement transport outcome unknown")?;
        if response.status()!=reqwest::StatusCode::OK {return Err("backend has not confirmed retirement".into());}
        let mut bytes=Vec::new();
        while let Some(chunk)=response.chunk().await.map_err(|_|"retirement response incomplete")? {
            if bytes.len()+chunk.len()>65536 {return Err("retirement response exceeds limit".into());}
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_|"invalid retirement response".into())
    }

    /// Require the lifecycle-locked host receipt; ordinary NotFound is not
    /// evidence that all Firecracker state was reclaimed.
    pub async fn firecracker_reclaimed(&self, sandbox_id: &str) -> Result<bool, String> {
        if !crate::disks::valid_sandbox_id(sandbox_id) { return Err("invalid sandbox identity".into()); }
        let key = self.client.api_key().filter(|v| !v.is_empty()).ok_or("reclamation receipt requires service authentication")?;
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never()).timeout(Duration::from_secs(10));
        #[cfg(unix)]
        if let Some(socket) = self.client.socket_path() { builder = builder.unix_socket(socket.to_path_buf()); }
        let client = builder.build().map_err(|_| "cannot build exact reclamation transport")?;
        let url = format!("{}/sandboxes/{}/firecracker-reclamation", self.client.base_url().trim_end_matches('/'), sandbox_id);
        let response = client.get(url).bearer_auth(key).send().await.map_err(|_| "reclamation receipt unavailable")?;
        if response.status() != reqwest::StatusCode::OK { return Err("reclamation receipt unavailable".into()); }
        #[derive(serde::Deserialize)]
        struct Receipt { protocol: String, sandbox_id: String, reclaimed: bool }
        let receipt: Receipt = response.json().await.map_err(|_| "invalid reclamation receipt")?;
        Ok(receipt.protocol == "firecracker-reclamation-v1" && receipt.sandbox_id == sandbox_id && receipt.reclaimed)
    }

    /// The tail of what a guest itself printed, as the daemon captured it.
    ///
    /// heyvmd starts vsock forwarders inside the guest before it runs the start
    /// command, piping the workload's `/var/log/heyvm-start.log` and
    /// `heyvm-start.err.log` into a per-sandbox ring buffer it serves at
    /// `GET /sandboxes/:id/logs`. `heyo_sdk` wraps exec, shell and the lifecycle
    /// but not that route, so this goes through the client's raw request helper
    /// — same transport and same bearer as everything else here.
    ///
    /// **Best-effort by construction**: an unreachable daemon, a guest with no
    /// `socat` or `/dev/vsock` to run the forwarders, a response shape we do not
    /// recognise — all return `None`. Every caller is already reporting a
    /// failure, and a diagnostic that can turn into a second failure is worse
    /// than no diagnostic at all.
    ///
    /// Call it while the sandbox still exists: the ring buffer belongs to the
    /// sandbox and goes when it does.
    pub async fn guest_log_tail(&self, sandbox_id: &str, lines: usize) -> Option<String> {
        // The id reaches the daemon inside a URL path. It comes from the daemon
        // in the first place, but it is validated rather than escaped here for
        // the same reason the disk routes validate it: refusing an id that
        // cannot be one is a smaller surface than getting the escaping right.
        if !crate::disks::valid_sandbox_id(sandbox_id) {
            return None;
        }
        let query = LogsQuery {
            limit: Some(lines),
            ..LogsQuery::default()
        };
        let body = match tokio::time::timeout(GUEST_LOG_TIMEOUT, self.daemon.logs(sandbox_id, &query)).await {
            Ok(Ok(body)) => body,
            // Both are ordinary here — an older daemon has no such route, and a
            // sandbox killed between the decision and this call is gone. Debug,
            // not warn: the caller's own error line is the event.
            Ok(Err(e)) => {
                tracing::debug!(sandbox = %sandbox_id, error = %e, "no guest logs");
                return None;
            }
            Err(_) => {
                tracing::debug!(sandbox = %sandbox_id, "guest log fetch timed out");
                return None;
            }
        };

        Some(render_guest_log(&body.logs, lines)).filter(|s| !s.is_empty())
    }

    /// Every sandbox the daemon knows about.
    ///
    /// Callers should hit this **once per reconcile tick** and index the result:
    /// `Sandbox::info()` fetches this same full list and filters client-side, so
    /// per-VM polling is quadratic.
    pub async fn list(&self) -> Result<Vec<SandboxInfo>, VmError> {
        Ok(self.list_detailed().await?.sandboxes)
    }

    /// [`Self::list`], plus what the SDK's [`SandboxInfo`] does not carry.
    ///
    /// The daemon's listing says whose sandbox each one is (`account_id`) and
    /// when it was created; the SDK struct predates both fields and drops them
    /// on the floor. Rather than pin a newer SDK for two strings, the raw JSON
    /// is read once, the SDK's own type is deserialized from it — so what the
    /// autoscaler sees is exactly what it always saw — and the extras are
    /// picked off beside it. One request, not two.
    pub async fn list_detailed(&self) -> Result<Listing, VmError> {
        Ok(Listing::from_infos(self.daemon.list().await?))
    }

    /// Create a VM and return immediately, without waiting for boot.
    ///
    /// Returning immediately is deliberate: the autoscaler must not block its
    /// reconcile loop for the ~minutes a VM can take. Readiness is tracked
    /// across subsequent ticks instead.
    ///
    /// Posts the create body directly rather than going through
    /// `Sandbox::create`, because `SandboxCreateOptions` has no `mounts` field
    /// and the daemon's `CreateSandboxRequest` does. The body is still that
    /// struct's own serialization — see [`sdk_create_defaults`] for the four
    /// fields the SDK would have added, and why leaving them out would quietly
    /// change what boots.
    ///
    /// Fails before touching the daemon if any of the spec's mounts has no tree
    /// on this host; see [`VmError::MountNotPulled`].
    ///
    /// `workspace` is the deployment's workspace tree, when it has one — see
    /// [`crate::workspace`]. It goes **last** in the mount list, writable, so
    /// its image index on the daemon is `spec.mounts.len()`; the capture path
    /// relies on that to find the image again.
    ///
    /// `owner` is who the VM is metered to — see [`VmOwner`].
    pub async fn create(
        &self,
        spec: &VmSpec,
        name: String,
        workspace: Option<&WorkspaceSeed>,
        owner: &VmOwner,
        secret_env: HashMap<String, String>,
        stateful: bool,
    ) -> Result<Sandbox, VmError> {
        if spec.company_policy.is_some() || spec.private_network.is_some() {
            return Err(VmError::Runtime("company policy requires the durable autoscaler allocation path; legacy and rollout-candidate creation are not supported".into()));
        }
        let req = self.prepare_create(spec, name, workspace, owner, secret_env, stateful).await?;
        // Readiness is tracked across reconcile ticks, not by this request.
        let created = self.daemon.create(&req).await?;
        Ok(self.daemon.sandbox(&created.id))
    }

    /// Resolve mounts and secrets before choosing the allocation protocol.
    /// This may upload immutable trees, but does not allocate a sandbox.
    pub(crate) async fn prepare_create(
        &self,
        spec: &VmSpec,
        name: String,
        workspace: Option<&WorkspaceSeed>,
        owner: &VmOwner,
        secret_env: HashMap<String, String>,
        stateful: bool,
    ) -> Result<DaemonCreateRequest, VmError> {
        // `validate` refuses these at registration, so this is unreachable in
        // practice — but it was a `debug_assert` before, which compiled out in
        // release. Now that the type can say it, say it for real: creating a
        // container's worth of VM on the wrong daemon is not a debug concern.
        if spec.driver.heyvm().is_none() {
            return Err(VmError::WrongRuntime {
                driver: spec.driver.to_string(),
            });
        }

        if spec.private_network.is_some() {
            if !spec.correlated_creates || stateful || spec.driver != Driver::Firecracker {
                return Err(VmError::Runtime("private networks require plain Firecracker correlated creates".into()));
            }
            let capabilities: serde_json::Value = self.client.request(
                reqwest::Method::GET, "/capabilities", None::<&serde_json::Value>, heyo_sdk::RequestOptions::default()).await?;
            if capabilities["privateNetworkV1"] != true {
                return Err(VmError::Runtime("daemon is not configured for customer private networks".into()));
            }
        }
        if spec.company_policy.is_some() {
            if !spec.correlated_creates {
                return Err(VmError::Runtime("company policy requires correlated creates".into()));
            }
            let capabilities: serde_json::Value = self.client.request(
                reqwest::Method::GET, "/capabilities", None::<&serde_json::Value>, heyo_sdk::RequestOptions::default()).await?;
            if capabilities["companyPolicyV1"] != true {
                return Err(VmError::Runtime("daemon cannot enforce company policy; upgrade the runtime and enable guest isolation before creating replicas".into()));
            }
        }

        // The proxied port must be open, plus whatever else the spec asks for.
        let mut open_ports = spec.open_ports.clone();
        if !open_ports.contains(&spec.port) {
            open_ports.push(spec.port);
        }

        // Literal env plus the resolved secrets, with a secret winning over a
        // literal of the same name — the same rule `update.env_from` follows.
        let env_vars = if secret_env.is_empty() {
            spec.env_vars.clone()
        } else {
            let mut env = spec.env_vars.clone().unwrap_or_default();
            env.extend(secret_env);
            Some(env)
        };

        // Resolved before the request, so a deployment whose mounts have not
        // been pulled fails without asking the daemon for anything.
        let company = spec.company_policy.as_ref().map(|policy| {
            Ok::<_, VmError>(crate::erasure::CompanyIdentity {
                account_id: owner.account_id.clone().ok_or_else(|| VmError::Runtime("company mount requires account identity".into()))?,
                namespace: owner.namespace.clone().ok_or_else(|| VmError::Runtime("company mount requires namespace identity".into()))?,
                company: policy.company.clone(),
            })
        }).transpose()?;
        let mut resolved = self.guest_mounts_for(spec, company.as_ref())?;
        if let (Some(seed), Some(ws)) = (workspace, spec.workspace.as_ref()) {
            resolved.push(ResolvedMount {
                tree_id: seed.tree_id.clone(),
                tree: seed.tree.clone(),
                mount: DaemonMount::from_tree(seed.tree_id.clone(), ws.guest_path(), false),
            });
        }
        // Every tree the daemon does not hold yet goes up first. Content-
        // addressed ids make the check cheap and the upload one-time.
        if company.is_some() && !resolved.is_empty() {
            // Company uploads are admitted and recorded by the autoscaler's
            // seed preparation. This lower-level path must not create copies
            // without that ownership reservation.
            let trees = self.list_trees().await?;
            if resolved.iter().any(|mount| !trees.iter().any(|tree| tree.id == mount.tree_id)) {
                return Err(VmError::Runtime("company mount upload has not been confirmed".into()));
            }
        } else {
            for m in &resolved { self.ensure_tree(&m.tree_id, &m.tree).await?; }
        }
        let mounts: Vec<DaemonMount> = resolved.into_iter().map(|m| m.mount).collect();

        let mut request = create_request(spec, name, open_ports, env_vars, mounts, owner);
        if stateful && spec.driver == Driver::Firecracker {
            request.extra.insert("lifecycle".into(), serde_json::json!({
                "enabled": true, "auto_resume": false,
                "idle_timeout_seconds": null, "keep_running": false
            }));
        }
        Ok(request)
    }

    /// The daemon's `mounts` array for a spec: one host directory per guest
    /// mount, in spec order.
    ///
    /// Order is load-bearing. heyvmd letters the devices `/dev/vdb`, `/dev/vdc`
    /// … in exactly this order and mounts them in it, so two mounts swapping
    /// places between one create and the next would hand a restarted replica a
    /// different filesystem under the same path.
    #[cfg(test)]
    fn guest_mounts(&self, spec: &VmSpec) -> Result<Vec<ResolvedMount>, VmError> {
        self.guest_mounts_for(spec, None)
    }

    fn guest_mounts_for(&self, spec: &VmSpec, identity: Option<&crate::erasure::CompanyIdentity>) -> Result<Vec<ResolvedMount>, VmError> {
        let store = identity.map_or_else(|| self.mounts.clone(), |identity| self.mounts.for_identity(identity));
        spec.mounts
            .iter()
            .map(|mount| {
                let tree =
                    store
                        .resolve(mount)
                        .ok_or_else(|| VmError::MountNotPulled {
                            path: mount.guest_path().to_string(),
                            digest: mount.digest.clone(),
                        })?;
                let tree_id = identity.map_or_else(|| tree_id_of(&tree), |identity|
                    crate::company_deletion::Store::seed_id(identity, &tree_id_of(&tree)));
                Ok(ResolvedMount {
                    mount: DaemonMount::from_tree(tree_id.clone(), mount.guest_path(), mount.read_only),
                    tree_id,
                    tree,
                })
            })
            .collect()
    }

    pub fn connect(&self, sandbox_id: String) -> Result<Sandbox, VmError> {
        Ok(Sandbox::connect_with_client(self.client.clone(), sandbox_id))
    }

    /// Fetch the daemon's cached host + per-sandbox usage snapshot.
    ///
    /// Like `list`, this is a single daemon round-trip meant for once-per-tick
    /// use — the daemon already samples in the background, so this just reads
    /// its cache. There is no typed SDK method for it, so we go through the
    /// client's generic request helper.
    pub async fn system_usage(&self) -> Result<SystemUsage, VmError> {
        Ok(self.daemon.system_usage().await?)
    }

    /// `GET /storage`: the daemon's disk inventory and free space.
    pub async fn storage(&self) -> Result<StorageInventory, VmError> {
        Ok(self.daemon.storage().await?)
    }

    /// `DELETE /storage/sandboxes/:id?parts=`: remove a stopped sandbox's
    /// disks on the daemon. A sandbox with nothing on disk is a no-op.
    pub async fn purge_disks(&self, sandbox_id: &str, parts: PurgeParts) -> Result<PurgeOutcome, VmError> {
        self.refuse_if_protected(sandbox_id, "purge the disks of")?;
        Ok(self.daemon.purge_disks(sandbox_id, parts).await?)
    }

    /// `GET /storage/sandboxes/:id/archive`: the sandbox's state as a
    /// `tar.gz` stream, for the archive pipe.
    pub async fn archive_disks(&self, sandbox_id: &str) -> Result<reqwest::Response, VmError> {
        Ok(self.daemon.archive_disks(sandbox_id).await?)
    }

    /// `GET /sandboxes/:id/mounts/export`: the contents of a stopped
    /// sandbox's mount as a `tar.gz` stream, for a workspace capture.
    pub async fn export_mount(&self, sandbox_id: &str, sandbox_path: &str) -> Result<reqwest::Response, VmError> {
        Ok(self.daemon.export_mount(sandbox_id, sandbox_path).await?)
    }

    /// Put a directory on the daemon as a tree, unless it already has one
    /// by that id. Content-addressed ids make this a cheap check most of the
    /// time and a one-time upload the rest.
    pub async fn ensure_tree(&self, id: &str, dir: &Path) -> Result<TreeInfo, VmError> {
        if let Some(existing) = self.daemon.tree(id).await? {
            return Ok(existing);
        }
        let stream = tar_gz_stream(dir.to_path_buf());
        Ok(self.daemon.upload_tree(id, stream).await?)
    }

    /// `DELETE /trees/:id`.
    pub async fn delete_tree(&self, id: &str) -> Result<(), VmError> {
        Ok(self.daemon.delete_tree(id).await?)
    }

    pub async fn list_trees(&self) -> Result<Vec<TreeInfo>, VmError> {
        Ok(self.daemon.list_trees().await?)
    }

    /// The daemon's catalog entry for an image, if it has one.
    pub async fn image(&self, name: &str) -> Result<Option<ImageInfo>, VmError> {
        Ok(self.daemon.image(name).await?)
    }

    /// `GET /images`: every image in the daemon's catalog.
    pub async fn list_images(&self) -> Result<Vec<ImageInfo>, VmError> {
        Ok(self.daemon.list_images().await?)
    }

    /// `DELETE /images/:name`.
    ///
    /// Not in heyo-sdk 0.1.11, so sent raw. heyvm answers `204` once the file
    /// is gone, `404` with no such image, and `409 {error, sandboxes}` while a
    /// sandbox still references it. A heyvm that predates the route also
    /// answers `404` (or `405`), indistinguishable from "no such image" by
    /// status alone — so the caller asks only about an image it has just seen
    /// in the catalog, and a `404` for one is read as the route missing.
    pub async fn delete_image(&self, name: &str, known_present: bool) -> Result<ImageDelete, VmError> {
        if !crate::images::is_catalog_name(name) {
            return Err(VmError::Runtime(format!("{name:?} is not an image name heyvm would hold")));
        }
        let resp = self
            .client
            .raw_request(
                reqwest::Method::DELETE,
                &format!("/images/{name}"),
                None::<&()>,
                heyo_sdk::RequestOptions::default(),
            )
            .await?;
        let status = resp.status().as_u16();
        let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        Ok(match status {
            200..=299 => ImageDelete::Deleted,
            404 if known_present => ImageDelete::Unsupported,
            404 => ImageDelete::Missing,
            405 | 501 => ImageDelete::Unsupported,
            409 => ImageDelete::InUse(
                body.get("sandboxes")
                    .and_then(|s| s.as_array())
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                    .unwrap_or_default(),
            ),
            other => {
                let detail = body.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string();
                return Err(VmError::Runtime(format!("DELETE /images/{name} answered {other}: {detail}")));
            }
        })
    }

    /// Put an ext4 rootfs on this host into the daemon's catalog as `name`.
    pub async fn upload_image(&self, name: &str, path: &Path, opts: &ImageUploadOptions) -> Result<ImageInfo, VmError> {
        let stream = heyo_sdk::file_stream(path).await?;
        Ok(self.daemon.upload_image(name, stream, opts).await?)
    }

    /// The daemon-side proxy binds of a VM: `GET /sandboxes/{id}/proxy`.
    pub async fn binds(&self, sandbox_id: &str) -> Result<Vec<ProxyBind>, VmError> {
        Ok(self.daemon.list_binds(sandbox_id).await?)
    }

    /// Upgrade existing guests without recycling their disks or processes.
    /// Older daemons ignore unknown PATCH fields, so require an explicit echo.
    pub async fn assign_namespace(&self, sandbox_id: &str, namespace: &str) -> Result<(), VmError> {
        let body: serde_json::Value = self.client.request(
            reqwest::Method::PATCH,
            &format!("/sandboxes/{}", form_urlencoded::byte_serialize(sandbox_id.as_bytes()).collect::<String>()),
            Some(&serde_json::json!({"namespace": namespace})),
            heyo_sdk::RequestOptions::default(),
        ).await?;
        if body["namespace"].as_str() != Some(namespace) {
            return Err(VmError::Runtime("daemon did not confirm guest packet namespace; upgrade the runtime first".into()));
        }
        Ok(())
    }

    /// Bind a VM's port on the daemon as a proxy endpoint that is a member of
    /// `deployment`, and return the subdomain the daemon minted for it.
    ///
    /// The daemon carries the bind to the cloud; the cloud's URL for the
    /// deployment fans out to every member bind. This is app-lb's whole part
    /// in a cloud URL — see [`crate::config::IngressSpec`].
    ///
    /// Idempotent: a bind for the same port and deployment that the daemon
    /// already holds — from before an app-lb restart, say — is reused rather
    /// than doubled, since the daemon mints a fresh subdomain per call.
    pub async fn bind(
        &self,
        sandbox_id: &str,
        port: u16,
        public: bool,
        deployment: &ProxyDeployment,
    ) -> Result<String, VmError> {
        self.refuse_if_protected(sandbox_id, "bind a port of")?;
        let mut reusable = None;
        for existing in self
            .binds(sandbox_id)
            .await?
            .into_iter()
            .filter(|b| b.port == port && b.deployment.as_ref() == Some(deployment))
        {
            if existing.is_public == public {
                reusable = Some(existing.subdomain);
            } else {
                // Withdraw incompatible visibility before creating a replacement.
                // Never report a private bind while an old public alias survives.
                self.unbind(sandbox_id, &existing.subdomain).await?;
            }
        }
        if let Some(subdomain) = reusable {
            return Ok(subdomain);
        }
        let created = self
            .daemon
            .bind(
                sandbox_id,
                &BindRequest {
                    port,
                    is_public: public,
                    deployment: Some(deployment.clone()),
                },
            )
            .await?;
        Ok(created.subdomain)
    }

    /// Withdraw a bind. A bind (or VM) the daemon has already forgotten
    /// counts as withdrawn.
    pub async fn unbind(&self, sandbox_id: &str, subdomain: &str) -> Result<(), VmError> {
        self.refuse_if_protected(sandbox_id, "unbind a port of")?;
        Ok(self.daemon.unbind(sandbox_id, subdomain).await?)
    }

    /// Destroy a VM. A VM the daemon has already forgotten counts as killed.
    pub async fn kill(&self, sandbox_id: &str) -> Result<(), VmError> {
        self.refuse_if_protected(sandbox_id, "destroy")?;
        match self.connect(sandbox_id.to_string()) {
            Ok(sandbox) => match sandbox.kill().await {
                Ok(()) => Ok(()),
                Err(heyo_sdk::HeyoError::NotFound(_)) => Ok(()),
                Err(e) => Err(e.into()),
            },
            Err(e) => Err(e),
        }
    }

    /// Stop a VM gracefully, then make sure it is gone.
    ///
    /// Three steps, each best-effort except the last:
    /// 1. `pre_stop`, when given, runs in the guest through the ordinary exec
    ///    route, bounded by its own timeout. A failure is logged and the stop
    ///    goes on: a hook must never be able to keep a VM alive.
    /// 2. `POST /sandboxes/:id/terminate` with `{"grace_secs": N}` asks the
    ///    daemon to SIGTERM the workload and wait up to `N` seconds before
    ///    destroying the sandbox. A daemon without the route answers 404 or
    ///    405; a 404 cannot be told apart from "no such sandbox", and both
    ///    end the same way — at step 3.
    /// 3. A plain [`kill`](Self::kill), always, as the backstop: a sandbox the
    ///    terminate already removed is NotFound, which `kill` treats as done.
    pub async fn terminate(
        &self,
        sandbox_id: &str,
        pre_stop: Option<&crate::config::PreStop>,
        grace_secs: u64,
    ) -> Result<(), VmError> {
        // Before the hook too: `pre_stop` is the first step of stopping it.
        self.refuse_if_protected(sandbox_id, "terminate")?;
        if let Some(hook) = pre_stop {
            let within = Duration::from_secs(hook.timeout_secs);
            let run = self.exec(
                sandbox_id,
                &hook.command,
                CommandRunOptions { cwd: None, env: None, timeout: Some(within) },
            );
            match tokio::time::timeout(within + Duration::from_secs(5), run).await {
                Ok(Ok(result)) if result.exit_code == 0 => {
                    tracing::info!(sandbox = %sandbox_id, "pre_stop hook finished");
                }
                Ok(Ok(result)) => tracing::warn!(
                    sandbox = %sandbox_id,
                    exit_code = result.exit_code,
                    "pre_stop hook failed; stopping the VM anyway",
                ),
                Ok(Err(e)) => tracing::warn!(
                    sandbox = %sandbox_id, error = %e,
                    "pre_stop hook could not run; stopping the VM anyway",
                ),
                Err(_) => tracing::warn!(
                    sandbox = %sandbox_id,
                    timeout_secs = hook.timeout_secs,
                    "pre_stop hook timed out; stopping the VM anyway",
                ),
            }
        }
        let grace = grace_secs.min(crate::config::MAX_STOP_GRACE_SECS);
        let path = format!(
            "/sandboxes/{}/terminate",
            form_urlencoded::byte_serialize(sandbox_id.as_bytes()).collect::<String>()
        );
        let body = serde_json::json!({ "grace_secs": grace });
        let opts = heyo_sdk::RequestOptions {
            timeout: Some(Duration::from_secs(grace + 15)),
            ..heyo_sdk::RequestOptions::default()
        };
        match self.client.raw_request(reqwest::Method::POST, &path, Some(&body), opts).await {
            Ok(response) if response.status().is_success() => {
                tracing::debug!(sandbox = %sandbox_id, grace_secs = grace, "daemon terminated VM");
            }
            Ok(response) => {
                let status = response.status();
                if matches!(status.as_u16(), 404 | 405 | 501) {
                    tracing::debug!(
                        sandbox = %sandbox_id, %status,
                        "daemon has no graceful terminate for this VM (or no such VM); killing",
                    );
                } else {
                    tracing::warn!(sandbox = %sandbox_id, %status, "graceful terminate refused; killing");
                }
            }
            Err(e) => tracing::warn!(sandbox = %sandbox_id, error = %e, "graceful terminate failed; killing"),
        }
        self.kill(sandbox_id).await
    }

    /// Keep a VM's TTL backstop from expiring under a long-lived deployment.
    pub async fn renew_ttl(&self, sandbox_id: &str, ttl_seconds: u64) -> Result<(), VmError> {
        self.refuse_if_protected(sandbox_id, "change the TTL of")?;
        let sandbox = self.connect(sandbox_id.to_string())?;
        match sandbox.set_ttl(ttl_seconds).await {
            Ok(()) => Ok(()),
            Err(heyo_sdk::HeyoError::NotFound(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Run one command in a VM and wait for it to finish.
    ///
    /// `POST /sandbox/:id/exec` daemon-side, which runs the string through
    /// `sh -c`. There is no streaming and no way to cancel: whatever the guest
    /// prints is buffered until it exits, so `options.timeout` is the only thing
    /// bounding a command that never returns.
    pub async fn exec(
        &self,
        sandbox_id: &str,
        command: &str,
        options: CommandRunOptions,
    ) -> Result<CommandResult, VmError> {
        let sandbox = self.connect(sandbox_id.to_string())?;
        Ok(sandbox.commands().run(command, options).await?)
    }

    /// Flush the guest's page cache ahead of a stop.
    ///
    /// heyvmd stops a guest by killing it, not shutting it down, so whatever
    /// the workload wrote but the kernel had not written back is lost unless
    /// it is flushed first. Best effort: a guest that cannot run `sync` within
    /// `within` is logged and stopped anyway.
    pub async fn sync_guest(
        &self,
        deployment: &str,
        sandbox_id: &str,
        within: std::time::Duration,
    ) {
        let sync = tokio::time::timeout(
            within,
            self.exec(
                sandbox_id,
                "sync",
                CommandRunOptions {
                    cwd: None,
                    env: None,
                    timeout: Some(within),
                },
            ),
        )
        .await;
        match sync {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!(
                deployment = %deployment, sandbox = %sandbox_id, error = %e,
                "could not sync the guest before stopping it; the last few seconds of writes may be lost",
            ),
            Err(_) => tracing::warn!(
                deployment = %deployment, sandbox = %sandbox_id,
                "the guest did not answer `sync` in time; stopping it anyway",
            ),
        }
    }

    /// Attach to the daemon's live log stream for one sandbox
    /// (`GET /sandboxes/:id/logs/stream`): `backlog` replayed lines, then
    /// every new one, as the daemon's JSON text frames.
    ///
    /// Over the same transport and bearer as every other daemon call — its
    /// unix socket when that is what the client dials. heyo-sdk has no typed
    /// method for this stream, which is why the socket is opened here.
    pub async fn log_stream(&self, sandbox_id: &str, backlog: u32) -> Result<DaemonLogStream, String> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::header;

        let base = self.client.base_url().trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(format!("unsupported daemon URL {base:?}"));
        };
        let url = format!("{ws_base}/sandboxes/{sandbox_id}/logs/stream?backlog={backlog}");
        let mut request = url.into_client_request().map_err(|e| format!("build log stream request: {e}"))?;
        if let Some(key) = self.client.api_key() {
            let value = format!("Bearer {key}").parse().map_err(|_| "daemon key is not a valid header".to_string())?;
            request.headers_mut().insert(header::AUTHORIZATION, value);
        }
        let stream: DaemonLogStream = match self.client.socket_path() {
            Some(path) => {
                let socket = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|e| format!("connect to the daemon socket: {e}"))?;
                let (ws, _) = tokio_tungstenite::client_async(request, socket)
                    .await
                    .map_err(|e| format!("attach to the daemon log stream: {e}"))?;
                Box::pin(ws)
            }
            None => {
                let (ws, _) = tokio_tungstenite::connect_async(request)
                    .await
                    .map_err(|e| format!("attach to the daemon log stream: {e}"))?;
                Box::pin(ws)
            }
        };
        Ok(stream)
    }

    /// Open an interactive PTY on a VM.
    ///
    /// Returns once the daemon has answered the session handshake, so a failure
    /// to attach surfaces here rather than as a socket that closes immediately.
    /// The session carries its own sequence/ack and reconnect handling.
    pub async fn shell(
        &self,
        sandbox_id: &str,
        options: ShellOptions,
    ) -> Result<ShellSession, VmError> {
        let sandbox = self.connect(sandbox_id.to_string())?;
        Ok(sandbox.shell(options).await?)
    }

    /// Stop a VM without destroying it — `scaling.idle_action: retain`.
    ///
    /// The sandbox record and its `/workspace` data disk survive; memory does
    /// not. Rootfs writes do not survive either, but the two drivers get there
    /// differently: Firecracker's per-boot copy lives in `/tmp` and is recopied
    /// from the base image on every boot, while the KVM driver *would* reuse a
    /// persisted `kvm/<id>/rootfs.ext4` if one still existed — which is why the
    /// autoscaler discards that copy right after a successful suspend (see
    /// [`crate::disks::discard_rootfs`]), so a replica behaves the same on both
    /// drivers and a scaled-to-zero pool is not parking a gigabyte per VM.
    ///
    /// **A stopped sandbox disappears from [`list`](Self::list).** mvm-ctrl's
    /// `stop` removes it from the in-memory map that backs `GET /sandboxes`, so
    /// after this returns the daemon will not mention this sandbox again until
    /// it is resumed. Whoever calls this owns remembering the id — see
    /// [`list_inactive`](Self::list_inactive) — or the VM is leaked, still
    /// holding its disk, with nothing left to reap it.
    pub async fn suspend(&self, sandbox_id: &str) -> Result<(), VmError> {
        self.refuse_if_protected(sandbox_id, "stop")?;
        let sandbox = self.connect(sandbox_id.to_string())?;
        match sandbox.stop().await {
            Ok(()) => Ok(()),
            // Already gone: the caller wanted it not running, and it isn't.
            Err(heyo_sdk::HeyoError::NotFound(_)) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// PR #684's memory-preserving capture. Unlike disk-only `suspend`, a
    /// missing endpoint or sandbox is an error, never permission to stop/kill.
    pub async fn suspend_stateful(&self, sandbox_id: &str, driver: Driver) -> Result<(), VmError> {
        self.refuse_if_protected(sandbox_id, "suspend")?;
        self.require_stateful(sandbox_id, driver).await?;
        let action = if driver == Driver::Libvirt { "hibernate" } else { "suspend" };
        self.client.request::<serde_json::Value>(
            reqwest::Method::POST, &format!("/sandboxes/{}/{action}", form_urlencoded::byte_serialize(sandbox_id.as_bytes()).collect::<String>()),
            None::<&()>, heyo_sdk::RequestOptions::default(),
        ).await?;
        Ok(())
    }

    /// Verify the daemon accepted the create-time policy. Older daemons ignore
    /// unknown create fields, so successful allocation alone proves nothing.
    pub async fn require_stateful(&self, sandbox_id: &str, driver: Driver) -> Result<bool, VmError> {
        if driver == Driver::Libvirt {
            let body: serde_json::Value = self.client.request(
                reqwest::Method::GET, &format!("/sandboxes/{}", form_urlencoded::byte_serialize(sandbox_id.as_bytes()).collect::<String>()),
                None::<&()>, heyo_sdk::RequestOptions::default(),
            ).await?;
            if body["backend_type"] != "libvirt" {
                return Err(VmError::Runtime("memory hibernation requires the deployment's Libvirt guest".into()));
            }
            // SandboxInfo omits this optional field when no save is present.
            return match &body["has_checkpoint"] {
                serde_json::Value::Null => Ok(false),
                serde_json::Value::Bool(saved) => Ok(*saved),
                _ => Err(VmError::Runtime("invalid Libvirt checkpoint status".into())),
            };
        }
        if driver != Driver::Firecracker {
            return Err(VmError::Runtime("driver does not support memory suspension".into()));
        }
        let body: serde_json::Value = self.client.request(
            reqwest::Method::GET, &format!("/sandboxes/{}/lifecycle", form_urlencoded::byte_serialize(sandbox_id.as_bytes()).collect::<String>()),
            None::<&()>, heyo_sdk::RequestOptions::default(),
        ).await?;
        if body["policy"]["enabled"] != true || body["policy"]["auto_resume"] != false
            || !body["policy"]["idle_timeout_seconds"].is_null() || body["policy"]["keep_running"] != false {
            return Err(VmError::Runtime("sandbox lacks app-lb's explicit stateful lifecycle policy; create it with a compatible PR #684 runtime".into()));
        }
        body["suspended"].as_bool().ok_or_else(|| VmError::Runtime("daemon omitted stateful suspension status".into()))
    }

    pub async fn resume_stateful(&self, sandbox_id: &str, driver: Driver) -> Result<SandboxInfo, VmError> {
        if driver == Driver::Libvirt {
            self.refuse_if_protected(sandbox_id, "resume")?;
            self.require_stateful(sandbox_id, driver).await?;
            // Only the explicit resume route may restore memory. /start can
            // cold boot; desktop readiness would reject a headless runner.
            let _: serde_json::Value = self.client.request(
                reqwest::Method::POST, &format!("/sandboxes/{}/resume", form_urlencoded::byte_serialize(sandbox_id.as_bytes()).collect::<String>()),
                Some(&serde_json::json!({"readiness":"guest"})), heyo_sdk::RequestOptions::default(),
            ).await?;
            // Resume returns native runtime info. Read the SDK-compatible
            // representation separately, as the ordinary start path does.
            let info = self.connect(sandbox_id.into())?.info().await?;
            if info.status != SandboxStatus::Running {
                return Err(VmError::NotRunning {
                    sandbox_id: info.id, status: info.status, reason: info.error_message,
                });
            }
            return Ok(info);
        }
        if !self.require_stateful(sandbox_id, driver).await? {
            // An earlier resume may have completed despite a lost response.
            let info = self.connect(sandbox_id.into())?.info().await?;
            if info.status == SandboxStatus::Running { return Ok(info); }
            return Err(VmError::Runtime("stateful snapshot is missing; refusing a cold boot".into()));
        }
        self.resume(sandbox_id).await
    }

    /// Restart a suspended VM and wait for the daemon to call it `Running`.
    ///
    /// The status check is not optional. `Sandbox::start` answers as soon as the
    /// daemon accepts the request, and `wait_for_ready` cannot be used to
    /// confirm the outcome — it has a `_ => return Ok(info)` arm, so a sandbox
    /// that failed to come back reports `Stopped` *and* `Ok`. Reading the status
    /// ourselves is what turns that into an error.
    ///
    /// Returns the info for the resumed VM; the caller still has to health-probe
    /// the guest, exactly as it would after a cold boot.
    pub async fn resume(&self, sandbox_id: &str) -> Result<SandboxInfo, VmError> {
        let sandbox = self.connect(sandbox_id.to_string())?;
        sandbox.start().await?;
        let info = sandbox.info().await?;
        if info.status != SandboxStatus::Running {
            return Err(VmError::NotRunning {
                sandbox_id: info.id.clone(),
                status: info.status.clone(),
                reason: info.error_message.clone(),
            });
        }
        Ok(info)
    }

    /// Every sandbox the daemon has *stopped but not deleted*.
    ///
    /// The counterpart to [`list`](Self::list), which only reports running ones.
    /// There is no SDK method for this, so it goes through the client's generic
    /// request helper against `GET /sandboxes/inactive`.
    ///
    /// **Expensive.** The daemon answers it by walking its persistence directory
    /// and loading metadata per sandbox — every sandbox ever created, not just
    /// the stopped ones — and it is cursor-paginated with a default page of 10.
    /// This pages to the end, so it belongs on a slow sweep and never on the
    /// reconcile tick. `max_pages` bounds a cursor that fails to advance.
    pub async fn list_inactive(&self) -> Result<Vec<SandboxInfo>, VmError> {
        const PAGE: usize = 200;
        const MAX_PAGES: usize = 200;

        let mut out = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_PAGES {
            let page = self.daemon.list_inactive(PAGE, cursor.as_deref()).await?;
            let empty = page.sandboxes.is_empty();
            out.extend(page.sandboxes.into_iter().map(inactive_info));
            match page.next_cursor {
                // A cursor that repeats itself would loop forever.
                Some(next) if !empty && Some(&next) != cursor.as_ref() => cursor = Some(next),
                _ => return Ok(out),
            }
        }
        tracing::warn!(
            pages = MAX_PAGES,
            "inactive sandbox listing did not terminate; treating it as complete",
        );
        Ok(out)
    }
}

#[async_trait::async_trait]
impl crate::retirement::Backend for VmManager {
    async fn status(&self,target:&crate::retirement::Target)->Result<serde_json::Value,String> {
        self.retirement_request(target,None).await
    }
    async fn retire(&self,operation:&str,target:&crate::retirement::Target)->Result<serde_json::Value,String> {
        self.refuse_if_protected(&target.backend_sandbox_id, "retire").map_err(|e| e.to_string())?;
        self.retirement_request(target,Some(operation)).await
    }
}

/// A stopped sandbox as a [`SandboxInfo`], keeping its driver.
///
/// The daemon's inactive rows carry `backend_type`, but the SDK's
/// [`InactiveSandbox`] has no field for it and keeps it in `extra`, which
/// `into_info` drops. Adopting a stopped VM checks its driver, so it is kept.
fn inactive_info(sandbox: InactiveSandbox) -> SandboxInfo {
    let backend_type = sandbox.extra.get("backend_type").and_then(|v| v.as_str()).map(str::to_string);
    let mut info = sandbox.into_info();
    if info.backend_type.is_none() {
        info.backend_type = backend_type;
    }
    info
}

/// `GET /deployed-sandboxes`, as the autoscaler consumes it: the SDK's
/// `SandboxInfo` per VM, plus the two host-only fields the dashboard scopes
/// and dates by. Both now ride on `SandboxInfo` itself; `details` remains
/// so callers that index by id keep their shape.
#[derive(Debug, Default)]
pub struct Listing {
    pub sandboxes: Vec<SandboxInfo>,
    pub details: HashMap<String, SandboxDetail>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxDetail {
    pub account_id: Option<String>,
    pub created_at: Option<String>,
}

impl Listing {
    pub fn from_infos(sandboxes: Vec<SandboxInfo>) -> Self {
        let details = sandboxes
            .iter()
            .map(|info| {
                (
                    info.id.clone(),
                    SandboxDetail {
                        account_id: info.account_id.clone(),
                        created_at: info.created_at.clone(),
                    },
                )
            })
            .collect();
        Self { sandboxes, details }
    }
}

/// Extract the routable address, rejecting anything we could not proxy to.
///
/// This is where the two SDK traps are enforced together: a VM is only routable
/// if it is *actually* `Running` and *actually* has an address.
///
/// The address is the `guest_ip` when the daemon reports one (tap-networked
/// Firecracker/KVM). A libvirt guest has none: it sits on QEMU user-mode
/// networking and is reached through the host port the daemon forwards to
/// `port`, which the listing reports as `port_mappings`. That port is on the
/// daemon's host, which is this host — the same assumption a `guest_ip` makes.
/// It can change when the daemon reattaches the VM, so callers re-resolve it
/// from each listing rather than keeping the first answer.
pub fn routable_addr(info: &SandboxInfo, port: u16) -> Result<SocketAddr, VmError> {
    if info.status != SandboxStatus::Running {
        return Err(VmError::NotRunning {
            sandbox_id: info.id.clone(),
            status: info.status.clone(),
            reason: info.error_message.clone(),
        });
    }
    let Some(raw) = info.guest_ip.as_deref().filter(|s| !s.is_empty()) else {
        return match forwarded_port(info, port) {
            Some(host) => Ok(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), host)),
            None => Err(VmError::NoGuestIp {
                sandbox_id: info.id.clone(),
                port,
            }),
        };
    };
    let ip: IpAddr = raw.parse().map_err(|_| VmError::BadGuestIp {
        sandbox_id: info.id.clone(),
        value: raw.to_string(),
    })?;
    Ok(SocketAddr::new(ip, port))
}

/// The host port the daemon forwards to guest `port`, if it reports one.
/// Zero is the daemon's "allocate one" placeholder, never a real forward.
fn forwarded_port(info: &SandboxInfo, port: u16) -> Option<u16> {
    info.port_mappings
        .iter()
        .find(|m| m.container == port && m.host != 0)
        .map(|m| m.host)
}

/// Whether a status means the VM will never serve and should be reaped, as
/// opposed to still being on its way up.
pub fn is_terminal(status: &SandboxStatus) -> bool {
    match status {
        // Still booting, or the daemon hasn't classified it yet.
        SandboxStatus::Provisioning | SandboxStatus::Unknown | SandboxStatus::Running => false,
        // Against a local daemon a broken VM shows up as Stopped, not Failed,
        // so Stopped has to count as terminal for a VM we just asked to start.
        SandboxStatus::Stopped
        | SandboxStatus::Paused
        | SandboxStatus::Failed
        | SandboxStatus::ColdStored => true,
    }
}

/// Index a sandbox list by id for O(1) lookup during reconcile.
pub fn index_by_id(infos: Vec<SandboxInfo>) -> HashMap<String, SandboxInfo> {
    infos.into_iter().map(|i| (i.id.clone(), i)).collect()
}

#[cfg(test)]
mod guest_log_tests {
    use super::*;

    fn line(source: Option<&str>, message: &str) -> LogEntry {
        LogEntry {
            timestamp: 0,
            source: source.unwrap_or_default().to_string(),
            level: None,
            message: message.into(),
        }
    }

    /// The tail, and the stream each line came from — a server announcing its
    /// port and a stack trace mean opposite things about the same boot.
    #[test]
    fn keeps_the_last_lines_and_says_which_stream_they_came_from() {
        let logs = vec![
            line(Some("stdout"), "starting"),
            line(Some("stdout"), "migrations ok"),
            line(Some("stderr"), "connection refused"),
        ];
        assert_eq!(
            render_guest_log(&logs, 2),
            "stdout: migrations ok | stderr: connection refused",
        );
    }

    /// A daemon that stops sending `source` still has to produce a message.
    #[test]
    fn a_line_with_no_stream_still_renders() {
        assert_eq!(render_guest_log(&[line(None, "boom")], 5), "boom");
    }

    /// Fewer lines than asked for is the normal case for a guest that died early.
    #[test]
    fn asking_for_more_than_there_is_returns_what_there_is() {
        assert_eq!(
            render_guest_log(&[line(Some("stderr"), "boom")], 20),
            "stderr: boom"
        );
    }

    /// Blank lines are padding in a terminal and noise in a log field.
    #[test]
    fn empty_lines_are_dropped_rather_than_joined_as_gaps() {
        let logs = vec![
            line(Some("stdout"), "a"),
            line(Some("stdout"), "   "),
            line(Some("stdout"), "b"),
        ];
        assert_eq!(render_guest_log(&logs, 10), "stdout: a | stdout: b");
    }

    /// Nothing captured is not an empty string dressed up as output —
    /// `guest_log_tail` turns this into `None` and the caller says why.
    #[test]
    fn nothing_captured_renders_to_nothing() {
        assert!(render_guest_log(&[], 20).is_empty());
        assert!(render_guest_log(&[line(Some("stdout"), "")], 20).is_empty());
    }

    /// One enormous final line must not overshoot the cap — the check runs as
    /// the string grows, not once at the end.
    #[test]
    fn a_single_huge_line_is_still_bounded() {
        let huge = "x".repeat(GUEST_LOG_MAX_CHARS * 3);
        let out = render_guest_log(&[line(Some("stderr"), &huge)], 20);
        assert!(out.ends_with("… (truncated)"), "{}", &out[out.len() - 40..]);
        assert!(
            out.chars().count() <= GUEST_LOG_MAX_CHARS + "… (truncated)".chars().count(),
            "{} chars",
            out.chars().count(),
        );
    }

    /// Truncation counts characters, not bytes: slicing a multi-byte guest
    /// message on a byte boundary would panic on the failure path.
    #[test]
    fn truncation_does_not_split_a_multibyte_character() {
        let huge = "é".repeat(GUEST_LOG_MAX_CHARS * 2);
        let out = render_guest_log(&[line(Some("stderr"), &huge)], 20);
        assert!(out.ends_with("… (truncated)"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_daemon_error_never_carries_the_hosts_image_list() {
        let raw = "Firecracker image 'x:latest' not found locally. Build one with:\n  heyvm mvm build\n\
                   Available local images: [\"team-b-api-0123456789ab\", \"team-c-web\"]";
        let clean = without_image_inventory(raw);
        assert_eq!(clean, "Firecracker image 'x:latest' not found locally. Build one with:\n  heyvm mvm build");
        // As a JSON body quotes it, with text after it, twice, and cut short.
        assert_eq!(without_image_inventory(r#"{"error":"no x\nAvailable local images: [\"team-b\"]"}"#), r#"{"error":"no x"}"#);
        assert_eq!(without_image_inventory("a Available local images: [\"b\"] c Available local images: [\"d"), "a c");
        assert_eq!(without_image_inventory("disk full"), "disk full");

        let failed = VmError::NotRunning {
            sandbox_id: "sb-1".into(), status: SandboxStatus::Failed, reason: Some(raw.into()),
        };
        let api = VmError::Sdk(heyo_sdk::HeyoError::Api { status: 500, message: raw.into(), body: None });
        for e in [failed.to_string(), api.to_string()] {
            assert!(e.contains("x:latest") && !e.contains("team-"), "{e}");
        }
        let saved: crate::deployment::BootFailure =
            serde_json::from_value(serde_json::json!({"at": 1, "error": raw})).unwrap();
        assert!(!saved.error.contains("team-"), "history from before the scrub is cleaned on load");
    }

    use serde_json::json;
    use crate::config::{Driver, MountSpec};

    #[cfg(target_os = "linux")]
    #[test]
    fn workload_recovery_is_single_flight_and_preserves_existing_data() {
        use std::process::Command;
        let home = tempfile::tempdir().unwrap();
        let runtime = home.path().join(".heyo/bounded-logs");
        std::fs::create_dir_all(&runtime).unwrap();
        let data = home.path().join("customer-data");
        std::fs::write(&data, "original data").unwrap();
        let recover = || Command::new("sh").arg("-c").arg(include_str!("recover_workload.sh"))
            .env("HOME", home.path()).output().unwrap();
        assert_eq!(recover().status.code(), Some(78), "an unknown launcher is never guessed");
        std::fs::write(runtime.join("command.sh"), "exit 0\n").unwrap();
        std::fs::write(runtime.join("writer.sh"),
            "echo launch >> \"${0%/*}/launches\"; sleep 2\n").unwrap();
        let (first, second) = std::thread::scope(|s| {
            let a = s.spawn(&recover);
            let b = s.spawn(&recover);
            (a.join().unwrap(), b.join().unwrap())
        });
        let mut codes = [first.status.code().unwrap(), second.status.code().unwrap()];
        codes.sort();
        assert_eq!(codes, [0, 75], "a lost reply or concurrent call cannot launch two writers");
        assert_eq!(recover().status.code(), Some(75));
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(std::fs::read_to_string(runtime.join("launches")).unwrap(), "launch\n");
        assert_eq!(std::fs::read_to_string(data).unwrap(), "original data");
    }

    /// A mount store over a directory that does not exist, which is all the
    /// tests that never resolve a mount need.
    fn test_mounts() -> MountStore {
        MountStore::new(std::path::PathBuf::from("/nonexistent/app-lb-mounts"), 0)
    }

    fn mount(path: &str, digest: Option<&str>) -> MountSpec {
        MountSpec {
            path: path.into(),
            store: "/srv/art".into(),
            artifact_ref: "corpus".into(),
            auth: None,
            strip_components: None,
            read_only: true,
            digest: digest.map(Into::into),
        }
    }

    fn spec_with(mounts: Vec<MountSpec>) -> VmSpec {
        VmSpec {
            private_network: None,
            company_policy: None,
            correlated_creates: false,
            image_artifact: None,
            env_from: vec![],
            workspace_archive: None,
            image_download_url: None,
            image_size_bytes: None,
            image_sha256: None,
            driver: Driver::Firecracker,
            image: None,
            rootfs: Default::default(),
            port: 8080,
            start_command: None,
            size_class: None,
            disk_size_gb: None,
            working_directory: None,
            env_vars: None,
            setup_hooks: None,
            open_ports: vec![],
            mounts,
            workspace: None,
            ttl_seconds: 3600,
        }
    }

    fn info(id: &str, status: SandboxStatus, guest_ip: Option<&str>) -> SandboxInfo {
        SandboxInfo {
            id: id.into(),
            name: id.into(),
            status,
            image: "ubuntu:24.04".into(),
            region: None,
            start_command: None,
            working_directory: None,
            size_class: None,
            // Added to `SandboxInfo` after 0.1.6; unset for the same
            // reason the rest of these are — nothing here reads it.
            disk_size_gb: None,
            env_vars: None,
            setup_hooks: None,
            uptime_secs: 0,
            ttl_seconds: None,
            is_deployed: true,
            error_message: None,
            status_changed_at: String::new(),
            urls: vec![],
            guest_ip: guest_ip.map(Into::into),
            port_mappings: Vec::new(),
            metadata: None,
            account_id: None,
            created_at: None,
            cpus: None,
            memory: None,
            backend_type: None,
        }
    }

    #[test]
    fn daemon_api_key_reaches_every_daemon_request() {
        let manager = VmManager::new(
            Some("http://host.internal:3000".into()),
            Some("service-token".into()),
            test_mounts(),
        )
        .unwrap();

        // One client serves the lifecycle calls and the guest-log diagnostics
        // alike, so the bearer cannot reach one and miss the other. The
        // separate request builder this replaced had to be kept in step with
        // `opts.api_key` by hand, and a drift there was a silent 401 on
        // exactly the path you reach for when something is already wrong.
        assert_eq!(manager.client.api_key(), Some("service-token"));
        assert_eq!(manager.transport(), "http://host.internal:3000");
    }

    #[tokio::test]
    async fn company_policy_refuses_legacy_create_before_contacting_daemon() {
        let manager = VmManager::new(Some("http://127.0.0.1:1".into()), None, test_mounts()).unwrap();
        let mut spec = template();
        spec.correlated_creates = true;
        spec.company_policy = Some(serde_json::from_value(json!({"company":"alpha","role":"api"})).unwrap());
        let result = manager.create(&spec, "test".into(), None, &VmOwner::default(), HashMap::new(), false).await;
        assert!(matches!(result, Err(VmError::Runtime(message)) if message.contains("durable autoscaler allocation path")));
        let body = serde_json::to_value(create_request(&spec, "test".into(), vec![], None, vec![], &VmOwner::default())).unwrap();
        assert_eq!(body["company_policy"]["company"], "alpha");
        assert_eq!(body["company_policy"]["role"], "api");
    }

    /// heyvmd must never evict a replica app-lb is serving, so every create
    /// carries its idle-eviction opt-out, alongside the spec's own env.
    #[test]
    fn every_create_is_exempt_from_the_daemons_idle_eviction() {
        let body = |env: Option<HashMap<String, String>>| {
            serde_json::to_value(create_request(
                &template(),
                "x".into(),
                vec![],
                env,
                vec![],
                &VmOwner::default(),
            ))
            .unwrap()
        };
        assert_eq!(body(None)["env_vars"], json!({"HEYO_IDLE_EXEMPT": "true"}));
        let env = HashMap::from([("TOKEN".to_string(), "t".to_string())]);
        assert_eq!(
            body(Some(env))["env_vars"],
            json!({"TOKEN": "t", "HEYO_IDLE_EXEMPT": "true"})
        );
        let opted_out = HashMap::from([("HEYO_IDLE_EXEMPT".to_string(), "false".to_string())]);
        assert_eq!(
            body(Some(opted_out))["env_vars"]["HEYO_IDLE_EXEMPT"],
            "false",
            "an explicit spec value wins"
        );
    }

    #[test]
    fn an_explicit_daemon_url_is_never_traded_for_a_socket() {
        // Holds even on a host serving a live socket: a named address is how a
        // non-default or remote daemon is reached, so preferring a local
        // socket over it would quietly talk to the wrong machine.
        let manager =
            VmManager::new(Some("http://127.0.0.1:34099".into()), None, test_mounts()).unwrap();

        assert_eq!(manager.transport(), "http://127.0.0.1:34099");
        assert!(manager.client.socket_path().is_none());
    }

    #[test]
    fn routable_addr_accepts_running_vm_with_guest_ip() {
        let i = info("sb-1", SandboxStatus::Running, Some("172.16.0.2"));
        assert_eq!(
            routable_addr(&i, 8080).unwrap(),
            "172.16.0.2:8080".parse::<SocketAddr>().unwrap()
        );
    }

    /// The trap: wait_for_ready returns Ok for a Stopped VM, so this check is
    /// the only thing standing between a dead VM and the pool.
    #[test]
    fn routable_addr_rejects_non_running_even_with_an_ip() {
        for status in [
            SandboxStatus::Stopped,
            SandboxStatus::Paused,
            SandboxStatus::Provisioning,
            SandboxStatus::Failed,
            SandboxStatus::ColdStored,
        ] {
            let i = info("sb-1", status, Some("172.16.0.2"));
            assert!(
                matches!(routable_addr(&i, 8080), Err(VmError::NotRunning { .. })),
                "expected NotRunning",
            );
        }
    }

    #[test]
    fn routable_addr_rejects_missing_or_empty_guest_ip() {
        let i = info("sb-1", SandboxStatus::Running, None);
        assert!(matches!(
            routable_addr(&i, 8080),
            Err(VmError::NoGuestIp { .. })
        ));

        let i = info("sb-1", SandboxStatus::Running, Some(""));
        assert!(matches!(
            routable_addr(&i, 8080),
            Err(VmError::NoGuestIp { .. })
        ));
    }

    /// A libvirt guest has no `guest_ip`; it is reached on this host through
    /// the port the daemon forwards to the guest port asked for — and only
    /// that one, so a forward of some other guest port is no route.
    #[test]
    fn routable_addr_dials_the_forwarded_host_port_without_a_guest_ip() {
        let mut i = info("sb-1", SandboxStatus::Running, None);
        i.port_mappings = vec![
            heyo_sdk::PortMapping { host: 41022, container: 22 },
            heyo_sdk::PortMapping { host: 41080, container: 8080 },
        ];
        assert_eq!(
            routable_addr(&i, 8080).unwrap(),
            "127.0.0.1:41080".parse::<SocketAddr>().unwrap()
        );
        assert!(matches!(
            routable_addr(&i, 9090),
            Err(VmError::NoGuestIp { port: 9090, .. })
        ));

        // A guest IP, when there is one, still wins over a forward.
        i.guest_ip = Some("172.16.0.2".into());
        assert_eq!(
            routable_addr(&i, 8080).unwrap(),
            "172.16.0.2:8080".parse::<SocketAddr>().unwrap()
        );
    }

    /// `host: 0` is the daemon's "allocate one" placeholder, not a port to dial,
    /// and a forward is no reason to route to a VM that is not running.
    #[test]
    fn routable_addr_ignores_placeholder_forwards_and_stopped_vms() {
        let mut i = info("sb-1", SandboxStatus::Running, None);
        i.port_mappings = vec![heyo_sdk::PortMapping { host: 0, container: 8080 }];
        assert!(matches!(routable_addr(&i, 8080), Err(VmError::NoGuestIp { .. })));

        let mut i = info("sb-1", SandboxStatus::Stopped, None);
        i.port_mappings = vec![heyo_sdk::PortMapping { host: 41080, container: 8080 }];
        assert!(matches!(routable_addr(&i, 8080), Err(VmError::NotRunning { .. })));
    }

    /// The daemon boundary refuses every destructive call for an adopted VM
    /// before it sends anything — so this manager points at a port nothing
    /// listens on, and a refusal that reached for the network would say so.
    #[tokio::test]
    async fn a_protected_sandbox_is_refused_before_the_daemon_is_asked() {
        let vms = VmManager::new(
            Some("http://127.0.0.1:1".into()),
            None,
            MountStore::new(std::path::PathBuf::from("/nonexistent/app-lb-mounts"), 0),
        )
        .unwrap();
        let protected = |r: Result<(), VmError>| matches!(r, Err(VmError::Protected { .. }));
        vms.protect("sb-adopted");
        assert!(protected(vms.kill("sb-adopted").await));
        assert!(protected(vms.suspend("sb-adopted").await));
        assert!(protected(vms.renew_ttl("sb-adopted", 3600).await));
        assert!(protected(vms.unbind("sb-adopted", "abc123").await));
        assert!(protected(vms.purge_disks("sb-adopted", PurgeParts::All).await.map(|_| ())));
        assert!(protected(vms.terminate("sb-adopted", None, 5).await));
        assert!(protected(vms.suspend_stateful("sb-adopted", Driver::Firecracker).await));
        assert!(protected(vms.suspend_stateful("sb-adopted", Driver::Libvirt).await));
        assert!(protected(vms.resume_stateful("sb-adopted", Driver::Libvirt).await.map(|_| ())));
        let deployment = ProxyDeployment { namespace: "default".into(), id: "web".into() };
        assert!(protected(vms.bind("sb-adopted", 8080, true, &deployment).await.map(|_| ())));
        let err = vms.kill("sb-adopted").await.unwrap_err();
        assert!(err.to_string().contains("release"), "{err}");

        // Anything else still goes to the daemon (and here finds nothing).
        assert!(vms.kill("sb-other").await.unwrap_err().never_reached_the_daemon());

        // A registry sync cannot drop what the API pinned; a release does.
        vms.set_protected(HashSet::new());
        assert!(vms.is_protected("sb-adopted"));
        vms.set_protected(HashSet::from(["sb-synced".to_string()]));
        assert!(vms.is_protected("sb-synced"));
        vms.unprotect("sb-adopted");
        vms.unprotect("sb-synced");
        assert!(!vms.is_protected("sb-adopted") && !vms.is_protected("sb-synced"));
    }

    /// Only a failure to connect proves nothing was sent. A timeout, a dropped
    /// body or a daemon that answered with an error may each have created a VM.
    #[test]
    fn only_a_connect_failure_never_reached_the_daemon() {
        let api = |status: u16, message: &str| {
            VmError::Sdk(heyo_sdk::HeyoError::Api { status, message: message.into(), body: None })
        };
        let refused = "network error calling /sandbox-deploy [connect]: error sending request";
        assert!(api(0, refused).never_reached_the_daemon());
        assert!(api(0, "network error calling /sandbox-deploy [timeout,connect]: deadline").never_reached_the_daemon());
        for ambiguous in [
            api(0, "network error calling /sandbox-deploy [timeout]: operation timed out"),
            api(0, "network error calling /sandbox-deploy [body]: connection reset"),
            api(0, "network error calling /sandbox-deploy: broken pipe"),
            api(500, refused),
            VmError::Runtime(refused.into()),
        ] {
            assert!(!ambiguous.never_reached_the_daemon(), "{ambiguous}");
        }
    }

    #[test]
    fn routable_addr_rejects_garbage_guest_ip() {
        let i = info("sb-1", SandboxStatus::Running, Some("not-an-ip"));
        assert!(matches!(
            routable_addr(&i, 8080),
            Err(VmError::BadGuestIp { .. })
        ));
    }

    #[test]
    fn terminal_states_are_reaped_and_transient_ones_are_not() {
        assert!(!is_terminal(&SandboxStatus::Provisioning));
        assert!(!is_terminal(&SandboxStatus::Running));
        assert!(!is_terminal(&SandboxStatus::Unknown));
        assert!(is_terminal(&SandboxStatus::Stopped));
        assert!(is_terminal(&SandboxStatus::Failed));
        assert!(is_terminal(&SandboxStatus::Paused));
        assert!(is_terminal(&SandboxStatus::ColdStored));
    }

    #[test]
    fn replica_names_round_trip_through_owner_of() {
        let n = replica_name("demo", 42);
        assert_eq!(owner_of(&n), Some("demo"));
        // Deployment ids containing dashes survive.
        let n = replica_name("my-app-v2", 7);
        assert_eq!(owner_of(&n), Some("my-app-v2"));
    }

    #[test]
    fn replica_nonce_is_hex_to_stay_clear_of_subnet_derivation() {
        let n = replica_name("demo", 0xdead_beef);
        assert!(n.ends_with("0000deadbeef"), "got {n}");
    }

    #[test]
    fn owner_of_ignores_foreign_sandboxes() {
        assert_eq!(owner_of("some-other-vm"), None);
        assert_eq!(owner_of("applb"), None);
        assert_eq!(owner_of("applb-"), None);
        // No nonce segment => not one of ours.
        assert_eq!(owner_of("applb-demo"), None);
    }

    /// Anyone can name a cloud sandbox `applb-web-1`. Only a nonce app-lb
    /// itself mints makes a name ours, so such a VM is never claimed — and so
    /// never destroyed — by deployment `web`.
    #[test]
    fn only_a_minted_nonce_makes_a_name_ours() {
        for foreign in ["applb-web-1", "applb-web-01", "applb-web-deadbeef", "applb-web-old",
            "applb-web-0000000000AB", "applb-web-r1-0", "applb-web-r123", "applb-web-candidate"] {
            assert_eq!(owner_of(foreign), None, "{foreign}");
        }
        assert_eq!(owner_of(&replica_name("web", 0)), Some("web"));
        assert_eq!(owner_of(&replica_name("web", u64::MAX)), Some("web"));
        let digest = "a".repeat(64);
        assert_eq!(owner_of(&format!("applb-web-r{digest}{:08x}", 3)), Some("web"));
        assert_eq!(owner_of(&format!("applb-web-r{digest}{:016x}", 3)), Some("web"));
    }

    #[test]
    fn index_by_id_builds_a_lookup() {
        let idx = index_by_id(vec![
            info("sb-1", SandboxStatus::Running, Some("172.16.0.2")),
            info("sb-2", SandboxStatus::Stopped, None),
        ]);
        assert_eq!(idx.len(), 2);
        assert_eq!(idx["sb-1"].status, SandboxStatus::Running);
    }

    // -- guest mounts ------------------------------------------------------

    fn store_holding(digests: &[(&str, usize)]) -> (std::path::PathBuf, MountStore) {
        let root = std::env::temp_dir().join(format!(
            "app-lb-vm-mounts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        std::fs::create_dir_all(&root).unwrap();
        let store = MountStore::new(root.clone(), 0);
        for (digest, strip) in digests {
            std::fs::create_dir_all(store.tree_path(digest, *strip)).unwrap();
        }
        (root, store)
    }

    const D1: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const D2: &str = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";

    /// A VM whose data is not on the host is refused before the daemon is asked
    /// for anything. The alternative — creating it anyway — is a replica that
    /// passes its health check and then fails on the first request that reads
    /// the mount.
    #[test]
    fn a_mount_with_no_tree_refuses_the_create() {
        let (root, store) = store_holding(&[]);
        let manager = VmManager::new(None, None, store).unwrap();

        let never_pulled = manager
            .guest_mounts(&spec_with(vec![mount("/data", None)]))
            .unwrap_err();
        assert!(
            matches!(&never_pulled, VmError::MountNotPulled { path, digest }
                if path == "/data" && digest.is_none()),
            "{never_pulled}",
        );
        assert!(
            never_pulled.to_string().contains("mounts/pull"),
            "the error must say what fixes it: {never_pulled}",
        );

        // Pinned to bytes this host does not hold — a tree reclaimed by the
        // sweep, or a spec copied from another host.
        let elsewhere = manager
            .guest_mounts(&spec_with(vec![mount("/data", Some(D1))]))
            .unwrap_err();
        assert!(
            matches!(&elsewhere, VmError::MountNotPulled { digest, .. } if digest.is_some()),
            "{elsewhere}",
        );
        assert!(elsewhere.to_string().contains(D1));

        std::fs::remove_dir_all(&root).ok();
    }

    /// The daemon's `MountConfig` spelling, and the order it letters devices in.
    #[test]
    fn resolved_mounts_carry_the_daemons_field_names_in_spec_order() {
        let (root, store) = store_holding(&[(D1, 0), (D2, 0)]);
        let tree_one = store.tree_path(D1, 0);
        let tree_two = store.tree_path(D2, 0);
        let stripped = store.tree_path(D1, 2);
        let manager = VmManager::new(None, None, store).unwrap();

        let writable = MountSpec {
            read_only: false,
            ..mount("/scratch", Some(D2))
        };
        let mounts = manager
            .guest_mounts(&spec_with(vec![mount("/data", Some(D1)), writable]))
            .unwrap();

        assert_eq!(
            mounts,
            vec![
                ResolvedMount {
                    tree_id: D1.to_string(),
                    tree: tree_one.clone(),
                    mount: DaemonMount::from_tree(D1, "/data", true),
                },
                ResolvedMount {
                    tree_id: D2.to_string(),
                    tree: tree_two.clone(),
                    mount: DaemonMount::from_tree(D2, "/scratch", false),
                },
            ],
            "order is load-bearing: heyvmd letters /dev/vdb, /dev/vdc in this order",
        );
        // The daemon's id for a tree is its directory name — content-addressed
        // by the store, with the strip suffix when there is one.
        assert_eq!(tree_id_of(&stripped), format!("{D1}-s2"));

        std::fs::remove_dir_all(&root).ok();
    }

    /// A deployment with no mounts must produce exactly the body it always did,
    /// so the array is absent rather than empty.
    #[test]
    fn a_spec_with_no_mounts_sends_none() {
        let (root, store) = store_holding(&[]);
        let manager = VmManager::new(None, None, store).unwrap();
        assert!(manager.guest_mounts(&spec_with(vec![])).unwrap().is_empty());
        std::fs::remove_dir_all(&root).ok();
    }

    fn template() -> VmSpec {
        spec_with(vec![])
    }

    /// `vm.rootfs: shared` reaches heyvm as `rootfs_mode`; the default adds
    /// nothing, so a copy-mode body is what it always was.
    #[test]
    fn a_shared_rootfs_is_asked_for_and_the_default_says_nothing() {
        let plain = serde_json::to_value(create_request(
            &template(), "web-1".into(), vec![8080], None, vec![], &VmOwner::default(),
        ))
        .unwrap();
        assert!(plain.get("rootfs_mode").is_none(), "{plain}");
        let mut shared = template();
        shared.rootfs = crate::config::RootfsMode::Shared;
        let body = serde_json::to_value(create_request(
            &shared, "web-1".into(), vec![8080], None, vec![], &VmOwner::default(),
        ))
        .unwrap();
        assert_eq!(body["rootfs_mode"], "shared");
    }

    /// `DELETE /images/:name`, each answer heyvm can give, read the way the
    /// image inventory needs it — including a heyvm with no such route.
    #[tokio::test]
    async fn image_delete_answers_are_told_apart() {
        use axum::extract::Path as AxPath;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        let app = axum::Router::new().route(
            "/images/:name",
            axum::routing::delete(|AxPath(name): AxPath<String>| async move {
                match name.as_str() {
                    "gone" => StatusCode::NO_CONTENT.into_response(),
                    "busy" => (StatusCode::CONFLICT, axum::Json(json!({"error": "in use", "sandboxes": ["sb-1", "sb-2"]}))).into_response(),
                    "old" => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                    "boom" => (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": "disk"}))).into_response(),
                    _ => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let m = VmManager::new(Some(url), None, test_mounts()).unwrap();

        assert_eq!(m.delete_image("gone", true).await.unwrap(), ImageDelete::Deleted);
        assert_eq!(
            m.delete_image("busy", true).await.unwrap(),
            ImageDelete::InUse(vec!["sb-1".into(), "sb-2".into()])
        );
        assert_eq!(m.delete_image("old", true).await.unwrap(), ImageDelete::Unsupported);
        assert_eq!(m.delete_image("absent", false).await.unwrap(), ImageDelete::Missing);
        assert_eq!(
            m.delete_image("absent", true).await.unwrap(),
            ImageDelete::Unsupported,
            "a 404 for an image just seen in the catalog means the route is missing"
        );
        assert!(m.delete_image("boom", true).await.is_err());
        assert!(m.delete_image("../etc", true).await.is_err(), "never sent");
        assert!(m.delete_image("vmlinux.bin", true).await.is_err(), "kernels are never deleted");
    }

    /// The daemon's own field names, in a body the SDK types: the owner,
    /// the image source and the workspace archive ride only when the
    /// template has them, so a plain self-hosted body is what it always was.
    #[test]
    fn the_create_request_carries_the_image_source_and_the_archive() {
        let plain = serde_json::to_value(create_request(
            &template(), "web-1".into(), vec![8080], None, vec![], &VmOwner::default(),
        ))
        .unwrap();
        for absent in ["image_download_url", "image_size_bytes", "image_sha256", "s3_archive_key", "sandbox_path", "account_id", "user_id", "mounts"] {
            assert!(plain.get(absent).is_none(), "{absent} leaked into a plain body: {plain}");
        }
        assert_eq!(plain["name"], "web-1");
        assert_eq!(plain["driver"], "firecracker");
        assert_eq!(plain["open_ports"], json!([8080]));
        assert_eq!(plain["ttl_seconds"], template().ttl_seconds);

        let mut full = template();
        full.image_download_url = Some("https://cloud.example/public-images/img-1".into());
        full.image_size_bytes = Some(1024);
        full.image_sha256 = Some("abc".into());
        full.workspace_archive = Some(crate::config::WorkspaceArchive {
            archive_id: Some("ar-1".into()),
            s3_key: Some("users/u1/archives/ar-1.tar.gz".into()),
            size_bytes: Some(10),
        });
        let body = serde_json::to_value(create_request(
            &full, "web-1".into(), vec![], None, vec![], &VmOwner::default(),
        ))
        .unwrap();
        assert_eq!(body["image_download_url"], "https://cloud.example/public-images/img-1");
        assert_eq!(body["image_size_bytes"], 1024);
        assert_eq!(body["image_sha256"], "abc");
        assert_eq!(body["s3_archive_key"], "users/u1/archives/ar-1.tar.gz");
        assert_eq!(body["sandbox_path"], "/workspace");

        // An archive whose key was never resolved is not guessed at.
        let mut unresolved = template();
        unresolved.workspace_archive = Some(crate::config::WorkspaceArchive {
            archive_id: Some("ar-2".into()),
            s3_key: None,
            size_bytes: None,
        });
        let body = serde_json::to_value(create_request(
            &unresolved, "web-1".into(), vec![], None, vec![], &VmOwner::default(),
        ))
        .unwrap();
        assert!(body.get("s3_archive_key").is_none());
        assert!(body.get("sandbox_path").is_none());
    }

    #[test]
    fn the_create_request_carries_the_owner_and_the_mounts_only_when_there_are_any() {
        let owner = VmOwner {
            account_id: Some("acc-1".into()),
            user_id: Some("u-1".into()),
            namespace: Some("team-a".into()),
        };
        let owned = serde_json::to_value(create_request(
            &template(), "applb-demo-01".into(), vec![], None,
            vec![DaemonMount::from_tree("abc", "/data", true)], &owner,
        ))
        .unwrap();
        assert_eq!(owned["account_id"], "acc-1");
        assert_eq!(owned["user_id"], "u-1");
        assert_eq!(owned["namespace"], "team-a");
        assert_eq!(owned["mounts"], json!([{"tree_id": "abc", "sandbox_path": "/data", "read_only": true}]));

        // An account with no user — the spec was stamped by hand — is fine.
        let half = VmOwner {
            account_id: Some("acc-1".into()),
            user_id: None,
            namespace: None,
        };
        let body = serde_json::to_value(create_request(&template(), "x".into(), vec![], None, vec![], &half)).unwrap();
        assert_eq!(body["account_id"], "acc-1");
        assert!(body.get("user_id").is_none());

        // ...and the owner rides straight off a spec.
        let mut spec: DeploymentSpec = serde_json::from_value(json!({
            "id": "web", "routes": [], "upstreams": ["127.0.0.1:1"],
        }))
        .unwrap();
        assert_eq!(VmOwner::of(&spec).namespace.as_deref(), Some("default"));
        assert_eq!(VmOwner::of(&spec).account_id, None);
        spec.account_id = Some("acc-2".into());
        assert_eq!(VmOwner::of(&spec).account_id.as_deref(), Some("acc-2"));
    }

    /// A directory streams as a tarball the daemon can unpack, symlinks and
    /// all — this is what carries a workspace or a mount tree to a daemon
    /// that does not share this host's filesystem.
    #[tokio::test]
    async fn a_directory_streams_as_a_tarball() {
        use futures::StreamExt;
        let (root, _store) = store_holding(&[]);
        let dir = root.join("tree");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/file.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink("sub/file.txt", dir.join("link")).unwrap();

        let mut stream = tar_gz_stream(dir.clone());
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(std::io::Cursor::new(bytes)));
        let mut seen = std::collections::BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            seen.insert(path.trim_start_matches("./").to_string(), entry.header().entry_type());
        }
        assert_eq!(seen.get("sub/file.txt"), Some(&tar::EntryType::Regular), "{seen:?}");
        assert_eq!(seen.get("link"), Some(&tar::EntryType::Symlink), "{seen:?}");
        std::fs::remove_dir_all(&root).ok();
    }

}
