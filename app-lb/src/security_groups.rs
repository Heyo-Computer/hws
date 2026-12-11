//! Security groups: per-namespace IP allow lists for deployments.
//!
//! The guard (`guard.rs`) is a deny list the operator keeps for the whole
//! fleet: everyone is let in except what a rule names. A security group turns
//! that around for the deployments it covers: only the addresses it lists are
//! let in, and everyone else gets a 403 before the auth gate, the backend or
//! the autoscaler sees the request.
//!
//! A group belongs to one namespace and covers deployments of that namespace
//! only — by id, or every one with `*`. A deployment covered by several groups
//! admits the union of their addresses, the way an instance in several cloud
//! security groups does. A deployment no group covers is unchanged.
//!
//! A group can run in `monitor` mode first: nothing is refused, and each
//! request it *would* have refused is counted and reported to the security
//! monitor, so the list can be checked against real traffic before it bites.
//!
//! Groups are fleet state (the `security-groups` document): every host
//! enforces the same lists, and a change on one is enforced everywhere at the
//! next fleet reload.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::fleet_store::{Document, Expect, FileDocument, FileOptions};
use crate::guard::IpPrefix;

pub const MAX_GROUPS_PER_NAMESPACE: usize = 32;
pub const MAX_CIDRS: usize = 256;
pub const MAX_DEPLOYMENTS: usize = 100;
const MAX_DESCRIPTION: usize = 512;

/// Whether a group refuses what it does not list, or only reports it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Enforce,
    Monitor,
}

/// A group as a client writes it: `PUT /namespaces/:ns/security-groups/:name`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    #[serde(default)]
    pub description: Option<String>,
    /// Addresses (`203.0.113.9`) and CIDR blocks (`203.0.113.0/24`,
    /// `2001:db8::/32`).
    pub cidrs: Vec<String>,
    /// Deployment ids in the namespace, or `*` for all of them.
    pub deployments: Vec<String>,
    #[serde(default)]
    pub mode: Mode,
}

/// A stored group.
#[derive(Debug, Serialize, Deserialize)]
pub struct Group {
    pub namespace: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Normalized: `203.0.113.9`, `203.0.113.0/24`.
    pub cidrs: Vec<String>,
    pub deployments: Vec<String>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip)]
    prefixes: Vec<IpPrefix>,
    /// Requests refused (or, in monitor mode, that would have been) on this
    /// host since it started. Not persisted: history, not configuration.
    #[serde(skip)]
    denied: AtomicU64,
    #[serde(skip)]
    last_denied: AtomicU64,
}

/// A group with this host's counters, for the API.
#[derive(Debug, Clone, Serialize)]
pub struct GroupView {
    pub namespace: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub cidrs: Vec<String>,
    pub deployments: Vec<String>,
    pub mode: Mode,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Refused (or would-have-refused) requests seen by this host.
    pub denied: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_denied: Option<u64>,
}

impl Group {
    fn covers(&self, deployment: &str) -> bool {
        self.deployments.iter().any(|d| d == "*" || d == deployment)
    }

    fn admits(&self, ip: IpAddr) -> bool {
        self.prefixes.iter().any(|p| p.contains(ip))
    }

    pub fn view(&self) -> GroupView {
        let last = self.last_denied.load(Ordering::Relaxed);
        GroupView {
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            cidrs: self.cidrs.clone(),
            deployments: self.deployments.clone(),
            mode: self.mode,
            created_at: self.created_at,
            updated_at: self.updated_at,
            updated_by: self.updated_by.clone(),
            denied: self.denied.load(Ordering::Relaxed),
            last_denied: (last > 0).then_some(last),
        }
    }

    fn count(&self, now: u64) {
        self.denied.fetch_add(1, Ordering::Relaxed);
        self.last_denied.store(now, Ordering::Relaxed);
    }
}

/// What the groups say about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No group covers the deployment, or one admits the client.
    Pass,
    /// Refuse: groups in enforce mode cover the deployment and none lists the
    /// client. Names the first covering group, for the log and the alert.
    Deny { group: String },
    /// Let through, but a monitor-mode group would have refused it.
    Monitor { group: String },
}

#[derive(Debug)]
pub enum GroupError {
    Invalid(String),
    Full(String),
    Io(String),
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) => f.write_str(m),
            Self::Full(ns) => write!(
                f,
                "namespace \"{ns}\" already has {MAX_GROUPS_PER_NAMESPACE} security groups"
            ),
            Self::Io(e) => write!(f, "could not save the security groups: {e}"),
        }
    }
}

/// Group names: what a path segment and a log line can carry unescaped.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

fn is_valid_deployment_ref(d: &str) -> bool {
    d == "*"
        || (!d.is_empty()
            && d.len() <= 128
            && d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
}

impl GroupSpec {
    /// Validate and normalize into a stored group.
    pub fn build(
        self,
        namespace: &str,
        name: &str,
        created_at: u64,
        now: u64,
        by: Option<String>,
    ) -> Result<Group, GroupError> {
        let bad = |m: String| Err(GroupError::Invalid(m));
        if !is_valid_name(name) {
            return bad(format!(
                "{name:?} is not a valid security group name: 1–63 of a–z, 0–9 and -, not starting with -"
            ));
        }
        if self
            .description
            .as_ref()
            .is_some_and(|d| d.len() > MAX_DESCRIPTION)
        {
            return bad(format!(
                "description is longer than {MAX_DESCRIPTION} bytes"
            ));
        }
        if self.cidrs.is_empty() {
            // An empty allow list refuses everyone, which is what maintenance
            // mode is for; as a typo it is an outage.
            return bad(
                "cidrs is empty, which would refuse every client; to fence a deployment use \
                 maintenance mode instead"
                    .into(),
            );
        }
        if self.cidrs.len() > MAX_CIDRS {
            return bad(format!(
                "a security group holds at most {MAX_CIDRS} addresses or blocks"
            ));
        }
        if self.deployments.is_empty() {
            return bad(
                "deployments is empty: name deployment ids, or * for all of the namespace's".into(),
            );
        }
        if self.deployments.len() > MAX_DEPLOYMENTS {
            return bad(format!(
                "a security group covers at most {MAX_DEPLOYMENTS} deployments"
            ));
        }
        let mut prefixes = Vec::with_capacity(self.cidrs.len());
        let mut cidrs = Vec::with_capacity(self.cidrs.len());
        for c in &self.cidrs {
            let Some(p) = IpPrefix::parse(c) else {
                return bad(format!("{c:?} is not an IP address or CIDR block"));
            };
            let s = p.to_string();
            if !cidrs.contains(&s) {
                cidrs.push(s);
                prefixes.push(p);
            }
        }
        let mut deployments: Vec<String> = Vec::with_capacity(self.deployments.len());
        for d in self.deployments {
            let d = d.trim().to_string();
            if !is_valid_deployment_ref(&d) {
                return bad(format!("{d:?} is not a deployment id or *"));
            }
            if !deployments.contains(&d) {
                deployments.push(d);
            }
        }
        Ok(Group {
            namespace: namespace.to_string(),
            name: name.to_string(),
            description: self.description.filter(|d| !d.trim().is_empty()),
            cidrs,
            deployments,
            mode: self.mode,
            created_at,
            updated_at: now,
            updated_by: by,
            prefixes,
            denied: AtomicU64::new(0),
            last_denied: AtomicU64::new(0),
        })
    }
}

type Index = HashMap<String, Vec<Arc<Group>>>;

#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    version: u32,
    groups: Vec<Group>,
}

/// Every namespace's groups, and the document they survive restarts in.
pub struct SecurityGroups {
    index: ArcSwap<Index>,
    write: Mutex<()>,
    path: PathBuf,
    file: Arc<dyn Document>,
}

impl std::fmt::Debug for SecurityGroups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityGroups")
            .field("path", &self.path)
            .finish()
    }
}

impl SecurityGroups {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let file = Arc::new(FileDocument::new(&path, FileOptions::PLAIN));
        Self::with_document(path, file)
    }

    /// The same store over another backend. `path` is only reported.
    pub fn with_document(path: impl Into<PathBuf>, file: Arc<dyn Document>) -> Self {
        Self {
            index: ArcSwap::from_pointee(HashMap::new()),
            write: Mutex::new(()),
            path: path.into(),
            file,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The hot path: one map lookup and a scan of the namespace's groups,
    /// most namespaces having none.
    pub fn check(
        &self,
        namespace: &str,
        deployment: &str,
        client: Option<IpAddr>,
        now: u64,
    ) -> Verdict {
        let index = self.index.load();
        let Some(groups) = index.get(namespace) else {
            return Verdict::Pass;
        };
        let mut enforce: Option<&Arc<Group>> = None;
        let mut monitor: Option<&Arc<Group>> = None;
        let (mut admitted, mut monitored_admit) = (false, false);
        for g in groups.iter().filter(|g| g.covers(deployment)) {
            let ok = client.is_some_and(|ip| g.admits(ip));
            match g.mode {
                Mode::Enforce => {
                    enforce.get_or_insert(g);
                    admitted |= ok;
                }
                Mode::Monitor => {
                    monitor.get_or_insert(g);
                    monitored_admit |= ok;
                }
            }
        }
        if let Some(g) = enforce {
            if admitted {
                return Verdict::Pass;
            }
            // Without a client address there is nothing to admit: closed.
            g.count(now);
            return Verdict::Deny {
                group: g.name.clone(),
            };
        }
        match monitor {
            Some(g) if !monitored_admit => {
                g.count(now);
                Verdict::Monitor {
                    group: g.name.clone(),
                }
            }
            _ => Verdict::Pass,
        }
    }

    pub fn list(&self, namespace: &str) -> Vec<GroupView> {
        self.index
            .load()
            .get(namespace)
            .map(|gs| gs.iter().map(|g| g.view()).collect())
            .unwrap_or_default()
    }

    /// Every group, for the operator.
    pub fn all(&self) -> Vec<GroupView> {
        let index = self.index.load();
        let mut out: Vec<GroupView> = index.values().flatten().map(|g| g.view()).collect();
        out.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        out
    }

    pub fn get(&self, namespace: &str, name: &str) -> Option<GroupView> {
        self.index
            .load()
            .get(namespace)?
            .iter()
            .find(|g| g.name == name)
            .map(|g| g.view())
    }

    /// Create or replace. Returns the group and whether it was created.
    pub fn put(
        &self,
        namespace: &str,
        name: &str,
        spec: GroupSpec,
        by: Option<String>,
        now: u64,
    ) -> Result<(GroupView, bool), GroupError> {
        let _held = self.write.lock().unwrap();
        let current = self.index.load_full();
        let existing = current
            .get(namespace)
            .and_then(|gs| gs.iter().find(|g| g.name == name));
        let created_at = existing.map_or(now, |g| g.created_at);
        let group = spec.build(namespace, name, created_at, now, by)?;
        if let Some(old) = existing {
            // Counters follow the group across an edit.
            group
                .denied
                .store(old.denied.load(Ordering::Relaxed), Ordering::Relaxed);
            group
                .last_denied
                .store(old.last_denied.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        let created = existing.is_none();
        let mut next = (*current).clone();
        let list = next.entry(namespace.to_string()).or_default();
        if created && list.len() >= MAX_GROUPS_PER_NAMESPACE {
            return Err(GroupError::Full(namespace.into()));
        }
        let group = Arc::new(group);
        match list.iter().position(|g| g.name == name) {
            Some(i) => list[i] = group.clone(),
            None => {
                list.push(group.clone());
                list.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
        self.write_out(&next)?;
        self.index.store(Arc::new(next));
        Ok((group.view(), created))
    }

    /// Returns whether anything was removed.
    pub fn remove(&self, namespace: &str, name: &str) -> Result<bool, GroupError> {
        let _held = self.write.lock().unwrap();
        let current = self.index.load_full();
        let mut next = (*current).clone();
        let Some(list) = next.get_mut(namespace) else {
            return Ok(false);
        };
        let before = list.len();
        list.retain(|g| g.name != name);
        if list.len() == before {
            return Ok(false);
        }
        if list.is_empty() {
            next.remove(namespace);
        }
        self.write_out(&next)?;
        self.index.store(Arc::new(next));
        Ok(true)
    }

    /// Drop a namespace's groups with the namespace.
    pub fn remove_namespace(&self, namespace: &str) -> Result<usize, GroupError> {
        let _held = self.write.lock().unwrap();
        let current = self.index.load_full();
        let mut next = (*current).clone();
        let n = next.remove(namespace).map_or(0, |l| l.len());
        if n > 0 {
            self.write_out(&next)?;
            self.index.store(Arc::new(next));
        }
        Ok(n)
    }

    fn write_out(&self, index: &Index) -> Result<(), GroupError> {
        let mut groups: Vec<&Group> = index.values().flatten().map(|g| g.as_ref()).collect();
        groups.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
        #[derive(Serialize)]
        struct Out<'a> {
            version: u32,
            groups: Vec<&'a Group>,
        }
        let json = serde_json::to_vec_pretty(&Out { version: 1, groups })
            .map_err(|e| GroupError::Io(e.to_string()))?;
        self.file
            .write(&json, Expect::Any)
            .map_err(|e| GroupError::Io(e.to_string()))?;
        Ok(())
    }

    /// Load (or reload) from the document. Every group is rebuilt through
    /// [`GroupSpec::build`], so a hand-edited file meets the API's rules; one
    /// that does not is skipped and reported, not fatal. Counters survive a
    /// reload of an unchanged group.
    pub fn load(&self) -> Result<(usize, usize), String> {
        let bytes = match self.file.read().map_err(|e| e.to_string())? {
            Some((b, _)) => b,
            None => {
                self.index.store(Arc::new(HashMap::new()));
                return Ok((0, 0));
            }
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            self.index.store(Arc::new(HashMap::new()));
            return Ok((0, 0));
        }
        let stored: Stored = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let _held = self.write.lock().unwrap();
        let old = self.index.load_full();
        let mut next: Index = HashMap::new();
        let (mut loaded, mut skipped) = (0, 0);
        for g in stored.groups {
            let (ns, name) = (g.namespace.clone(), g.name.clone());
            let spec = GroupSpec {
                description: g.description,
                cidrs: g.cidrs,
                deployments: g.deployments,
                mode: g.mode,
            };
            match spec.build(&ns, &name, g.created_at, g.updated_at, g.updated_by) {
                Ok(group) => {
                    let list = next.entry(ns.clone()).or_default();
                    if list.len() >= MAX_GROUPS_PER_NAMESPACE || list.iter().any(|x| x.name == name)
                    {
                        skipped += 1;
                        continue;
                    }
                    if let Some(prev) = old.get(&ns).and_then(|l| l.iter().find(|x| x.name == name))
                    {
                        group
                            .denied
                            .store(prev.denied.load(Ordering::Relaxed), Ordering::Relaxed);
                        group
                            .last_denied
                            .store(prev.last_denied.load(Ordering::Relaxed), Ordering::Relaxed);
                    }
                    list.push(Arc::new(group));
                    loaded += 1;
                }
                Err(e) => {
                    tracing::warn!(namespace = %ns, group = %name, error = %e, "skipping an invalid security group");
                    skipped += 1;
                }
            }
        }
        for list in next.values_mut() {
            list.sort_by(|a, b| a.name.cmp(&b.name));
        }
        self.index.store(Arc::new(next));
        Ok((loaded, skipped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(cidrs: &[&str], deployments: &[&str], mode: Mode) -> GroupSpec {
        GroupSpec {
            description: None,
            cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
            deployments: deployments.iter().map(|s| s.to_string()).collect(),
            mode,
        }
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn uncovered_deployments_and_namespaces_pass() {
        let dir = tempfile::tempdir().unwrap();
        let sg = SecurityGroups::new(dir.path().join("sg.json"));
        assert_eq!(sg.check("sam", "web", ip("198.51.100.1"), 1), Verdict::Pass);
        sg.put(
            "sam",
            "office",
            spec(&["203.0.113.0/24"], &["api"], Mode::Enforce),
            None,
            1,
        )
        .unwrap();
        assert_eq!(sg.check("sam", "web", ip("198.51.100.1"), 1), Verdict::Pass);
        // Another namespace's deployment of the same id is not covered.
        assert_eq!(sg.check("bob", "api", ip("198.51.100.1"), 1), Verdict::Pass);
    }

    #[test]
    fn enforce_admits_the_union_and_refuses_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let sg = SecurityGroups::new(dir.path().join("sg.json"));
        sg.put(
            "sam",
            "office",
            spec(&["203.0.113.0/24"], &["api"], Mode::Enforce),
            None,
            1,
        )
        .unwrap();
        sg.put(
            "sam",
            "vpn",
            spec(&["2001:db8::/32", "192.0.2.7"], &["*"], Mode::Enforce),
            None,
            1,
        )
        .unwrap();
        assert_eq!(sg.check("sam", "api", ip("203.0.113.9"), 1), Verdict::Pass);
        assert_eq!(sg.check("sam", "api", ip("192.0.2.7"), 1), Verdict::Pass);
        assert_eq!(sg.check("sam", "api", ip("2001:db8::1"), 1), Verdict::Pass);
        // A dual-stack listener's mapped v4 address.
        assert_eq!(
            sg.check("sam", "api", ip("::ffff:203.0.113.9"), 1),
            Verdict::Pass
        );
        assert_eq!(
            sg.check("sam", "api", ip("198.51.100.1"), 5),
            Verdict::Deny {
                group: "office".into()
            }
        );
        // `web` is covered only by `vpn`, through `*`.
        assert_eq!(
            sg.check("sam", "web", ip("203.0.113.9"), 1),
            Verdict::Deny {
                group: "vpn".into()
            }
        );
        // No address, no admission.
        assert_eq!(
            sg.check("sam", "web", None, 1),
            Verdict::Deny {
                group: "vpn".into()
            }
        );
        let office = sg.get("sam", "office").unwrap();
        assert_eq!((office.denied, office.last_denied), (1, Some(5)));
    }

    #[test]
    fn monitor_reports_but_never_refuses_and_never_grants() {
        let dir = tempfile::tempdir().unwrap();
        let sg = SecurityGroups::new(dir.path().join("sg.json"));
        sg.put(
            "sam",
            "trial",
            spec(&["203.0.113.0/24"], &["api"], Mode::Monitor),
            None,
            1,
        )
        .unwrap();
        assert_eq!(sg.check("sam", "api", ip("203.0.113.1"), 1), Verdict::Pass);
        assert_eq!(
            sg.check("sam", "api", ip("198.51.100.1"), 1),
            Verdict::Monitor {
                group: "trial".into()
            }
        );
        // A monitor group listing the client does not admit it past an
        // enforcing one.
        sg.put(
            "sam",
            "strict",
            spec(&["192.0.2.0/24"], &["api"], Mode::Enforce),
            None,
            1,
        )
        .unwrap();
        assert_eq!(
            sg.check("sam", "api", ip("203.0.113.1"), 1),
            Verdict::Deny {
                group: "strict".into()
            }
        );
    }

    #[test]
    fn validation_and_normalization() {
        let dir = tempfile::tempdir().unwrap();
        let sg = SecurityGroups::new(dir.path().join("sg.json"));
        for (name, s) in [
            ("Bad", spec(&["1.2.3.4"], &["*"], Mode::Enforce)),
            ("ok", spec(&[], &["*"], Mode::Enforce)),
            ("ok", spec(&["1.2.3.4"], &[], Mode::Enforce)),
            ("ok", spec(&["not-an-ip"], &["*"], Mode::Enforce)),
            ("ok", spec(&["1.2.3.4/33"], &["*"], Mode::Enforce)),
            ("ok", spec(&["1.2.3.4"], &["a b"], Mode::Enforce)),
        ] {
            assert!(matches!(
                sg.put("sam", name, s, None, 1),
                Err(GroupError::Invalid(_))
            ));
        }
        let (g, created) = sg
            .put(
                "sam",
                "ok",
                spec(
                    &[" 10.0.0.0/8 ", "10.0.0.0/8", "192.0.2.1/32"],
                    &["api", "api"],
                    Mode::Enforce,
                ),
                None,
                1,
            )
            .unwrap();
        assert!(created);
        assert_eq!(g.cidrs, vec!["10.0.0.0/8", "192.0.2.1"]);
        assert_eq!(g.deployments, vec!["api"]);
        let (g, created) = sg
            .put(
                "sam",
                "ok",
                spec(&["10.0.0.0/8"], &["api"], Mode::Monitor),
                Some("user:1".into()),
                9,
            )
            .unwrap();
        assert!(!created);
        assert_eq!((g.created_at, g.updated_at, g.mode), (1, 9, Mode::Monitor));
    }

    #[test]
    fn survives_a_restart_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sg.json");
        let sg = SecurityGroups::new(&path);
        sg.put(
            "sam",
            "office",
            spec(&["203.0.113.0/24"], &["api"], Mode::Enforce),
            None,
            1,
        )
        .unwrap();
        sg.put(
            "bob",
            "vpn",
            spec(&["192.0.2.0/24"], &["*"], Mode::Monitor),
            None,
            1,
        )
        .unwrap();
        let again = SecurityGroups::new(&path);
        assert_eq!(again.load().unwrap(), (2, 0));
        assert_eq!(
            again.check("sam", "api", ip("198.51.100.1"), 1),
            Verdict::Deny {
                group: "office".into()
            }
        );
        assert_eq!(again.all().len(), 2);
        assert!(again.remove("sam", "office").unwrap());
        assert!(!again.remove("sam", "office").unwrap());
        assert_eq!(again.remove_namespace("bob").unwrap(), 1);
        let third = SecurityGroups::new(&path);
        assert_eq!(third.load().unwrap(), (0, 0));
    }

    #[test]
    fn a_namespace_holds_a_bounded_number_of_groups() {
        let dir = tempfile::tempdir().unwrap();
        let sg = SecurityGroups::new(dir.path().join("sg.json"));
        for i in 0..MAX_GROUPS_PER_NAMESPACE {
            sg.put(
                "sam",
                &format!("g{i}"),
                spec(&["192.0.2.1"], &["*"], Mode::Enforce),
                None,
                1,
            )
            .unwrap();
        }
        assert!(matches!(
            sg.put(
                "sam",
                "one-more",
                spec(&["192.0.2.1"], &["*"], Mode::Enforce),
                None,
                1
            ),
            Err(GroupError::Full(_))
        ));
        // Replacing an existing one is not growth.
        sg.put(
            "sam",
            "g0",
            spec(&["192.0.2.2"], &["*"], Mode::Enforce),
            None,
            2,
        )
        .unwrap();
    }
}
