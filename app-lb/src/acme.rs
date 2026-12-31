//! Automatic Let's Encrypt certificates for deployment hostnames.
//!
//! Runs as a pingora `BackgroundService` shaped like the
//! [`Autoscaler`](crate::autoscale::Autoscaler): a slow ticker for renewal
//! sweeps, plus a [`Notify`] the admin API nudges when a deployment is
//! registered, so a new hostname gets its certificate in seconds rather than at
//! the next tick.
//!
//! Validation is HTTP-01, answered by the proxy itself out of
//! [`ChallengeTable`] — see `proxy::request_filter`. That means **the plaintext
//! proxy listener must be reachable on port 80**, which is where Let's Encrypt
//! sends the validation request; there is no way to point it elsewhere.
//!
//! Two kinds of certificate are issued, over two different challenges:
//!
//! - **Per exact `host` route rule**, over HTTP-01. The default, and right for a
//!   handful of named services.
//! - **Per configured domain in `APP_LB_ACME_WILDCARD`**, over DNS-01, covering
//!   `<domain>` and `*.<domain>`. Required for anything at fleet scale: Let's
//!   Encrypt allows 50 certificates per registered domain per week, so a
//!   thousand sandbox hostnames cannot each have their own. Publishing the
//!   challenge record is [`crate::dns`]'s job.
//!
//! Hosts a configured wildcard covers are **excluded** from per-host issuance —
//! that exclusion is the whole point, and without it the first sweep of a large
//! fleet would exhaust the account's weekly quota.
//!
//! A `host_suffix` rule still gets no certificate of its own; it names a subtree,
//! and the certificate for a subtree is the wildcard. One that no configured
//! wildcard covers is warned about once and served the static fallback.
//!
//! **In a fleet** a name's DNS may send the CA to any member, so challenge
//! responses are fleet state ([`SharedChallenges`]): every host answers every
//! outstanding challenge. Before a challenge is marked ready, the issuing host
//! fetches it from each fleet member the name resolves to, and gives up on the
//! order — before spending any of the CA's validation budget — if one cannot
//! answer.

use crate::deployment::now_secs;
use crate::fleet_store::{Collection, Document, Expect, FileDocument, FileOptions};
use crate::registry::Registry;
use crate::tls::CertStore;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// How often to sweep for certificates approaching expiry. Renewal starts 30
/// days out (`tls::RENEW_BEFORE_DAYS`), so twice a day leaves an enormous margin
/// while keeping the CA traffic negligible.
const TICK: Duration = Duration::from_secs(12 * 60 * 60);

/// How often a wildcard-configured fleet host checks whether it has just taken
/// the fleet wildcard lease. A lease lasts `fleet_sync::LEASE_TTL`, so this
/// notices a takeover within about one lease term.
const WILDCARD_LEASE_CHECK: Duration = Duration::from_secs(15);

/// First retry delay after a failed issuance, doubling up to [`BACKOFF_MAX`].
/// Let's Encrypt's failed-validation limit is low enough that a tight retry loop
/// gets the account throttled for an hour, which would block *every* hostname —
/// so backoff here protects the deployments that are working, not just this one.
const BACKOFF_START: Duration = Duration::from_secs(60);
const BACKOFF_MAX: Duration = Duration::from_secs(6 * 60 * 60);

/// How long to wait for the CA to validate a challenge and issue. The library
/// default (30s) is tight for HTTP-01 under load.
const POLL: RetryPolicy = RetryPolicy::new().timeout(Duration::from_secs(120));

/// Live HTTP-01 challenge responses, keyed by token.
///
/// Written by the ACME manager, read by the proxy on every request that hits
/// `/.well-known/acme-challenge/`. `ArcSwap` for the same reason the registry
/// uses one: reads are on the request path, writes happen a few times a year.
#[derive(Default)]
pub struct ChallengeTable {
    own: ArcSwap<HashMap<String, String>>,
    /// The fleet's outstanding challenges, as of the last reload.
    shared: ArcSwap<HashMap<String, String>>,
}

impl ChallengeTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// The key authorization to serve for `token`, if one is outstanding.
    pub fn get(&self, token: &str) -> Option<String> {
        if let Some(answer) = self.own.load().get(token) {
            return Some(answer.clone());
        }
        self.shared.load().get(token).cloned()
    }

    /// Replace the fleet's challenges with `shared`.
    pub fn set_shared(&self, shared: HashMap<String, String>) {
        self.shared.store(Arc::new(shared));
    }

    pub(crate) fn publish(&self, token: String, key_authorization: String) {
        self.own.rcu(|current| {
            let mut next = HashMap::clone(current);
            next.insert(token.clone(), key_authorization.clone());
            next
        });
    }

    /// Retract tokens once the order is done. Left in place they would be a
    /// small, permanent, publicly-readable leak of past challenge responses.
    fn retract(&self, tokens: &[String]) {
        if tokens.is_empty() {
            return;
        }
        self.own.rcu(|current| {
            let mut next = HashMap::clone(current);
            for token in tokens {
                next.remove(token);
            }
            next
        });
    }
}

/// How long a fleet member has to start answering a new challenge. The feed
/// carries it in about a second.
const PEER_ANSWER_WAIT: Duration = Duration::from_secs(20);

/// A challenge record in the fleet store, keyed by token.
#[derive(Serialize, Deserialize)]
struct SharedChallenge {
    /// The host whose order it belongs to.
    issuer: String,
    key_authorization: String,
}

/// The fleet's outstanding HTTP-01 challenges: written by the issuing host,
/// loaded into every host's [`ChallengeTable`] by the feed.
pub struct SharedChallenges {
    records: Arc<dyn Collection>,
    fleet: Arc<crate::fleet_sync::Fleet>,
    host: String,
}

impl SharedChallenges {
    pub fn new(
        records: Arc<dyn Collection>,
        fleet: Arc<crate::fleet_sync::Fleet>,
        host: &str,
    ) -> Self {
        Self {
            records,
            fleet,
            host: host.to_string(),
        }
    }

    /// Every outstanding challenge, token → key authorization.
    pub fn load(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for entry in self.records.list().unwrap_or_default() {
            match entry
                .body
                .ok()
                .and_then(|b| serde_json::from_slice::<SharedChallenge>(&b).ok())
            {
                Some(c) => {
                    out.insert(entry.key, c.key_authorization);
                }
                None => {
                    tracing::warn!(location = %entry.location, "unreadable fleet ACME challenge")
                }
            }
        }
        out
    }

    pub(crate) fn publish(&self, token: &str, key_authorization: &str) -> Result<(), AcmeError> {
        let body = serde_json::to_vec(&SharedChallenge {
            issuer: self.host.clone(),
            key_authorization: key_authorization.to_string(),
        })
        .map_err(std::io::Error::other)?;
        self.records
            .put(token, &body, Expect::Any)
            .map_err(|e| AcmeError::Fleet(format!("could not share the challenge: {e}")))?;
        Ok(())
    }

    pub(crate) fn retract(&self, tokens: &[String]) {
        for token in tokens {
            if let Err(e) = self.records.delete(token, Expect::Any) {
                tracing::warn!(%token, error = %e, "could not retract a fleet ACME challenge; this host retracts it at its next start");
            }
        }
    }

    /// Retract what an earlier process of this host left behind: no order of
    /// its survives a restart.
    pub(crate) fn sweep_own(&self) {
        let own: Vec<String> = self
            .records
            .list()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| {
                e.body
                    .as_ref()
                    .ok()
                    .and_then(|b| serde_json::from_slice::<SharedChallenge>(b).ok())
                    .is_some_and(|c| c.issuer == self.host)
            })
            .map(|e| e.key)
            .collect();
        if !own.is_empty() {
            tracing::info!(
                count = own.len(),
                "retracting fleet ACME challenges left by an earlier start"
            );
            self.retract(&own);
        }
    }

    /// Wait until every other fleet member that `domain` resolves to answers
    /// `token` with `key_authorization`. Members outside the name's DNS are
    /// never asked: the CA will not ask them either.
    ///
    /// A `spread` deployment's name (`every_member`) asks every live member.
    /// Its DNS names the fleet, often as weighted records, of which one
    /// lookup sees a single host — the CA's several vantage points see more.
    async fn answerable(
        &self,
        domain: &str,
        token: &str,
        key_authorization: &str,
        every_member: bool,
    ) -> Result<(), AcmeError> {
        let resolved: Option<HashSet<std::net::IpAddr>> = if every_member {
            None
        } else {
            match tokio::net::lookup_host((domain, 80)).await {
                Ok(addrs) => Some(addrs.map(|a| a.ip()).collect()),
                Err(e) => {
                    tracing::debug!(%domain, error = %e, "name does not resolve; checking no fleet members");
                    return Ok(());
                }
            }
        };
        for member in self.fleet.live_members() {
            if member.host == self.host {
                continue;
            }
            let Some(address) = member.address.as_deref() else {
                continue;
            };
            let Some(ip) = tokio::net::lookup_host((address, 80))
                .await
                .ok()
                .and_then(|mut a| a.next())
            else {
                continue;
            };
            if resolved.as_ref().is_some_and(|r| !r.contains(&ip.ip())) {
                continue;
            }
            peer_answers(domain, ip, token, key_authorization, PEER_ANSWER_WAIT)
                .await
                .map_err(|e| AcmeError::Fleet(format!("fleet host {} ({ip}) {e}", member.host)))?;
            tracing::debug!(%domain, peer = %member.host, "fleet member answers the challenge");
        }
        Ok(())
    }
}

/// Fetch `token` from `ip:80` as the CA would, until it answers
/// `key_authorization` or `wait` runs out.
async fn peer_answers(
    domain: &str,
    ip: std::net::SocketAddr,
    token: &str,
    key_authorization: &str,
    wait: Duration,
) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .resolve(domain, ip)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let url = format!("http://{domain}/.well-known/acme-challenge/{token}");
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let last = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => match r.text().await {
                Ok(body) if body == key_authorization => return Ok(()),
                Ok(_) => "answered with the wrong key authorization".to_string(),
                Err(e) => e.to_string(),
            },
            Ok(r) => format!("answered {}", r.status()),
            Err(e) => e.to_string(),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "did not answer the challenge within {}s: {last}",
                wait.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[derive(Debug)]
pub enum AcmeError {
    Acme(instant_acme::Error),
    Cert(crate::tls::CertError),
    Io(std::io::Error),
    /// The CA offered no HTTP-01 challenge for an authorization.
    NoHttp01,
    /// The CA offered no DNS-01 challenge for a wildcard authorization.
    NoDns01,
    /// A wildcard was asked for with no DNS provider configured.
    NoDnsProvider,
    /// Publishing or checking the challenge record failed.
    Dns(crate::dns::DnsError),
    /// The order finished in a state other than valid, with the CA's reason
    /// for each challenge that failed.
    Order(OrderStatus, Vec<String>),
    /// A fleet member the name resolves to could not answer the challenge.
    Fleet(String),
}

impl std::fmt::Display for AcmeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acme(e) => write!(f, "{e}"),
            Self::Cert(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::NoHttp01 => write!(f, "CA offered no http-01 challenge"),
            Self::NoDns01 => write!(f, "CA offered no dns-01 challenge"),
            Self::NoDnsProvider => write!(
                f,
                "a wildcard certificate needs a DNS-01 challenge, and no DNS provider is \
                 configured — set APP_LB_ROUTE53_ZONE_ID"
            ),
            Self::Dns(e) => write!(f, "{e}"),
            Self::Order(s, reasons) if reasons.is_empty() => {
                write!(f, "order ended in state {s:?}")
            }
            Self::Order(s, reasons) => {
                write!(f, "order ended in state {s:?}: {}", reasons.join("; "))
            }
            Self::Fleet(e) => write!(f, "{e}"),
        }
    }
}

impl From<instant_acme::Error> for AcmeError {
    fn from(e: instant_acme::Error) -> Self {
        Self::Acme(e)
    }
}

impl From<crate::tls::CertError> for AcmeError {
    fn from(e: crate::tls::CertError) -> Self {
        Self::Cert(e)
    }
}

impl From<std::io::Error> for AcmeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Per-host retry state after a failure.
///
/// Wall-clock seconds rather than `Instant`, because this is persisted: a
/// monotonic clock is meaningless across a restart, and a restart resetting the
/// backoff is exactly the failure this guards against. A supervisor restart loop
/// with in-memory backoff re-attempts issuance on every boot and can exhaust the
/// CA's failed-validation budget in a couple of minutes.
#[derive(Clone, Serialize, Deserialize)]
struct Backoff {
    next_attempt_secs: u64,
    delay_secs: u64,
}

impl Backoff {
    /// `true` once the cooldown has passed.
    ///
    /// A `next_attempt` implausibly far in the future means the clock moved
    /// backwards since it was written (or the file was tampered with); treat
    /// that as expired rather than stranding the host forever.
    fn expired(&self, now: u64) -> bool {
        now >= self.next_attempt_secs
            || self.next_attempt_secs > now.saturating_add(BACKOFF_MAX.as_secs())
    }
}

pub struct AcmeConfig {
    /// Account contact address. Its presence is what enables ACME at all.
    pub email: String,
    /// Account key and issued certificates live here. Should be `0700`.
    pub dir: PathBuf,
    /// ACME directory URL. Point at Let's Encrypt *staging* for any testing —
    /// production rate limits are per-account-per-week and unforgiving.
    pub directory_url: String,
    /// The plaintext proxy address, used to confirm the listener is actually up
    /// before the first issuance. Not otherwise used.
    pub proxy_addr: String,
    /// Domains to cover with a wildcard certificate (`APP_LB_ACME_WILDCARD`).
    /// Each yields one certificate for `<domain>` **and** `*.<domain>`, issued
    /// over DNS-01.
    pub wildcards: Vec<String>,
    /// Route 53, for the DNS-01 challenge. `None` when no wildcards are
    /// configured — or when they are but the zone id is not, which is a
    /// misconfiguration `main` warns about at startup.
    pub dns: Option<crate::dns::Route53>,
    /// Hostnames whose TLS something else terminates — the cloud edge, for an
    /// app-lb tunnel's hostnames. Never ordered: HTTP-01 for them can only
    /// fail, since the edge answers their port 80.
    pub external_tls: crate::plugins::tunnel::ExternalTlsHosts,
}

impl AcmeConfig {
    pub fn production_directory() -> String {
        LetsEncrypt::Production.url().to_string()
    }
}

/// The file recording which ACME directory the cached state belongs to.
const DIRECTORY_STAMP: &str = "directory";

/// Discard cached ACME state when the configured directory URL changes.
///
/// Certificates and the account are directory-specific, and nothing in either
/// carries that association: an account restored from `account.json` reconnects
/// to the URL baked into *its* credentials, ignoring `APP_LB_ACME_DIRECTORY`
/// entirely (see `instant_acme::AccountBuilder::from_credentials`). So switching
/// from staging to production without clearing state silently keeps talking to
/// staging, and the still-valid staging certificate isn't due for renewal, so
/// nothing reissues. The result is untrusted certificates served indefinitely
/// with no error anywhere.
///
/// Runs before the cert store loads, so a stale certificate never reaches it.
/// Returns `true` if state was discarded.
///
/// A missing stamp means state predates this check; that is an upgrade, not a
/// change, so it is recorded rather than acted on — wiping a working production
/// setup on upgrade would be far worse than the problem being solved.
pub fn reset_if_directory_changed(dir: &Path, directory_url: &str) -> bool {
    let stamp = dir.join(DIRECTORY_STAMP);
    let previous = std::fs::read_to_string(&stamp).ok();
    let previous = previous.as_deref().map(str::trim);

    let changed = match previous {
        Some(prev) if prev == directory_url => false,
        Some(prev) => {
            tracing::warn!(
                from = %prev,
                to = %directory_url,
                "ACME directory changed; discarding the cached account and every \
                 certificate issued by the previous directory (they would otherwise \
                 be served until expiry, and the saved account would keep talking to \
                 the old directory)",
            );
            for path in [dir.join("account.json"), dir.join("backoff.json")] {
                if let Err(e) = std::fs::remove_file(&path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::error!(path = %path.display(), error = %e, "could not remove stale ACME state");
                }
            }
            if let Err(e) = std::fs::remove_dir_all(dir.join("certs"))
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::error!(error = %e, "could not remove stale certificates");
            }
            true
        }
        None => false, // first run, or an upgrade from before the stamp existed
    };

    if previous.is_none_or(|prev| prev != directory_url)
        && let Err(e) =
            crate::tls::create_dir_private(dir).and_then(|()| std::fs::write(&stamp, directory_url))
    {
        tracing::error!(error = %e, "could not record the ACME directory; a future \
                                     change to it will not be detected");
    }
    changed
}

/// Wait until the plaintext proxy is accepting connections, up to `timeout`.
///
/// ACME starts before the proxy service binds, so without this the first sweep
/// can publish challenges and tell the CA they are ready while nothing is
/// listening — spending the failed-validation budget on a listener that may
/// never come up. Returns `false` on timeout, in which case issuance is skipped
/// rather than attempted blind.
async fn wait_for_proxy(addr: &str, timeout: Duration) -> bool {
    // Probe loopback on the configured port: the listener is typically bound to
    // 0.0.0.0, which is not itself a connectable address on every platform.
    let port = match addr.rsplit_once(':') {
        Some((_, port)) => port,
        None => {
            tracing::warn!(addr, "could not parse a port from the proxy address");
            return false;
        }
    };
    let target = format!("127.0.0.1:{port}");

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if tokio::net::TcpStream::connect(&target).await.is_ok() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// How long to wait for the proxy at startup before giving up on the first
/// sweep. Generous: the cost of waiting is a delayed certificate, the cost of
/// not waiting is a wasted validation attempt.
const PROXY_WAIT: Duration = Duration::from_secs(30);

pub struct AcmeManager {
    registry: Arc<Registry>,
    certs: Arc<CertStore>,
    challenges: Arc<ChallengeTable>,
    config: AcmeConfig,
    /// Nudged by the admin API when a deployment is registered or updated.
    signal: Arc<Notify>,
    /// Built lazily on first use, so a configured-but-idle app-lb never talks to
    /// the CA. `tokio` mutex because construction is async.
    account: tokio::sync::Mutex<Option<Arc<Account>>>,
    backoff: Mutex<HashMap<String, Backoff>>,
    /// `account.json`, `0600` in the `0700` ACME directory.
    account_file: Arc<dyn Document>,
    /// `backoff.json`, in the same directory.
    backoff_file: Arc<dyn Document>,
    /// Hostnames already warned about as unsupported, so the wildcard warning
    /// doesn't repeat on every sweep.
    warned: Mutex<HashSet<String>>,
    /// In a fleet, only the holder of this lease issues and renews; every
    /// other host serves what the holder wrote. `None` on a single server.
    lease: Option<Arc<crate::fleet_sync::Lease>>,
    /// In a fleet, only the holder of this fleet-wide lease orders and renews
    /// wildcards (`fleet_sync::LEASE_ACME_WILDCARD`). `None` on a single
    /// server, or on a fleet host with no wildcards configured.
    wildcard_lease: Option<Arc<crate::fleet_sync::Lease>>,
    /// In a fleet, where challenge responses are shared.
    shared: Option<Arc<SharedChallenges>>,
}

impl AcmeManager {
    pub fn new(
        registry: Arc<Registry>,
        certs: Arc<CertStore>,
        challenges: Arc<ChallengeTable>,
        config: AcmeConfig,
    ) -> Self {
        let account_file = Arc::new(FileDocument::new(
            config.dir.join("account.json"),
            FileOptions::PRIVATE.private_dir(0o700),
        ));
        let backoff_file = Arc::new(FileDocument::new(
            config.dir.join("backoff.json"),
            FileOptions::PLAIN.private_dir(0o700),
        ));
        Self::with_documents(registry, certs, challenges, config, account_file, backoff_file)
    }

    /// The same manager over other backends for the account and the backoff
    /// state. The directory stamp stays a file in `config.dir`: which CA this
    /// host last talked to is the host's own business.
    pub fn with_documents(
        registry: Arc<Registry>,
        certs: Arc<CertStore>,
        challenges: Arc<ChallengeTable>,
        config: AcmeConfig,
        account_file: Arc<dyn Document>,
        backoff_file: Arc<dyn Document>,
    ) -> Self {
        Self {
            registry,
            certs,
            challenges,
            signal: Arc::new(Notify::new()),
            account: tokio::sync::Mutex::new(None),
            backoff: Mutex::new(Self::load_backoff(backoff_file.as_ref())),
            account_file,
            backoff_file,
            warned: Mutex::new(HashSet::new()),
            lease: None,
            wildcard_lease: None,
            shared: None,
            config,
        }
    }

    /// Issue and renew only while holding `lease`.
    pub fn with_lease(mut self, lease: Arc<crate::fleet_sync::Lease>) -> Self {
        self.lease = Some(lease);
        self
    }

    /// Order and renew wildcards only while holding `lease`, which every
    /// wildcard-configured host in the fleet shares.
    pub fn with_wildcard_lease(mut self, lease: Arc<crate::fleet_sync::Lease>) -> Self {
        self.wildcard_lease = Some(lease);
        self
    }

    /// Share challenge responses through the fleet.
    pub fn with_shared_challenges(mut self, shared: Arc<SharedChallenges>) -> Self {
        self.shared = Some(shared);
        self
    }

    fn may_issue(&self) -> bool {
        match &self.lease {
            None => true,
            Some(lease) => lease.held().is_some(),
        }
    }

    fn may_issue_wildcards(&self) -> bool {
        match &self.wildcard_lease {
            None => true,
            Some(lease) => lease.held().is_some(),
        }
    }

    /// Handle the admin API uses to ask for an immediate sweep.
    pub fn signal(&self) -> Arc<Notify> {
        self.signal.clone()
    }

    fn account_path(&self) -> PathBuf {
        self.config.dir.join("account.json")
    }

    /// Load the saved ACME account, or register a new one and save it.
    ///
    /// Reusing the account matters: a new account per restart would burn through
    /// the new-registrations rate limit and lose the CA-side validation cache
    /// that lets a re-issue skip the challenge entirely.
    async fn account(&self) -> Result<Arc<Account>, AcmeError> {
        let mut guard = self.account.lock().await;
        if let Some(account) = guard.as_ref() {
            return Ok(account.clone());
        }

        let path = self.account_path();
        let account = match self.account_file.read() {
            Ok(Some((bytes, _))) => {
                let credentials: AccountCredentials = serde_json::from_slice(&bytes)
                    .map_err(|e| AcmeError::Io(std::io::Error::other(e)))?;
                tracing::info!(path = %path.display(), "restored ACME account");
                Account::builder()?.from_credentials(credentials).await?
            }
            Ok(None) => {
                let contact = format!("mailto:{}", self.config.email);
                let (account, credentials) = Account::builder()?
                    .create(
                        &NewAccount {
                            contact: &[contact.as_str()],
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        self.config.directory_url.clone(),
                        None,
                    )
                    .await?;

                let json = serde_json::to_vec_pretty(&credentials)
                    .map_err(|e| AcmeError::Io(std::io::Error::other(e)))?;
                self.account_file
                    .write(&json, Expect::Any)
                    .map_err(|e| AcmeError::Io(e.into()))?;
                tracing::info!(path = %path.display(), "registered new ACME account");
                account
            }
            Err(e) => return Err(AcmeError::Io(e)),
        };

        let account = Arc::new(account);
        *guard = Some(account.clone());
        Ok(account)
    }

    /// Every hostname across all deployments that needs a certificate of its
    /// own, with the ones a configured wildcard already covers removed.
    ///
    /// That removal is what makes a fleet viable rather than merely wasteful: a
    /// thousand sandbox deployments each contribute an exact `host` rule, and
    /// without this the first sweep would queue a thousand orders and exhaust
    /// Let's Encrypt's 50-per-registered-domain-per-week limit before the
    /// twentieth.
    ///
    /// `host_suffix` rules still get no certificate of their own — they name a
    /// subtree, and a certificate for a subtree *is* the wildcard — but they are
    /// only warned about when no configured wildcard covers them.
    fn desired_hosts(&self) -> Vec<String> {
        let mut hosts = HashSet::new();
        let mut unsupported = Vec::new();

        for deployment in self.registry.deployments().values() {
            // A `spread` deployment runs on several hosts; one of them
            // certifies it, and the rest load what it wrote.
            if crate::fleet_placement::placer().is_some_and(|p| !p.issues_certificate(&deployment.spec)) {
                continue;
            }
            for rule in &deployment.spec.routes {
                if let Some(host) = &rule.host {
                    let host = host.trim().to_ascii_lowercase();
                    let external = self
                        .config
                        .external_tls
                        .read()
                        .is_ok_and(|set| set.contains(&host));
                    // A name other hosts' deployments route as well is
                    // issued by one of them, and loaded by all.
                    if !self.issues_shared(&host) {
                        continue;
                    }
                    if self.covering_wildcard(&host).is_none() && !external && !self.apex_of_wildcard(&host) {
                        hosts.insert(host);
                    }
                }
                if let Some(suffix) = &rule.host_suffix {
                    let suffix = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
                    if self.covering_wildcard(&suffix).is_none() && !self.certifies(&suffix) {
                        unsupported.push((deployment.spec.id.clone(), suffix));
                    }
                }
            }
        }

        if let Ok(mut warned) = self.warned.lock() {
            for (id, suffix) in unsupported {
                if warned.insert(suffix.clone()) {
                    tracing::warn!(
                        deployment = %id,
                        host_suffix = %suffix,
                        "no ACME certificate: a wildcard hostname needs a wildcard \
                         certificate, which is issued over DNS-01 — add this domain to \
                         APP_LB_ACME_WILDCARD (with APP_LB_ROUTE53_ZONE_ID). Until then \
                         this deployment is served the static fallback certificate",
                    );
                }
            }
        }

        let mut hosts: Vec<_> = hosts.into_iter().filter(|h| !h.is_empty()).collect();
        hosts.sort();
        hosts
    }

    /// Whether `host` is a route of a `spread` deployment, whose DNS names
    /// the whole fleet.
    fn spreads(&self, host: &str) -> bool {
        self.registry.deployments().values().any(|d| {
            crate::fleet_placement::spreads(&d.spec)
                && d.spec.routes.iter().any(|r| {
                    r.host
                        .as_deref()
                        .is_some_and(|h| h.trim().eq_ignore_ascii_case(host))
                })
        })
    }

    /// The other fleet hosts whose deployments route exactly `host` too:
    /// pinned deployments homed elsewhere, as the fleet's registry has them.
    fn sharing_hosts(&self, host: &str) -> Vec<String> {
        let me = self.registry.fleet_host();
        let mut out: Vec<String> = self
            .registry
            .foreign()
            .values()
            .filter(|s| s.routes.iter().any(|r| r.host.as_deref().is_some_and(|h| h.trim().eq_ignore_ascii_case(host))))
            .filter_map(|s| s.placement.as_ref().and_then(|p| p.home.clone()))
            .filter(|h| Some(h.as_str()) != me)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether this host orders `host`'s certificate, when other hosts'
    /// deployments route it too.
    fn issues_shared(&self, host: &str) -> bool {
        let others = self.sharing_hosts(host);
        others.is_empty()
            || crate::fleet_placement::placer().is_none_or(|p| p.issues_shared_name(&others))
    }

    /// Whether `host` is the bare domain of a wildcard: its wildcard order
    /// names it as well (`issue_wildcard`) and is stored under it, so an
    /// HTTP-01 certificate of its own would overwrite the wildcard and every
    /// name beneath would lose it. Configured here, or already installed —
    /// by another fleet host, say — as a certificate that wildcards `host`.
    fn apex_of_wildcard(&self, host: &str) -> bool {
        self.certifies(host)
            || self
                .certs
                .lookup(host)
                .is_some_and(|c| c.wildcard_of().as_deref() == Some(host))
    }

    /// Whether `domain` is one of the domains we issue a wildcard for.
    fn certifies(&self, domain: &str) -> bool {
        self.config.wildcards.iter().any(|w| w == domain)
    }

    /// The configured wildcard covering `host`, if any.
    ///
    /// A wildcard covers exactly one label — `*.sb.example.com` matches
    /// `a.sb.example.com` but not `a.b.sb.example.com` — so this checks the
    /// immediate parent and nothing further up. Being generous here would skip
    /// issuing for a host the wildcard cannot actually serve, and the failure
    /// would only show up as a name mismatch at somebody's TLS handshake.
    fn covering_wildcard(&self, host: &str) -> Option<&String> {
        let parent = host.split_once('.')?.1;
        self.config.wildcards.iter().find(|w| *w == parent)
    }

    /// `true` if this host is not in a post-failure cooldown.
    fn may_attempt(&self, host: &str) -> bool {
        let Ok(backoff) = self.backoff.lock() else {
            return true;
        };
        let now = now_secs();
        backoff.get(host).is_none_or(|b| b.expired(now))
    }

    fn record_failure(&self, host: &str) {
        let Ok(mut backoff) = self.backoff.lock() else {
            return;
        };
        let entry = backoff.entry(host.to_string()).or_insert(Backoff {
            next_attempt_secs: 0,
            delay_secs: BACKOFF_START.as_secs(),
        });
        let wait = entry.delay_secs;
        entry.next_attempt_secs = now_secs().saturating_add(wait);
        entry.delay_secs = (wait * 2).min(BACKOFF_MAX.as_secs());
        tracing::info!(host, retry_in_secs = wait, "backing off");
        let snapshot = backoff.clone();
        drop(backoff);
        self.persist_backoff(&snapshot);
    }

    /// How long until the earliest cooldown still running ends.
    ///
    /// The service loop sleeps on this. Without it a failed host is retried
    /// only at the next [`TICK`] or registry change, so a backoff of a minute
    /// meant a wait of up to twelve hours. Expired entries are skipped: they
    /// belong to hosts the last sweep already retried, or no longer wants, and
    /// counting them would wake the loop continuously.
    fn next_retry_in(&self) -> Option<Duration> {
        let backoff = self.backoff.lock().ok()?;
        let now = now_secs();
        backoff
            .values()
            .filter(|b| !b.expired(now))
            .map(|b| b.next_attempt_secs - now)
            .min()
            .map(Duration::from_secs)
    }

    fn record_success(&self, host: &str) {
        let Ok(mut backoff) = self.backoff.lock() else {
            return;
        };
        if backoff.remove(host).is_none() {
            return; // nothing recorded; no need to rewrite the file
        }
        let snapshot = backoff.clone();
        drop(backoff);
        self.persist_backoff(&snapshot);
    }


    /// Best-effort: losing the backoff file degrades to the old in-memory
    /// behaviour, which is worth a log line but not a failed issuance.
    fn persist_backoff(&self, backoff: &HashMap<String, Backoff>) {
        let write = || -> std::io::Result<()> {
            let json = serde_json::to_vec_pretty(backoff)?;
            self.backoff_file.write(&json, Expect::Any)?;
            Ok(())
        };
        if let Err(e) = write() {
            tracing::warn!(error = %e, "could not persist ACME backoff state");
        }
    }

    /// Restore the cooldowns a previous run recorded. A missing or unreadable
    /// file is a normal first run.
    fn load_backoff(file: &dyn Document) -> HashMap<String, Backoff> {
        let Ok(Some((bytes, _))) = file.read() else {
            return HashMap::new();
        };
        match serde_json::from_slice(&bytes) {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(error = %e, "ignoring unreadable ACME backoff state");
                HashMap::new()
            }
        }
    }

    /// The configured wildcards due for an order now. In a fleet, only the
    /// wildcard lease holder orders them: two hosts' orders would share one
    /// challenge record and break each other. The others serve what the
    /// holder writes to the fleet.
    fn wildcards_due(&self) -> Vec<String> {
        if !self.may_issue_wildcards() {
            if !self.config.wildcards.is_empty() {
                tracing::debug!("another fleet host holds the wildcard lease; not ordering wildcards");
            }
            return Vec::new();
        }
        self.certs
            .needing_renewal(self.config.wildcards.iter().map(String::as_str))
            .into_iter()
            .filter(|d| self.may_attempt(d))
            .collect()
    }

    /// Issue or renew every hostname that needs it, one at a time.
    ///
    /// Sequential on purpose: orders against one account share rate limits, and
    /// a burst of parallel orders is the fastest way to get throttled.
    async fn reconcile(&self) {
        if !self.may_issue() {
            tracing::debug!("another fleet host holds the ACME lease; not issuing");
            return;
        }
        // Wildcards first and unconditionally: they are configured, not derived
        // from what is registered, so one has to be issued before the first
        // sandbox that needs it exists — otherwise the first request to a new
        // hostname is served the fallback certificate.
        let wildcards = self.wildcards_due();

        let wanted = self.desired_hosts();
        let due: Vec<String> = self
            .certs
            .needing_renewal(wanted.iter().map(String::as_str))
            .into_iter()
            .filter(|h| self.may_attempt(h))
            .collect();

        if due.is_empty() && wildcards.is_empty() {
            return;
        }

        let account = match self.account().await {
            Ok(a) => a,
            Err(e) => {
                // Every host is blocked by this, so back them all off rather
                // than hammering a CA that just refused us.
                tracing::error!(error = %e, "could not obtain ACME account; deferring issuance");
                for host in due.iter().chain(wildcards.iter()) {
                    self.record_failure(host);
                }
                return;
            }
        };

        for domain in wildcards {
            // An order can outlast a lease that stopped renewing; never start
            // one after another host may have taken over.
            if !self.may_issue_wildcards() {
                tracing::warn!(domain = %domain, "wildcard lease lost; leaving the order to its new holder");
                break;
            }
            tracing::info!(domain = %domain, "issuing a wildcard certificate");
            match self.issue_wildcard(&account, &domain).await {
                Ok(()) => {
                    tracing::info!(domain = %domain, "wildcard certificate installed");
                    self.record_success(&domain);
                }
                Err(e) => {
                    tracing::error!(domain = %domain, error = %e, "wildcard issuance failed");
                    self.record_failure(&domain);
                }
            }
        }

        if due.is_empty() {
            return;
        }
        tracing::info!(count = due.len(), "issuing certificates");
        for host in due {
            match self.issue(&account, &host).await {
                Ok(()) => {
                    tracing::info!(host = %host, "certificate installed");
                    self.record_success(&host);
                }
                Err(e) => {
                    tracing::error!(host = %host, error = %e, "certificate issuance failed");
                    self.record_failure(&host);
                }
            }
        }
    }

    /// Run one wildcard order end to end, over DNS-01, and install the result.
    ///
    /// The certificate covers `domain` **and** `*.domain`, ordered together
    /// because they are both wanted and one order is one rate-limit unit. Both
    /// authorizations resolve to the same challenge record —
    /// `_acme-challenge.<domain>` — so their digests are published as two values
    /// of one TXT RRset, not two records that would overwrite each other.
    ///
    /// Stored under the bare `domain`. `CertStore::lookup` finds it from any
    /// subdomain by checking the parent, and serves it only because the
    /// certificate itself carries the `*.` SAN.
    async fn issue_wildcard(&self, account: &Account, domain: &str) -> Result<(), AcmeError> {
        let Some(dns) = self.config.dns.as_ref() else {
            return Err(AcmeError::NoDnsProvider);
        };

        let identifiers = [
            Identifier::Dns(domain.to_string()),
            Identifier::Dns(format!("*.{domain}")),
        ];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;

        // Two passes over the authorizations, and that is the point. Every
        // digest has to be *published* before any challenge is marked ready:
        // both authorizations answer at the same name, so a per-authorization
        // publish would have the second UPSERT replace the first and whichever
        // the CA checked second would fail. A challenge handle borrows the
        // order, so collecting them all and publishing in between is not an
        // option — hence collect, publish, then walk them again to mark ready.
        let mut digests = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                // The CA caches successful validations; a re-issue inside that
                // window arrives already valid with nothing to answer.
                if authorization.status == AuthorizationStatus::Valid {
                    continue;
                }
                let Some(challenge) = authorization.challenge(ChallengeType::Dns01) else {
                    return Err(AcmeError::NoDns01);
                };
                digests.push(challenge.key_authorization().dns_value());
            }
        }

        if digests.is_empty() {
            // Everything was already valid — nothing to publish, straight to
            // finalization.
            return self.finish_order(&mut order, domain).await;
        }
        digests.sort();
        digests.dedup();

        tracing::info!(
            domain = %domain,
            values = digests.len(),
            "publishing the DNS-01 challenge and waiting for it to become answerable",
        );
        dns.publish_challenge(domain, &digests)
            .await
            .map_err(AcmeError::Dns)?;

        // Everything past here must retract the record, so the result is held
        // rather than propagated with `?`.
        let result = async {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                if authorization.status == AuthorizationStatus::Valid {
                    continue;
                }
                if let Some(mut challenge) = authorization.challenge(ChallengeType::Dns01) {
                    challenge.set_ready().await?;
                }
            }
            Ok(())
        }
        .await;

        let result = match result {
            Ok(()) => self.finish_order(&mut order, domain).await,
            Err(e) => Err(e),
        };
        dns.retract_challenge(domain, &digests).await;
        result
    }

    /// Run one HTTP-01 order end to end and install the result.
    async fn issue(&self, account: &Account, host: &str) -> Result<(), AcmeError> {
        let identifiers = [Identifier::Dns(host.to_string())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;

        // Publish each challenge response before telling the CA it's ready,
        // otherwise validation races the proxy and fails.
        let mut tokens = Vec::new();
        let published = async {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                // The CA caches successful validations; a re-issue inside that
                // window arrives already valid with nothing to answer.
                if authorization.status == AuthorizationStatus::Valid {
                    continue;
                }

                let Some(mut challenge) = authorization.challenge(ChallengeType::Http01) else {
                    return Err(AcmeError::NoHttp01);
                };
                let token = challenge.token.clone();
                let key_authorization = challenge.key_authorization().as_str().to_string();
                self.challenges
                    .publish(token.clone(), key_authorization.clone());
                tokens.push(token.clone());
                if let Some(shared) = &self.shared {
                    shared.publish(&token, &key_authorization)?;
                    shared
                        .answerable(host, &token, &key_authorization, self.spreads(host) || !self.sharing_hosts(host).is_empty())
                        .await?;
                }
                challenge.set_ready().await?;
            }
            Ok(())
        }
        .await;

        // From here every exit path must retract the tokens, so the result is
        // held rather than propagated with `?`.
        let result = match published {
            Ok(()) => self.finish_order(&mut order, host).await,
            Err(e) => Err(e),
        };
        self.challenges.retract(&tokens);
        if let Some(shared) = &self.shared {
            shared.retract(&tokens);
        }
        result
    }

    /// Why the CA rejected an order, from each failed challenge's problem
    /// document — "order ended in state Invalid" alone says nothing about which
    /// name failed or what the CA saw. Best-effort: a failed lookup just means
    /// a less useful log line.
    async fn rejections(order: &mut instant_acme::Order) -> Vec<String> {
        let mut reasons = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(Ok(authorization)) = authorizations.next().await {
            let identifier = authorization.identifier().to_string();
            for challenge in &authorization.challenges {
                if let Some(problem) = &challenge.error {
                    reasons.push(format!(
                        "{identifier} ({:?}): {}",
                        challenge.r#type,
                        problem.detail.as_deref().unwrap_or("no detail"),
                    ));
                }
            }
        }
        reasons
    }

    /// Wait for validation, finalize, and install the issued chain.
    async fn finish_order(
        &self,
        order: &mut instant_acme::Order,
        host: &str,
    ) -> Result<(), AcmeError> {
        let status = order.poll_ready(&POLL).await?;
        if status != OrderStatus::Ready {
            let reasons = Self::rejections(order).await;
            return Err(AcmeError::Order(status, reasons));
        }

        // `finalize` generates the keypair and CSR and hands back the private
        // key as PEM — the only copy, so it goes straight to the store.
        let key_pem = order.finalize().await?;
        let chain_pem = order.poll_certificate(&POLL).await?;

        self.certs
            .insert(host, chain_pem.as_bytes(), key_pem.as_bytes())?;
        Ok(())
    }
}


#[async_trait]
impl BackgroundService for AcmeManager {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        tracing::info!(
            directory = %self.config.directory_url,
            dir = %self.config.dir.display(),
            "ACME enabled",
        );

        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        // Issue for anything already registered (restored from persisted state)
        // without waiting out the first tick — but only once the proxy is
        // actually accepting, since it answers the http-01 challenge and this
        // service starts before it binds.
        // A fleet host learns whether it holds the lease from the feed's first
        // renewal, which may not have happened yet. A restarted holder waits
        // out its predecessor's TTL before it can take the lease, so allow two.
        if let Some(lease) = &self.lease {
            let deadline = tokio::time::Instant::now() + 2 * crate::fleet_sync::LEASE_TTL;
            while lease.held().is_none() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        if let Some(shared) = &self.shared
            && self.may_issue()
        {
            shared.sweep_own();
        }
        if wait_for_proxy(&self.config.proxy_addr, PROXY_WAIT).await {
            self.reconcile().await;
        } else {
            tracing::error!(
                proxy = %self.config.proxy_addr,
                timeout_secs = PROXY_WAIT.as_secs(),
                "proxy is not accepting connections; skipping the startup certificate \
                 sweep rather than failing http-01 validation against a listener that \
                 is not there. Check for a bind failure in the error log.",
            );
        }

        // Taking over the wildcard lease — at startup, or from a holder that
        // went away — sweeps at once rather than at the next 12-hour tick.
        let mut lease_check = tokio::time::interval(WILDCARD_LEASE_CHECK);
        lease_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut held_wildcards = self.may_issue_wildcards();
        let watch_wildcard_lease = self.wildcard_lease.is_some();

        loop {
            let retry = self.next_retry_in();
            let retry_due = async {
                match retry {
                    Some(wait) => tokio::time::sleep(wait).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ticker.tick() => self.reconcile().await,
                _ = self.signal.notified() => self.reconcile().await,
                _ = retry_due => self.reconcile().await,
                _ = lease_check.tick(), if watch_wildcard_lease => {
                    let held = self.may_issue_wildcards();
                    if held && !held_wildcards {
                        tracing::info!("holding the fleet wildcard lease; checking wildcard certificates");
                        self.reconcile().await;
                    }
                    held_wildcards = held;
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        tracing::info!("ACME manager shutting down");
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DeploymentSpec, RouteRule};

    fn registry_with(routes: Vec<RouteRule>) -> Arc<Registry> {
        let registry = Arc::new(Registry::new("/dev/null"));
        registry.upsert(DeploymentSpec { tunnel: None, rollout: Default::default(),
            resource_tags: Vec::new(),
            source_allowlist: None,
            placement: None,
            ingress: None,
            account_id: None,
            user_id: None,
            namespace: "default".into(),
            feed: None,
            id: "test".into(),
            routes,
            vm: None,
            scaling: Default::default(),
            maintenance: false,
            behaviour_scoring: None,
            health: Default::default(),
            upstreams: vec!["127.0.0.1:8080".into()],
            discovery: None,
            gateway: None,
            build: None,
            artifact: None,
            site: None,
            update: None,
            auth: None,
        });
        registry
    }

    /// A per-test directory, since backoff state is now persisted and shared
    /// directories would let tests see each other's writes.
    fn tmpdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("app-lb-acme-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn manager_in(dir: &Path, registry: Arc<Registry>) -> AcmeManager {
        manager_with_wildcards(dir, registry, Vec::new())
    }

    fn manager_with_wildcards(
        dir: &Path,
        registry: Arc<Registry>,
        wildcards: Vec<String>,
    ) -> AcmeManager {
        AcmeManager::new(
            registry,
            Arc::new(CertStore::new(dir.join("certs"), None)),
            Arc::new(ChallengeTable::new()),
            AcmeConfig {
                email: "test@example.com".into(),
                dir: dir.to_path_buf(),
                directory_url: LetsEncrypt::Staging.url().to_string(),
                proxy_addr: "127.0.0.1:0".into(),
                wildcards,
                // Never reached: these tests exercise which hosts are selected,
                // never an order.
                dns: None,
                external_tls: Default::default(),
            },
        )
    }

    /// In a fleet, a wildcard-configured host orders its wildcards only while
    /// it holds the fleet-wide wildcard lease; a single server always may.
    #[test]
    fn wildcards_are_ordered_only_by_the_wildcard_lease_holder() {
        let wanted = vec!["sb.example.com".to_string()];

        let single = manager_with_wildcards(&tmpdir("wl-single"), registry_with(Vec::new()), wanted.clone());
        assert_eq!(single.wildcards_due(), wanted);

        let lease = Arc::new(crate::fleet_sync::Lease::for_test("acme-wildcard", None));
        let member = manager_with_wildcards(&tmpdir("wl-member"), registry_with(Vec::new()), wanted.clone())
            .with_wildcard_lease(lease.clone());
        assert!(member.wildcards_due().is_empty(), "a host without the lease must not order");

        lease.set_for_test(Some(7));
        assert_eq!(member.wildcards_due(), wanted, "the holder orders");

        lease.set_for_test(None);
        assert!(member.wildcards_due().is_empty(), "a lost lease stops ordering");
    }

    fn manager(tag: &str, registry: Arc<Registry>) -> AcmeManager {
        manager_in(&tmpdir(tag), registry)
    }

    /// A name other hosts' pinned deployments route too — each host's admin
    /// deployment on the shared admin name — is checked at every member, and
    /// a configured wildcard's bare domain is never ordered on its own: the
    /// wildcard order names it and is stored under it.
    #[test]
    fn a_shared_name_asks_every_member_and_an_apex_is_left_to_its_wildcard() {
        let route = |host: &str| RouteRule {
            host: Some(host.into()),
            host_suffix: None,
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        };
        let registry = registry_with(vec![route("us.example.com"), route("admin.us4.example.com"), route("sb.example.com")]);
        let mut theirs = registry.deployments().values().next().unwrap().spec.clone();
        theirs.id = "admin-us5".into();
        theirs.routes = vec![route("US.example.com"), route("admin.us5.example.com")];
        theirs.placement = Some(crate::config::Placement::pinned("us5"));
        registry.set_foreign_for_test(vec![theirs]);
        let manager = manager_with_wildcards(&tmpdir("shared-name"), registry, vec!["sb.example.com".into()]);
        assert_eq!(manager.sharing_hosts("us.example.com"), ["us5"]);
        assert!(manager.sharing_hosts("admin.us4.example.com").is_empty());
        // Without a placer (a single server) this host issues it.
        assert!(manager.issues_shared("us.example.com"));
        assert_eq!(
            manager.desired_hosts(),
            vec!["admin.us4.example.com".to_string(), "us.example.com".to_string()],
            "sb.example.com is the wildcard's own"
        );
    }

    /// A `spread` deployment's name is checked at every fleet member before
    /// the CA is told to validate; any other name only where its DNS points.
    #[test]
    fn a_spread_deployments_name_asks_every_member() {
        let route = |host: &str| RouteRule {
            host: Some(host.into()),
            host_suffix: None,
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        };
        let registry = registry_with(vec![route("pinned.example.com")]);
        let mut spec = registry.deployments().values().next().unwrap().spec.clone();
        spec.id = "spread".into();
        spec.routes = vec![route("Fleet.Example.com")];
        spec.placement = Some(crate::config::Placement {
            mode: crate::config::PlacementMode::Spread,
            home: None,
            hosts: Vec::new(),
        });
        registry.upsert(spec);
        let manager = manager("spreads", registry);

        assert!(manager.spreads("fleet.example.com"));
        assert!(!manager.spreads("pinned.example.com"));
        assert!(!manager.spreads("other.example.com"));
    }

    /// The single most important consequence of configuring a wildcard: hosts
    /// it covers must stop being ordered individually. Let's Encrypt allows 50
    /// certificates per registered domain per week, so a fleet of a thousand
    /// sandboxes would exhaust the quota — and lock out every other hostname on
    /// the account — within the first sweep.
    #[test]
    fn a_wildcard_suppresses_per_host_issuance_underneath_it() {
        let dir = tmpdir("wildcard-suppress");
        let registry = registry_with(vec![
            RouteRule {
                host: Some("sb-1.sb.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
            RouteRule {
                host: Some("sb-2.sb.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
            // A different domain: not covered, so it still gets its own.
            RouteRule {
                host: Some("web.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
        ]);
        let manager = manager_with_wildcards(&dir, registry, vec!["sb.example.com".into()]);

        assert_eq!(
            manager.desired_hosts(),
            vec!["web.example.com".to_string()],
            "only the host no wildcard covers",
        );
    }

    /// A wildcard covers exactly one label. Treating it as covering the whole
    /// subtree would skip issuing for a host the certificate cannot serve, and
    /// the only symptom would be a name mismatch at somebody's handshake.
    #[test]
    fn a_wildcard_covers_one_label_and_no_more() {
        let dir = tmpdir("wildcard-depth");
        let registry = registry_with(vec![
            RouteRule {
                host: Some("a.sb.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
            RouteRule {
                host: Some("a.b.sb.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
        ]);
        let manager = manager_with_wildcards(&dir, registry, vec!["sb.example.com".into()]);

        assert_eq!(
            manager.desired_hosts(),
            vec!["a.b.sb.example.com".to_string()],
            "the two-label-deep host is not covered and still needs its own cert",
        );
    }

    /// A `host_suffix` route is exactly what a wildcard is for, so configuring
    /// one must silence the "no certificate for this" warning rather than
    /// leaving an operator to wonder whether it took effect.
    #[test]
    fn a_configured_wildcard_is_not_warned_about() {
        let dir = tmpdir("wildcard-warn");
        let registry = registry_with(vec![RouteRule {
            host: None,
            host_suffix: Some("sb.example.com".into()),
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        }]);
        let manager = manager_with_wildcards(&dir, registry, vec!["sb.example.com".into()]);

        assert!(manager.desired_hosts().is_empty());
        assert!(
            manager.warned.lock().unwrap().is_empty(),
            "a covered suffix is served, not unsupported",
        );
    }

    /// A tunnel hostname is certified by the cloud edge; an HTTP-01 order for
    /// it could only fail, every sweep, forever.
    #[test]
    fn desired_hosts_skips_hosts_whose_tls_is_terminated_elsewhere() {
        let rule = |h: &str| RouteRule {
            host: Some(h.into()),
            host_suffix: None,
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        };
        let manager = manager(
            "external",
            registry_with(vec![rule("shop.heyo.computer"), rule("own.example.com")]),
        );
        manager
            .config
            .external_tls
            .write()
            .unwrap()
            .insert("shop.heyo.computer".into());
        assert_eq!(manager.desired_hosts(), vec!["own.example.com".to_string()]);
    }

    #[test]
    fn desired_hosts_collects_exact_hosts_only() {
        let manager = manager("desired", registry_with(vec![
            RouteRule {
                host: Some("A.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
            RouteRule {
                host: Some("b.example.com".into()),
                host_suffix: None,
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
            // Wildcards need DNS-01; must not appear.
            RouteRule {
                host: None,
                host_suffix: Some("apps.example.com".into()),
                path_prefix: None,
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
            // Path-only routes have no hostname to certify.
            RouteRule {
                host: None,
                host_suffix: None,
                path_prefix: Some("/api".into()),
                strip_prefix: false,
                upstream_host: None,
                redirect: None,
            },
        ]));

        assert_eq!(
            manager.desired_hosts(),
            vec!["a.example.com".to_string(), "b.example.com".to_string()],
            "lowercased, sorted, exact hosts only",
        );
    }

    #[test]
    fn wildcard_warning_is_logged_once_per_suffix() {
        let manager = manager("wildcard", registry_with(vec![RouteRule {
            host: None,
            host_suffix: Some("apps.example.com".into()),
            path_prefix: None,
            strip_prefix: false,
            upstream_host: None,
            redirect: None,
        }]));

        manager.desired_hosts();
        let warned_after_first = manager.warned.lock().unwrap().len();
        manager.desired_hosts();
        let warned_after_second = manager.warned.lock().unwrap().len();

        assert_eq!(warned_after_first, 1);
        assert_eq!(warned_after_second, 1, "the sweep must not re-warn");
    }

    #[test]
    fn the_fleets_challenges_are_answered_alongside_this_hosts() {
        let table = ChallengeTable::new();
        table.set_shared(HashMap::from([
            ("theirs".to_string(), "theirs.thumb".to_string()),
            ("both".to_string(), "stale".to_string()),
        ]));
        table.publish("both".into(), "both.thumb".into());
        assert_eq!(table.get("theirs").as_deref(), Some("theirs.thumb"));
        assert_eq!(table.get("both").as_deref(), Some("both.thumb"), "this host's own wins");
        table.set_shared(HashMap::new());
        assert_eq!(table.get("theirs"), None, "a reload drops what the fleet retracted");
    }

    /// A one-route HTTP server: answers `body` to every request.
    async fn answering(body: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_peer_is_asked_for_the_challenge_as_the_ca_would() {
        let good = answering("tok.thumb").await;
        peer_answers("a.example", good, "tok", "tok.thumb", Duration::from_secs(2))
            .await
            .unwrap();
        let wrong = answering("other").await;
        let e = peer_answers("a.example", wrong, "tok", "tok.thumb", Duration::from_millis(600))
            .await
            .unwrap_err();
        assert!(e.contains("wrong key authorization"), "{e}");
    }

    #[test]
    fn challenge_table_publishes_and_retracts() {
        let table = ChallengeTable::new();
        assert_eq!(table.get("tok"), None);

        table.publish("tok".into(), "tok.thumbprint".into());
        assert_eq!(table.get("tok").as_deref(), Some("tok.thumbprint"));

        table.retract(&["tok".to_string()]);
        assert_eq!(table.get("tok"), None, "tokens must not outlive the order");
    }

    #[test]
    fn backoff_grows_and_clears_on_success() {
        let manager = manager("grows", registry_with(vec![]));
        assert!(manager.may_attempt("a.example.com"), "no history, no wait");

        manager.record_failure("a.example.com");
        assert!(!manager.may_attempt("a.example.com"), "cooling down");

        let first = manager.backoff.lock().unwrap()["a.example.com"].delay_secs;
        manager.record_failure("a.example.com");
        let second = manager.backoff.lock().unwrap()["a.example.com"].delay_secs;
        assert!(second > first, "delay must grow");

        manager.record_success("a.example.com");
        assert!(manager.may_attempt("a.example.com"), "success clears backoff");
        let _ = std::fs::remove_dir_all(&manager.config.dir);
    }

    #[test]
    fn backoff_is_capped() {
        let manager = manager("capped", registry_with(vec![]));
        for _ in 0..50 {
            manager.record_failure("a.example.com");
        }
        assert_eq!(
            manager.backoff.lock().unwrap()["a.example.com"].delay_secs,
            BACKOFF_MAX.as_secs(),
            "unbounded growth would strand a host forever",
        );
        let _ = std::fs::remove_dir_all(&manager.config.dir);
    }

    #[test]
    fn the_next_retry_is_the_earliest_running_cooldown() {
        let manager = manager("next-retry", registry_with(vec![]));
        assert_eq!(manager.next_retry_in(), None, "nothing cooling down");

        manager.record_failure("a.example.com");
        let wait = manager.next_retry_in().expect("a cooldown is running");
        assert!(
            wait <= BACKOFF_START && wait >= BACKOFF_START - Duration::from_secs(2),
            "wakes when the first cooldown ends, got {wait:?}"
        );

        // A cooldown that has ended no longer schedules a wake-up; otherwise a
        // host nobody wants any more would spin the loop.
        manager
            .backoff
            .lock()
            .unwrap()
            .get_mut("a.example.com")
            .unwrap()
            .next_attempt_secs = now_secs().saturating_sub(1);
        assert_eq!(manager.next_retry_in(), None);
    }

    #[test]
    fn backoff_survives_a_restart() {
        // The whole point: a supervisor restart loop must not reset the
        // cooldown and re-attempt issuance on every boot.
        let dir = tmpdir("restart");
        {
            let manager = manager_in(&dir, registry_with(vec![]));
            manager.record_failure("a.example.com");
            manager.record_failure("a.example.com");
            assert!(!manager.may_attempt("a.example.com"));
        }

        // A fresh manager over the same directory is what a restart produces.
        let restarted = manager_in(&dir, registry_with(vec![]));
        assert!(
            !restarted.may_attempt("a.example.com"),
            "restart must not clear the cooldown",
        );
        assert_eq!(
            restarted.backoff.lock().unwrap()["a.example.com"].delay_secs,
            BACKOFF_START.as_secs() * 4,
            "the accumulated delay must survive too, not just the fact of a failure",
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backoff_ignores_a_clock_that_moved_backwards() {
        let entry = Backoff {
            next_attempt_secs: 1_000_000,
            delay_secs: 60,
        };
        // Normal case: still cooling down.
        assert!(!entry.expired(999_000));
        // Cooldown elapsed.
        assert!(entry.expired(1_000_001));
        // "Now" is implausibly far behind the recorded time — a backwards clock
        // must not strand the host until that timestamp arrives for real.
        assert!(entry.expired(1));
    }

    #[test]
    fn changing_the_acme_directory_discards_cached_state() {
        let dir = tmpdir("dirchange");
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        std::fs::write(dir.join("account.json"), b"{}").unwrap();
        std::fs::write(dir.join("backoff.json"), b"{}").unwrap();
        std::fs::write(dir.join("certs/demo.example.com.crt.pem"), b"cert").unwrap();

        // First call records the directory without touching anything: state that
        // predates the stamp is an upgrade, not a change.
        assert!(!reset_if_directory_changed(&dir, "https://staging.example/dir"));
        assert!(dir.join("account.json").exists(), "upgrade must not wipe");
        assert!(dir.join("certs/demo.example.com.crt.pem").exists());

        // Same directory again: still a no-op.
        assert!(!reset_if_directory_changed(&dir, "https://staging.example/dir"));
        assert!(dir.join("account.json").exists());

        // A different directory invalidates the account and every certificate.
        assert!(reset_if_directory_changed(&dir, "https://production.example/dir"));
        assert!(
            !dir.join("account.json").exists(),
            "a staging account would keep talking to staging",
        );
        assert!(!dir.join("backoff.json").exists());
        assert!(
            !dir.join("certs/demo.example.com.crt.pem").exists(),
            "a staging cert is valid for months and would never come up for renewal",
        );

        // The new directory is now the recorded one.
        assert!(!reset_if_directory_changed(&dir, "https://production.example/dir"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_for_proxy_detects_a_listening_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        assert!(
            wait_for_proxy(&addr, Duration::from_secs(2)).await,
            "a bound port must be detected",
        );
    }

    #[tokio::test]
    async fn wait_for_proxy_times_out_when_nothing_is_listening() {
        // Bind to claim a port, then drop it so nothing is accepting.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);

        assert!(
            !wait_for_proxy(&addr, Duration::from_millis(400)).await,
            "a dead listener must time out, so issuance is skipped rather than \
             validated against nothing",
        );
    }

    #[tokio::test]
    async fn wait_for_proxy_rejects_an_unparseable_address() {
        assert!(!wait_for_proxy("no-port-here", Duration::from_millis(100)).await);
    }
}
