//! Pull-based sources, as opposed to the push paths in `ingest`.

pub mod applb;
pub mod heyvm;

/// One live VM backend and the deployment it serves, as reported by app-lb's
/// metrics snapshot. The poller publishes the current set after every
/// successful poll; the daemon log tailer keeps one stream per entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmTarget {
    pub deployment: String,
    /// The sandbox id, as the daemon knows it.
    pub backend: String,
    /// The fleet member running it, when that is not the host this collector
    /// polls. `None` is this host: its daemon is tailed directly. Another
    /// member's sandbox is tailed through app-lb, which forwards the stream to
    /// the member that runs it — this host's daemon has never heard of it.
    pub host: Option<String>,
}
