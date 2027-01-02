//! app-obs: logs and metrics for the deployments app-lb manages.
//!
//! Collects logs pushed by guests (HTTP and syslog) and metrics polled from
//! app-lb's admin API, stores them as partitioned parquet, and ages partitions
//! out. Runs as a static `proxy_pass` deployment registered with app-lb — it is
//! a host process, not a microVM, so it is fronted the same way the pg-fc
//! dashboard is.

// The platform UI kit — tokens, the theme cookie and forwarded identity —
// shared with app-lb, ci, heyosecret and artifacts. Included by path rather
// than depended on as a crate: the five apps sit on three axum versions, so the
// shared module names no framework type. See `ui/README.md`.
mod alerts;
mod api;
mod compaction;
mod config;
#[path = "../../ui/ui.rs"]
pub mod heyo_ui;
mod ingest;
mod namespaces;
mod query;
mod retention;
mod shards;
mod sources;
mod store;

use api::ApiState;
use compaction::Compaction;
use config::Config;
use ingest::Sink;
use ingest::http::IngestState;
use query::Engine;
use retention::Retention;
use sources::applb::Poller;
use std::sync::Arc;
use ingest::Queued;
use store::writer::{Journal, Writer};
use tokio::sync::mpsc;

/// How many records to take off the queue per blocking excursion.
///
/// Everything below the ingest queue is synchronous file work. Handling records
/// one at a time would mean one `block_in_place` per record, whose overhead
/// dwarfs the `Vec::push` that most records actually cost. Draining in batches
/// amortises that down to once per batch.
const DRAIN_BATCH: usize = 1024;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,app_obs=debug".into()),
        )
        .init();

    let cfg = Config::from_env();

    // Fail before binding anything if the data directory isn't usable. A
    // collector that accepts records it cannot store is worse than one that
    // refuses to start, because the sender believes they were kept.
    if let Err(e) = std::fs::create_dir_all(&cfg.data_dir) {
        panic!("cannot create data directory {}: {e}", cfg.data_dir);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build the tokio runtime");

    runtime.block_on(run(cfg));
}

async fn run(cfg: Config) {
    tracing::info!(
        data_dir = %cfg.data_dir,
        ingest = %cfg.ingest_addr,
        syslog = %cfg.syslog_addr,
        api = %cfg.api_addr,
        retain_days = cfg.retain_days,
        "starting app-obs",
    );
    if cfg.api_token.is_none() {
        tracing::warn!(
            "dashboard/query API is unauthenticated (set APP_OBS_API_TOKEN before \
             exposing APP_OBS_API_ADDR outside a trusted host)",
        );
    }

    // Which namespace each deployment is in and which installed the obs
    // plugin, learned by the app-lb poller and applied by the sink to every
    // record from every source.
    let directory = Arc::new(namespaces::Directory::new(cfg.require_install));
    if !cfg.require_install {
        tracing::info!("APP_OBS_REQUIRE_INSTALL=0: collecting every namespace");
    }
    // Refuse a record that cannot fit an empty generation before it can
    // cause unrelated records in the same drain batch to fail.
    let (sink, rx) = Sink::bounded(cfg.queue_capacity, cfg.queue_bytes.min(Journal::max_payload(cfg.wal_bytes)));
    let sink = sink.with_directory(directory.clone());

    // The writer owns everything below the queue and is the only thing that
    // touches the data directory, so it needs no locking.
    let writer = Writer::new(&cfg.data_dir, cfg.flush_rows, cfg.flush_interval).with_stats(sink.stats());
    // Taken before the writer moves into the drain task; it is the only window
    // onto how much is buffered but not yet queryable.
    let buffered = writer.buffered_handle();
    let writer = Journal::open(writer, cfg.wal_bytes, cfg.min_free_bytes, cfg.retain_days)
        .expect("cannot recover the collector write-ahead log");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let drain = tokio::spawn(drain(rx, writer, cfg.flush_interval, shutdown_rx));

    let ingest_state = IngestState::new(sink.clone(), &cfg);
    let ingest_routes = ingest::http::router(ingest_state);
    let shared_ingest = if cfg.ingest_addr == cfg.api_addr {
        assert!(cfg.ingest_token.as_deref().is_some_and(|v| !v.trim().is_empty())
            && cfg.api_token.as_deref().is_some_and(|v| !v.trim().is_empty())
            && cfg.ingest_token != cfg.api_token,
            "sharing the API listener requires distinct nonempty ingest and API tokens");
        Some(ingest_routes)
    } else {
        let ingest_addr = cfg.ingest_addr.clone();
        tokio::spawn(async move {
            match tokio::net::TcpListener::bind(&ingest_addr).await {
                Ok(listener) => {
                    tracing::info!(addr = %ingest_addr, "ingest listening");
                    let routes = ingest_routes.route("/healthz", axum::routing::get(api::health));
                    if let Err(e) = axum::serve(listener, routes).await {
                        tracing::error!(error = %e, "ingest server stopped");
                    }
                }
                Err(e) => tracing::error!(addr = %ingest_addr, error = %e, "ingest failed to bind"),
            }
        });
        None
    };

    let syslog_config = ingest::syslog::SyslogConfig {
        addr: cfg.syslog_addr.clone(),
    };
    let syslog_sink = sink.clone();
    tokio::spawn(async move {
        if let Err(e) = ingest::syslog::serve(syslog_config, syslog_sink).await {
            tracing::error!(error = %e, "syslog listener failed to start");
        }
    });

    // The poller tells the daemon log tailer which sandboxes exist and which
    // deployment each serves; the channel starts empty so the tailer idles
    // until the first successful poll.
    let (targets_tx, targets_rx) = tokio::sync::watch::channel(Vec::new());
    let (live_tx, live_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(
        Poller::new(
            &cfg.applb_url,
            cfg.applb_user.clone(),
            cfg.applb_password.clone(),
            cfg.applb_token.clone(),
            cfg.poll_interval,
            sink.clone(),
            cfg.source.clone(),
            live_tx,
            Some(targets_tx),
            directory.clone(),
            cfg.scope,
        )
        .run(),
    );

    if cfg.relay_logs || cfg.heyvm_url.is_some() {
        let daemon = if cfg.relay_logs {
            tracing::info!("tailing managed sandbox logs through app-lb");
            None
        } else {
            cfg.heyvm_url.as_ref().map(|url| {
                sources::heyvm::Upstream::daemon(url, cfg.heyvm_token.clone())
            })
        };
        tokio::spawn(
            sources::heyvm::Tailers::new(
                daemon,
                sources::heyvm::Upstream::applb(
                    &cfg.applb_url,
                    cfg.applb_user.clone(),
                    cfg.applb_password.clone(),
                    cfg.applb_token.clone(),
                ),
                targets_rx,
                sink.clone(),
            )
            .run(),
        );
    } else {
        tracing::info!("native log tailing disabled (set HEYVM_URL or APP_OBS_RELAY_LOGS=1)");
    }

    tokio::spawn(Retention::new(&cfg.data_dir, cfg.retain_days).run());

    // The query layer and the dashboard it serves. Building it creates the two
    // table directories, which is the same condition the writer needs to flush
    // at all — so a failure here means this process could never have stored
    // anything, and starting anyway would only accept records to lose them.
    let engine = match Engine::new(&cfg.data_dir, cfg.query_concurrency, cfg.query_timeout).await {
        Ok(engine) => Arc::new(engine),
        Err(e) => panic!("cannot open the query layer over {}: {e}", cfg.data_dir),
    };

    // Merges the small files the flush interval produces, so a day-wide query
    // opens a handful of parquet files rather than one per flush. Needs the
    // engine to quiesce queries around each swap.
    tokio::spawn(Compaction::new(&cfg.data_dir, cfg.compact_interval, engine.clone()).run());

    // Alert rules: loaded from the file once, then held in a shared lock the
    // API mutates and the checker reads. A corrupt file is fatal — see
    // `alerts::load` — because silently starting with no rules would drop every
    // operator-configured alert the moment the JSON got truncated.
    let alerts_file = cfg.alerts_file.clone();
    let alerts = match alerts::load(std::path::Path::new(&alerts_file)) {
        Ok(rules) => {
            tracing::info!(
                file = %alerts_file,
                count = rules.len(),
                "loaded alert rules",
            );
            Arc::new(tokio::sync::RwLock::new(rules))
        }
        Err(e) => panic!(
            "cannot load alert rules from {alerts_file}: {e} — refusing to start with an \
             empty set, which would silently drop every configured alert",
        ),
    };

    // The checker reads the same engine the API does. Cloned here because
    // `engine` moves into `ApiState` below.
    let checker_engine = engine.clone();
    // A per-host collector's rules are fleet state, evaluated once for the
    // whole fleet (`alerts::fleet_evaluator`); otherwise this collector's own.
    let host_scope = cfg.scope == config::Scope::Host;
    if !host_scope {
        tokio::spawn(alerts::checker(checker_engine.clone(), alerts.clone()));
    }

    // A collector that holds only its own host's share answers fleet-wide
    // queries by asking the other members for theirs (see `shards`).
    let monitor = Arc::new(shards::Shards::new(
        &cfg.applb_url,
        cfg.applb_user.clone(),
        cfg.applb_password.clone(),
        cfg.applb_token.clone(),
        cfg.shard_timeout,
    ));
    let shards = host_scope.then(|| {
        tokio::spawn(monitor.clone().run(cfg.poll_interval));
        monitor.clone()
    });
    let (minutes, ticks) = tokio::sync::watch::channel(0i64);
    let fleet_rules = shards.as_ref().map(|shards| {
        let rules = Arc::new(alerts::FleetRules::new(shards.clone()));
        tokio::spawn(alerts::keep_fleet_rules(
            rules.clone(),
            alerts.clone(),
            std::path::PathBuf::from(&alerts_file),
        ));
        tokio::spawn(alerts::fleet_evaluator(
            checker_engine.clone(),
            shards.clone(),
            rules.clone(),
            alerts.clone(),
            cfg.flush_interval,
            minutes,
        ));
        rules
    });
    let api_state = ApiState {
        engine,
        sink: sink.clone(),
        api_token: cfg.api_token.clone().map(Arc::new),
        buffered,
        flush_secs: cfg.flush_interval.as_secs(),
        retain_days: cfg.retain_days,
        live: live_rx,
        stale_after_secs: cfg.poll_interval.as_secs().saturating_mul(3).max(15),
        ui_cookies: Arc::new(crate::heyo_ui::CookieConfig::from_env("APP_OBS")),
        alerts: alerts.clone(),
        alerts_file: alerts_file.clone(),
        directory,
        shards,
        fleet_rules,
        monitor: Some(monitor),
    };
    tokio::spawn(api::monitor::run(api_state.clone(), ticks));
    let api_addr = cfg.api_addr.clone();
    tokio::spawn(async move {
        match tokio::net::TcpListener::bind(&api_addr).await {
            Ok(listener) => {
                tracing::info!(addr = %api_addr, "api listening");
                let mut routes = api::router(api_state);
                if let Some(ingest) = shared_ingest {
                    routes = routes.merge(ingest);
                }
                if let Err(e) = axum::serve(listener, routes).await {
                    tracing::error!(error = %e, "api server stopped");
                }
            }
            Err(e) => tracing::error!(addr = %api_addr, error = %e, "api failed to bind"),
        }
    });

    shutdown_signal().await;
    tracing::info!("shutting down; flushing buffered records");

    // Signal the drain loop explicitly rather than relying on the queue closing.
    // The sink is cloned into the ingest, syslog, poller, and API tasks, all of
    // which are still running here, so dropping this one closes nothing — the
    // loop would wait for senders that never go away and the flush would be lost
    // to the timeout.
    let _ = shutdown_tx.send(());
    drop(sink);

    match tokio::time::timeout(std::time::Duration::from_secs(30), drain).await {
        Ok(Ok(())) => tracing::info!("flushed cleanly"),
        Ok(Err(e)) => tracing::error!(error = %e, "drain task failed"),
        Err(_) => tracing::error!("timed out flushing; some buffered records were lost"),
    }
}

/// Move records from the queue into the writer, flushing on age as well as size.
///
/// Runs as one task so the writer needs no synchronisation. The file work is
/// synchronous, so it happens inside `block_in_place` — without that, a parquet
/// flush would stall an executor thread that is also serving ingest requests.
async fn drain(
    mut rx: mpsc::Receiver<Queued>,
    mut writer: Journal,
    flush_interval: Duration,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) {
    // Ticks at least as often as the shortest per-table interval, or a security
    // partition would wait for the general one regardless.
    let mut ticker = tokio::time::interval(flush_interval.min(store::writer::SECURITY_FLUSH));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut batch = Vec::with_capacity(DRAIN_BATCH);

    loop {
        tokio::select! {
            received = rx.recv_many(&mut batch, DRAIN_BATCH) => {
                if received == 0 {
                    break; // every sender is gone
                }
                write_batch(&mut writer, &mut batch);
            }
            _ = ticker.tick() => {
                tokio::task::block_in_place(|| {
                    if let Err(e) = writer.flush_expired() {
                        tracing::error!(error = %e, "periodic flush failed");
                    }
                });
            }
            _ = &mut shutdown => break,
        }
    }

    // Take whatever is already queued before flushing. `try_recv` rather than
    // `recv`, so a producer still racing to send can't hold shutdown open.
    rx.close();
    let mut remaining = 0;
    while let Ok(record) = rx.try_recv() {
        batch.push(record);
        remaining += 1;
        if batch.len() >= DRAIN_BATCH {
            write_batch(&mut writer, &mut batch);
        }
    }
    write_batch(&mut writer, &mut batch);
    if remaining > 0 {
        tracing::info!(records = remaining, "drained queue on shutdown");
    }

    tokio::task::block_in_place(|| match writer.flush_all() {
        Ok(n) => tracing::info!(partitions = n, "final flush complete"),
        Err(e) => tracing::error!(error = %e, "final flush failed"),
    });
}

/// Push a batch into the writer, emptying it.
///
/// Wrapped in `block_in_place` because everything below here is synchronous file
/// work; without it a parquet flush would stall an executor thread that is also
/// serving ingest requests.
fn write_batch(writer: &mut Journal, batch: &mut Vec<Queued>) {
    if batch.is_empty() {
        return;
    }
    tokio::task::block_in_place(|| {
        if let Err(e) = writer.commit(batch) {
            tracing::error!(error = %e, "ingest batch not confirmed");
        }
    });
}

use std::time::Duration;

/// Resolve on SIGTERM (what a supervisor sends) or Ctrl-C (what a terminal does).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
