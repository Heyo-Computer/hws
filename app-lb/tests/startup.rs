//! Starts the real program and waits until it serves.
//!
//! `main` wires everything up before any Tokio runtime exists, so a stray
//! `tokio::spawn` there compiles, passes every unit test and stops app-lb from
//! starting. Nothing here reaches a real daemon, store or network service.

use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct AppLb(Child, tempfile::TempDir);
impl Drop for AppLb {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        // The forwarding worker is built to outlive app-lb, in a process group
        // of its own. This one's control directory is inside the test's.
        let ours = self.1.path().to_string_lossy().into_owned();
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<libc::pid_t>() else { continue };
            let args = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
            let args = String::from_utf8_lossy(&args);
            if args.contains("--forwarding-worker") && args.contains(&ours) {
                // SAFETY: a plain signal to the worker just identified.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }
}

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

fn get(addr: SocketAddr, path: &str) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").ok()?;
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    Some(out)
}

/// Every optional background task that needs no outside service is on.
fn starts(extra: &[(&str, &str)]) {
    let dir = tempfile::tempdir().unwrap();
    let (proxy, admin, nowhere) = (free_addr(), free_addr(), free_addr());
    let log = dir.path().join("log");
    let out = std::fs::File::create(&log).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_app-lb"));
    command
        .env_clear()
        .current_dir(dir.path())
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("APP_LB_INSTANCE_LOCK", dir.path().join("instance.lock"))
        .env("APP_LB_STATE_PATH", dir.path().join("state.json"))
        .env("APP_LB_SECRETS_PATH", dir.path().join("secrets.json"))
        .env("APP_LB_TOKENS_PATH", dir.path().join("tokens.json"))
        .env("APP_LB_GUARD_PATH", dir.path().join("guard.json"))
        .env("APP_LB_ACME_DIR", dir.path().join("acme"))
        .env("APP_LB_BUILD_DIR", dir.path().join("builds"))
        .env("APP_LB_SITES_DIR", dir.path().join("sites"))
        .env("APP_LB_PROXY_ADDR", proxy.to_string())
        .env("APP_LB_ADMIN_ADDR", admin.to_string())
        .env("APP_LB_DAEMON_URL", format!("http://{nowhere}"))
        .env("APP_LB_NATS_URL", format!("nats://{nowhere}"))
        .env("APP_LB_PUBLISH_HOST_IMAGES", "1")
        .envs(extra.iter().copied())
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out);
    let crash_test = extra.is_empty() && cfg!(target_os = "linux");
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let collector = TcpListener::bind("127.0.0.1:0").unwrap();
    if crash_test {
        let state = serde_json::json!([{"id":"held", "routes":[{"path_prefix":"/held"}],
            "health":{"path":null}, "upstreams":[upstream.local_addr().unwrap().to_string()]}]);
        std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();
        command.env("APP_LB_OBS_URL", format!("http://{}", collector.local_addr().unwrap()))
            .env("APP_LB_OBS_EVENTS", "0").env("APP_LB_OBS_TOKEN", "test-only")
            .env("APP_LB_OBS_FLUSH_SECS", "4");
    }
    // Don't leave a POST waiting on the debug binary's SHA calculation.
    let sha = if crash_test {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        let mut binary = std::fs::File::open(env!("CARGO_BIN_EXE_app-lb")).unwrap();
        std::io::copy(&mut binary, &mut hash).unwrap();
        format!("{:x}", hash.finalize())
    } else { String::new() };
    let mut app = AppLb(command.spawn().unwrap(), dir);
    let report = |what: &str| -> ! {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let tail: Vec<_> = text.lines().rev().take(25).collect();
        panic!("{what}\n{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = app.0.try_wait().unwrap() {
            report(&format!("app-lb exited while starting: {status}"));
        }
        // The listener is up and a request crosses the forwarding worker.
        if get(admin, "/healthz").is_some_and(|r| r.starts_with("HTTP/1.1 200"))
            && get(proxy, "/").is_some_and(|r| r.starts_with("HTTP/1.1 "))
        {
            break;
        }
        if Instant::now() > deadline {
            report("app-lb did not serve within a minute");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Services start together; one that panics at once would show up by now.
    std::thread::sleep(Duration::from_secs(1));
    if let Some(status) = app.0.try_wait().unwrap() {
        report(&format!("app-lb exited just after starting: {status}"));
    }
    if std::fs::read_to_string(&log).unwrap().contains("panicked at") {
        report("a part of app-lb panicked while starting");
    }
    if crash_test {
        let record = app.1.path().join("state-worker.d/worker.json");
        let worker = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap()
        };
        let old = worker();
        // Leave one POST unaccepted, six responses queued and one backend
        // still serving when the manager dies. None may depend on its RAM.
        collector.set_nonblocking(true).unwrap();
        let receive = |accept: bool| {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut stream = loop {
                if let Ok((s, _)) = collector.accept() { break std::io::BufReader::new(s); }
                if Instant::now() > deadline { report("no access batch"); }
                std::thread::sleep(Duration::from_millis(10));
            };
            stream.get_ref().set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let headers: Vec<_> = stream.by_ref().lines().map(Result::unwrap)
                .take_while(|s| !s.is_empty()).collect();
            assert!(headers.iter().any(|s| s.eq_ignore_ascii_case("authorization: Bearer test-only")));
            let len = headers.iter().find_map(|s| s.to_lowercase().strip_prefix("content-length: ")?.parse::<usize>().ok()).unwrap();
            let mut body = vec![0; len];
            stream.read_exact(&mut body).unwrap();
            if accept {
                stream.get_mut().write_all(b"HTTP/1.1 202 Accepted\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
            let records = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["records"].as_array().unwrap().clone();
            (stream, records)
        };
        let (mut unavailable, first) = receive(false);
        unavailable.get_mut().write_all(b"HTTP/1.1 503 Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
        let (_unaccepted, interrupted) = receive(false);
        assert_eq!(first, interrupted, "a transient outage must replay the original records");
        assert!(interrupted.iter().any(|r| r["fields"]["path"] == "/"));
        let held = std::thread::spawn(move || get(proxy, "/held?private=secret"));
        upstream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut backend = loop {
            if Instant::now() > deadline { report("held request never arrived"); }
            if let Ok((s, _)) = upstream.accept() {
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut lines = std::io::BufReader::new(&s).lines();
                // A TCP health probe connects without issuing a request.
                let Some(line) = lines.next() else { continue };
                let line = line.unwrap();
                assert!(line.starts_with("GET /held?private=secret "), "{line}");
                assert!(lines.any(|line| line.unwrap().is_empty()));
                break s;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        for i in 0..6 {
            assert!(get(proxy, &format!("/queued/{i}")).unwrap().starts_with("HTTP/1.1 404"));
        }
        let mut held = Some(held);
        for expected in [sha.as_str(), &"0".repeat(64)] {
            app.0.kill().unwrap();
            app.0.wait().unwrap();
            if let Some(held) = held.take() {
                backend.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
                let response = held.join().unwrap().unwrap();
                assert!(response.starts_with("HTTP/1.1 200") && response.ends_with("ok"), "{response:?}");
            }
            let tag = format!("{}:{}:{expected}", old["pid"], old["start_time"]);
            app.0 = command.env("APP_LB_KEEP_WORKER", tag).spawn().unwrap();
            // The journal replays independently of the worker handshake. Reply
            // immediately, or waiting for the proxy can cause a second timeout.
            let mut records = if expected == sha {
                let replay = receive(true).1;
                assert_eq!(replay, interrupted);
                replay
            } else { vec![] };
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if app.0.try_wait().unwrap().is_some() || Instant::now() > deadline {
                    report("manager restart failed");
                }
                if get(admin, "/healthz").is_some_and(|r| r.starts_with("HTTP/1.1 200"))
                    && get(proxy, "/").is_some_and(|r| r.starts_with("HTTP/1.1 404"))
                    && (expected == sha || worker() != old)
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            assert_eq!(worker() == old, expected == sha);
            if expected == sha {
                for marker in ["/after", "/barrier"] {
                    assert!(get(proxy, marker).unwrap().starts_with("HTTP/1.1 404"));
                    let deadline = Instant::now() + Duration::from_secs(20);
                    while !records.iter().any(|r: &serde_json::Value| r["fields"]["path"] == marker) {
                        if Instant::now() > deadline { report("missing access barrier"); }
                        records.extend(receive(true).1);
                    }
                }
                for original in interrupted.iter() {
                    assert_eq!(records.iter().filter(|r| *r == original).count(), 1, "lost or repeated interrupted POST");
                }
                for path in (0..6).map(|i| format!("/queued/{i}")).chain(["/held".into(), "/after".into()]) {
                    let found: Vec<_> = records.iter().filter(|r| r["fields"]["path"] == path).collect();
                    assert_eq!(found.len(), 1, "{path}: {records:?}");
                    let r = found[0];
                    assert_eq!(r["source"], "access");
                    if path == "/held" {
                        assert_eq!(r["deployment"], "held");
                        assert_eq!(r["backend"], upstream.local_addr().unwrap().to_string());
                        assert_eq!(r["fields"]["status"], 200);
                        assert!(!r.to_string().contains("secret"));
                    } else {
                        assert_eq!(r["fields"]["unrouted"], true);
                        assert_eq!(r["fields"]["status"], 404);
                    }
                }
            }
        }
    }
}

#[test]
fn a_single_host_starts() {
    starts(&[]);
}

/// A fleet host runs tasks a single host does not. In a database of its own:
/// the fleet store is one per database and is seeded by its first host.
#[test]
#[ignore = "requires disposable APP_LB_FLEET_TEST_DATABASE_URL"]
fn a_fleet_host_starts() {
    let url = std::env::var("APP_LB_FLEET_TEST_DATABASE_URL").expect("APP_LB_FLEET_TEST_DATABASE_URL");
    let name = format!("startup_{}", std::process::id());
    let sql = |statement: String| {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
            tokio::spawn(connection);
            client.batch_execute(&statement).await.unwrap();
        });
    };
    let mut own = reqwest::Url::parse(&url).unwrap();
    own.set_path(&name);
    sql(format!("CREATE DATABASE {name}"));
    let result = std::panic::catch_unwind(|| {
        starts(&[
            ("APP_LB_FLEET_DATABASE_URL", own.as_str()),
            ("APP_LB_FLEET_HOST", "host-a"),
            ("APP_LB_SECRET_KEY", "a test key that seals nothing real"),
        ])
    });
    sql(format!("DROP DATABASE {name} WITH (FORCE)"));
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
