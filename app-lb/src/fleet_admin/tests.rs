use super::*;

/// One host's heartbeat report: its facts and its capacity, written together.
type Report = (HostFacts, crate::fleet_pg::Capacity);

fn row(host: &str, state: &str, report: Option<Report>) -> HostRow {
    HostRow {
        host: host.into(),
        address: Some(format!("{host}.example")),
        state: state.into(),
        boot_id: "b".into(),
        age_secs: 0.0,
        capacity: report.as_ref().map(|r| r.1),
        facts: report.map(|r| r.0),
    }
}

/// A report saying the host boots `drivers` and has `free` MiB free.
fn facts(drivers: &[&str], free: u64) -> Option<Report> {
    Some((
        HostFacts {
            drivers: Some(drivers.iter().map(|d| d.to_string()).collect()),
            ..Default::default()
        },
        crate::fleet_pg::Capacity { cpus: 8, mem_total_mb: 1_000, mem_free_mb: free, full: false },
    ))
}

#[test]
fn calls_are_classified_by_what_they_act_on() {
    let get = Method::GET;
    let post = Method::POST;
    assert_eq!(classify(&get, "/deployments", None), Route::List);
    assert_eq!(classify(&post, "/deployments", None), Route::Register);
    assert_eq!(classify(&get, "/metrics", Some("summary=true")), Route::Metrics);
    assert_eq!(
        classify(&get, "/metrics", Some("scope=host")),
        Route::Local,
        "one member's own answer"
    );
    assert_eq!(classify(&get, "/metrics", Some("summary=true&scope=host")), Route::Local);
    assert_eq!(classify(&get, "/metrics", Some("scope=fleet")), Route::Metrics);
    assert_eq!(
        classify(&get, "/deployments/web", None),
        Route::Deployment { id: "web".into(), vm: None, owner: None, body_vm: false }
    );
    assert_eq!(
        classify(&Method::DELETE, "/deployments/web/vms/sb-1", None),
        Route::Deployment { id: "web".into(), vm: Some("sb-1".into()), owner: None, body_vm: false }
    );
    // A VM's log stream runs where the VM does (app-obs tails another
    // member's VMs this way).
    assert_eq!(
        classify(&get, "/deployments/web/vms/sb-1/logs/stream", Some("backlog=1000")),
        Route::Deployment { id: "web".into(), vm: Some("sb-1".into()), owner: None, body_vm: false }
    );
    assert_eq!(
        classify(&get, "/deployments/web/shell", Some("cols=80&sandbox_id=sb-2")),
        Route::Deployment { id: "web".into(), vm: Some("sb-2".into()), owner: None, body_vm: false }
    );
    assert_eq!(
        classify(&post, "/deployments/web/exec", None),
        Route::Deployment { id: "web".into(), vm: None, owner: None, body_vm: true }
    );
    assert_eq!(
        classify(&get, "/deployments/web/operations/us5~op_1", None),
        Route::Deployment { id: "web".into(), vm: None, owner: Some("us5".into()), body_vm: false }
    );
    assert_eq!(classify(&get, "/jobs/us4~job-1", None), Route::Owned(Some("us4".into())));
    assert_eq!(
        classify(&get, "/fleet/obs/us5/api/deployments/web/logs", Some("window=1h")),
        Route::Owned(Some("us5".into())),
        "answered by the member it names"
    );
    assert_eq!(classify(&post, "/fleet/obs/us5/api/fleet", None), Route::Local, "reads only");
    assert_eq!(classify(&get, "/fleet/obs/us5", None), Route::Local);
    assert_eq!(classify(&get, "/jobs/job-1", None), Route::Owned(None), "an old id is local");
    assert_eq!(classify(&Method::PUT, "/transfers/us5~abc", None), Route::Owned(Some("us5".into())));
    assert_eq!(classify(&get, "/api/plugins/ci/runs", None), Route::Plugin("ci".into()));
    assert_eq!(classify(&get, "/api/plugins/ci/machine/x", None), Route::Plugin("ci".into()));
    assert_eq!(classify(&Method::PUT, "/namespaces/a/plugins/pg", None), Route::Plugin("pg".into()));
    assert_eq!(classify(&get, "/namespaces/a/plugins/pg", None), Route::Local, "the record is fleet state");
    assert_eq!(classify(&get, "/namespaces/a/plugins/pg/dbs", None), Route::Plugin("pg".into()));
    for local in ["/namespaces", "/secrets", "/tokens", "/fleet-hosts", "/healthz", "/api/plugins"] {
        assert_eq!(classify(&get, local, None), Route::Local, "{local}");
    }
}

#[test]
fn scoped_ids_name_their_host_and_old_ones_name_none() {
    assert_eq!(owner_of("us5~op_00ff"), Some("us5"));
    assert_eq!(owner_of("us-5.a_b~x"), Some("us-5.a_b"));
    assert_eq!(owner_of("op_00ff"), None);
    assert_eq!(owner_of("us5~"), None);
    assert_eq!(owner_of("bad host~x"), None);
    // `scoped` is unchanged until a host is named, which a test never does:
    // the id formats every other test pins stay as they are.
    assert_eq!(scoped("op_1".into()), "op_1");
}

/// `choose_home_with` at `n` evenly spaced draws: how often each host wins.
fn draws(
    me: &str,
    members: &[HostRow],
    driver: &str,
    recent: &HashMap<String, u32>,
    n: u32,
) -> std::collections::BTreeMap<String, u32> {
    let mut wins = std::collections::BTreeMap::new();
    for i in 0..n {
        let pick = (f64::from(i) + 0.5) / f64::from(n);
        let home = choose_home_with(me, members, driver, false, recent, pick).unwrap();
        *wins.entry(home).or_insert(0) += 1;
    }
    wins
}

fn with_vms(mut r: Option<Report>, vms: u32) -> Option<Report> {
    if let Some((f, _)) = r.as_mut() {
        f.vm_count = Some(vms);
    }
    r
}

#[test]
fn placement_draws_capable_hosts_by_room_and_never_an_incapable_one() {
    let none = HashMap::new();
    let members = vec![
        row("us1", "active", facts(&["libvirt"], 900)),
        row("us4", "active", facts(&["firecracker", "kvm"], 10)),
        row("us5", "active", facts(&["firecracker", "kvm"], 50)),
        row("us6", "active", None),
    ];
    // In proportion to free memory: us4 10 of 60, us5 50 of 60.
    let wins = draws("us4", &members, "firecracker", &none, 600);
    assert_eq!(wins.get("us4"), Some(&100), "{wins:?}");
    assert_eq!(wins.get("us5"), Some(&500), "{wins:?}");
    assert_eq!(wins.len(), 2, "never us1 (libvirt only) or us6 (no facts): {wins:?}");
    assert_eq!(draws("us4", &members, "libvirt", &none, 50).keys().collect::<Vec<_>>(), ["us1"]);
    // A draining host is never chosen, however roomy.
    let mut draining = members.clone();
    draining[2].state = "draining".into();
    assert_eq!(draws("us4", &draining, "firecracker", &none, 50).keys().collect::<Vec<_>>(), ["us4"]);
    // Nobody says lxc; the receiving host says it cannot either.
    assert!(choose_home("us4", &members, "lxc", false).is_err());
    // A host with no facts keeps today's rule: it takes what nobody claims.
    assert_eq!(choose_home("us6", &members, "lxc", false).unwrap(), "us6");
    // A member with no address takes no hops, so is not chosen for others.
    let mut unreachable = members.clone();
    unreachable[2].address = None;
    assert_eq!(draws("us4", &unreachable, "firecracker", &none, 50).keys().collect::<Vec<_>>(), ["us4"]);
    // The draw's edges stay on capable hosts.
    for pick in [0.0, 1.0, -3.0, 7.0] {
        let home = choose_home_with("us4", &members, "firecracker", false, &none, pick).unwrap();
        assert!(home == "us4" || home == "us5", "{pick}: {home}");
    }
}

/// The fleet as it stood when this rule was written: the biggest host
/// already runs most VMs. Free memory alone would keep sending it more;
/// dividing by its VM count sends new pools to the emptier hosts first, but
/// never shuts the big one out.
#[test]
fn placement_spreads_pools_away_from_a_host_that_already_runs_many_vms() {
    let fc = &["firecracker"];
    let members = vec![
        row("us1", "active", with_vms(facts(fc, 50_000), 6)),
        row("us4", "active", with_vms(facts(fc, 80_000), 4)),
        row("us5", "active", with_vms(facts(fc, 100_000), 70)),
    ];
    let wins = draws("us5", &members, "firecracker", &HashMap::new(), 1000);
    let (us1, us4, us5) = (wins["us1"], wins["us4"], wins["us5"]);
    assert!(us4 > us1 && us1 > us5 && us5 > 0, "{wins:?}");
    assert!(us5 < 100, "the busy host takes few new pools: {wins:?}");
}

/// Homes chosen moments ago count as VMs there until the hosts' own reports
/// catch up, so a burst of registrations spreads out.
#[test]
fn recent_placements_weigh_like_running_vms() {
    let fc = &["firecracker"];
    let members = vec![
        row("us1", "active", with_vms(facts(fc, 1_000), 0)),
        row("us4", "active", with_vms(facts(fc, 1_000), 0)),
    ];
    let even = draws("us4", &members, "firecracker", &HashMap::new(), 100);
    assert_eq!((even["us1"], even["us4"]), (50, 50));
    let recent = HashMap::from([("us4".to_string(), 3)]);
    let after = draws("us4", &members, "firecracker", &recent, 100);
    assert_eq!((after["us1"], after["us4"]), (80, 20), "1000/1 against 1000/4");
}

fn builder(r: Option<Report>, builds: Option<bool>) -> Option<Report> {
    let mut r = r;
    if let Some((f, _)) = r.as_mut() {
        f.builds_images = builds;
    }
    r
}

/// A spec with a `build` block is never homed on a host that says it cannot
/// build images, however roomy: every build there would fail at the Docker
/// check (the csvimport-admin report, 2026-12-04, homed on us1).
#[test]
fn a_spec_that_builds_is_homed_only_where_images_can_be_built() {
    let fc = &["firecracker"];
    let members = vec![
        row("us1", "active", builder(with_vms(facts(fc, 900_000), 0), Some(false))),
        row("us4", "active", builder(with_vms(facts(fc, 1_000), 50), Some(true))),
        row("us5", "active", builder(with_vms(facts(fc, 1_000), 50), None)),
    ];
    let none = HashMap::new();
    for i in 0..100 {
        let pick = (f64::from(i) + 0.5) / 100.0;
        assert_eq!(choose_home_with("us5", &members, "firecracker", true, &none, pick).unwrap(), "us4", "{pick}");
    }
    // Without a build block, us1's room wins most draws as before.
    let wins = draws("us5", &members, "firecracker", &none, 100);
    assert!(wins["us1"] > 90, "{wins:?}");

    // Nobody says yes: the receiving host keeps it unless it says no.
    let unknown = vec![
        row("us1", "active", builder(facts(fc, 900), Some(false))),
        row("us5", "active", builder(facts(fc, 900), None)),
    ];
    assert_eq!(choose_home("us5", &unknown, "firecracker", true).unwrap(), "us5");
    let e = choose_home("us1", &unknown, "firecracker", true).unwrap_err();
    assert!(e.contains("build images"), "{e}");

    // An explicit home that cannot build is refused before registration.
    let pinned = |home: &str| json!({"mode": "pinned", "home": home});
    let e = check_explicit("us5", &members, &pinned("us1"), "firecracker", true).unwrap_err();
    assert!(e.contains("us1") && e.contains("Docker"), "{e}");
    assert_eq!(check_explicit("us5", &members, &pinned("us1"), "firecracker", false).unwrap(), "us1");
    assert_eq!(check_explicit("us5", &members, &pinned("us5"), "firecracker", true).unwrap(), "us5", "unknown is not no");
}

#[test]
fn docker_is_found_on_path_and_only_as_an_executable_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("applb-docker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = std::ffi::OsString::from(dir.as_os_str());
    let system = ["/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker"].iter().any(|p| std::path::Path::new(p).exists());
    if !system {
        assert!(!docker_on(Some(&path)), "an empty PATH dir has no docker");
        std::fs::write(dir.join("docker"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(dir.join("docker"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!docker_on(Some(&path)), "not executable");
    }
    std::fs::write(dir.join("docker"), b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(dir.join("docker"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(docker_on(Some(&path)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_a_non_null_build_block_counts_as_building() {
    assert!(spec_builds(&json!({"build": {"repo": "r"}})));
    assert!(!spec_builds(&json!({"build": null})));
    assert!(!spec_builds(&json!({"vm": {}})));
}

#[test]
fn an_explicit_placement_is_checked_against_what_members_boot() {
    let members = vec![
        row("us1", "active", facts(&["libvirt"], 1)),
        row("us4", "active", facts(&["firecracker"], 1)),
        row("us6", "active", None),
    ];
    let pinned = |home: &str| json!({"mode": "pinned", "home": home});
    assert_eq!(check_explicit("us4", &members, &pinned("us1"), "libvirt", false).unwrap(), "us1");
    assert!(check_explicit("us4", &members, &pinned("us4"), "libvirt", false).unwrap_err().contains("us4"));
    assert_eq!(check_explicit("us4", &members, &pinned("us6"), "libvirt", false).unwrap(), "us6", "unknown is not no");
    let spread = json!({"mode": "spread"});
    let e = check_explicit("us4", &members, &spread, "firecracker", false).unwrap_err();
    assert!(e.contains("us1") && !e.contains("us6"), "{e}");
    let subset = json!({"mode": "spread", "hosts": ["us4", "us6"]});
    assert_eq!(check_explicit("us4", &members, &subset, "firecracker", false).unwrap(), "us4");
}

/// A host whose daemon just refused a create for capacity is `full`: it is
/// passed over for new pools however much memory it reports, as the spread
/// split passes it over for new replicas.
#[test]
fn a_full_host_is_not_chosen_as_a_home() {
    let mut members = vec![
        row("us1", "active", facts(&["firecracker"], 900)),
        row("us4", "active", facts(&["firecracker"], 100)),
    ];
    let none = HashMap::new();
    let wins = draws("us4", &members, "firecracker", &none, 100);
    assert_eq!((wins["us1"], wins["us4"]), (90, 10));
    members[0].capacity.as_mut().unwrap().full = true;
    assert_eq!(choose_home("us4", &members, "firecracker", false).unwrap(), "us4");
    // A capable host whose capacity is unknown ranks after every known one,
    // but is still chosen over nobody.
    members[1].capacity = None;
    assert_eq!(choose_home("us4", &members, "firecracker", false).unwrap(), "us4");
}

/// One report steers both decisions: the members' capacity, as read from
/// the hosts table, is what the spread split weighs and what placement ranks.
#[test]
fn one_report_steers_both_the_spread_split_and_the_home() {
    let members = vec![
        row("us1", "active", facts(&["firecracker"], 800)),
        row("us4", "active", facts(&["firecracker"], 200)),
    ];
    let mut big = members.clone();
    big[0].capacity.as_mut().unwrap().mem_total_mb = 3_000;
    let capacity: std::collections::HashMap<String, crate::fleet_pg::Capacity> =
        big.iter().filter_map(|m| m.capacity.map(|c| (m.host.clone(), c))).collect();
    let policy = crate::config::ScalingPolicy { min_replicas: 4, max_replicas: 8, warm_pool: 0, ..Default::default() };
    let split: std::collections::HashMap<String, u32> =
        crate::fleet_placement::assign(&policy, &["us1", "us4"], &[], None, Some(&capacity)).into_iter().collect();
    assert_eq!(split["us1"], 3, "weighted by total memory: 3000 vs 1000");
    assert_eq!(split["us4"], 1);
    let wins = draws("us4", &big, "firecracker", &HashMap::new(), 100);
    assert_eq!((wins["us1"], wins["us4"]), (80, 20), "drawn by free memory: 800 vs 200");
    // Without a report from every eligible host, the split is the even one.
    let mut partial = capacity.clone();
    partial.remove("us4");
    let even: std::collections::HashMap<String, u32> =
        crate::fleet_placement::assign(&policy, &["us1", "us4"], &[], None, Some(&partial)).into_iter().collect();
    assert_eq!((even["us1"], even["us4"]), (2, 2));
}

#[test]
fn lists_merge_by_deployment_and_fold_a_spread_ones_vms() {
    let mine = json!([
        {"spec": {"id": "a"}, "ready": 1, "vms": [{"sandbox_id": "x"}]},
        {"spec": {"id": "s", "placement": {"mode": "spread"}}, "ready": 1, "pending": 0, "total_in_flight": 2,
         "desired_replicas": 1, "vms": [{"sandbox_id": "s1"}]},
    ]);
    let theirs = vec![(
        "us5".to_string(),
        json!([
            {"spec": {"id": "b"}, "ready": 0, "vms": []},
            {"spec": {"id": "s", "placement": {"mode": "spread"}}, "ready": 2, "pending": 1, "total_in_flight": 3,
             "desired_replicas": 2, "vms": [{"sandbox_id": "s2"}, {"sandbox_id": "s3"}]},
        ]),
    )];
    let merged = merge_lists("us4", mine, theirs);
    let list = merged.as_array().unwrap();
    assert_eq!(list.iter().map(|d| d["spec"]["id"].as_str().unwrap()).collect::<Vec<_>>(), ["a", "b", "s"]);
    assert_eq!(list[0]["host"], "us4");
    assert_eq!(list[1]["host"], "us5");
    let s = &list[2];
    assert_eq!(s["hosts"], json!(["us4", "us5"]));
    assert_eq!(s["ready"], 3);
    assert_eq!(s["pending"], 1);
    assert_eq!(s["desired_replicas"], 3);
    let vms: Vec<(&str, &str)> = s["vms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["sandbox_id"].as_str().unwrap(), v["host"].as_str().unwrap()))
        .collect();
    assert_eq!(vms, [("s1", "us4"), ("s2", "us5"), ("s3", "us5")]);
}

#[test]
fn metrics_merge_counts_and_say_what_is_missing() {
    let mine = json!({"host": {"cpu_count": 8}, "fleet": {"deployments": 1, "ready": 2}, "matched": 1,
        "tracked_deployments": 1, "deployments": [{"id": "a"}], "host_sandboxes": [{"sandbox_id": "h1"}]});
    let theirs = vec![("us5".to_string(), json!({"host": {"cpu_count": 4}, "fleet": {"deployments": 2, "ready": 1},
        "matched": 2, "tracked_deployments": 2, "deployments": [{"id": "b"}, {"id": "a"}], "host_sandboxes": []}))];
    let m = merge_metrics("us4", mine, theirs, &["us6".to_string()]);
    assert_eq!(m["fleet"]["deployments"], 3);
    assert_eq!(m["fleet"]["ready"], 3);
    assert_eq!(m["matched"], 2, "b added; a is listed once");
    assert_eq!(m["deployments"][1], json!({"id": "b", "host": "us5"}));
    assert_eq!(m["deployments"][0]["hosts"], json!(["us4", "us5"]));
    assert_eq!(m["host_sandboxes"][0]["host"], "us4");
    assert_eq!(m["members"][1]["usage"]["cpu_count"], 4);
    assert_eq!(m["partial"], true);
    assert_eq!(m["hosts_unreachable"], json!(["us6"]));
}

#[test]
fn facts_list_spread_vms_and_room() {
    let registry = Registry::new(std::env::temp_dir().join(format!("fleet-admin-facts-{}.json", std::process::id())));
    registry.upsert(
        serde_json::from_value(json!({"id": "s", "routes": [], "vm": {"driver": "firecracker", "port": 8080},
            "placement": {"mode": "spread"}}))
        .unwrap(),
    );
    registry.get("s").unwrap().mutate_state(|st| st.suspended.push("sb-9".into()));
    registry.upsert(
        serde_json::from_value(json!({"id": "p", "routes": [], "vm": {"driver": "firecracker", "port": 8080}})).unwrap(),
    );
    registry.get("p").unwrap().mutate_state(|st| st.suspended.push("sb-1".into()));
    let usage = crate::metrics::HostUsageSnapshot {
        available: true,
        cpu_count: 8,
        cpu_percent: 25.0,
        memory_total_bytes: 100,
        memory_used_bytes: 40,
        sampled_at_ms: 1,
    };
    let f = super::facts(&registry, &usage, Some(vec!["firecracker".into()]), Some(true));
    assert_eq!(f.vcpus_free, Some(6.0));
    assert_eq!(f.vms.get("sb-9").map(String::as_str), Some("s"));
    assert!(!f.vms.contains_key("sb-1"), "a pinned deployment's VMs are at its home");
}

/// A spread deployment that us4 (me) does not run, reported by us5 then us6:
/// listed under the hosts that run it, never under the host that merged.
#[test]
fn a_duplicate_is_listed_under_the_hosts_that_answered_for_it() {
    let mine = json!({"deployments": [{"id": "a"}], "matched": 1});
    let theirs = vec![
        ("us5".to_string(), json!({"deployments": [{"id": "s"}]})),
        ("us6".to_string(), json!({"deployments": [{"id": "s"}]})),
    ];
    let m = merge_metrics("us4", mine, theirs, &[]);
    let s = m["deployments"].as_array().unwrap().iter().find(|d| d["id"] == "s").unwrap();
    assert_eq!(s["host"], "us5");
    assert_eq!(s["hosts"], json!(["us5", "us6"]));

    // The same in a listing, where neither entry was tagged spread.
    let merged = merge_lists(
        "us4",
        json!([]),
        vec![
            ("us5".to_string(), json!([{"spec": {"id": "t"}, "ready": 1}])),
            ("us6".to_string(), json!([{"spec": {"id": "t"}, "ready": 2}])),
        ],
    );
    assert_eq!(merged[0]["hosts"], json!(["us5", "us6"]));
    assert_eq!(merged[0]["ready"], 3);
}

/// A spread deployment's VMs on every member are in the merged `/metrics`,
/// each one on another member tagged with it — what app-obs reads to tail a
/// VM's logs through the member that runs it.
#[test]
fn metrics_list_a_spread_deployments_vms_on_every_member() {
    let mine = json!({"deployments": [{"id": "s", "vms": [{"sandbox_id": "sb-1"}]}], "matched": 1});
    let theirs = vec![
        ("us5".to_string(), json!({"deployments": [{"id": "s", "vms": [{"sandbox_id": "sb-2"}]}]})),
        ("us6".to_string(), json!({"deployments": [{"id": "s", "vms": [{"sandbox_id": "sb-3"}, {"sandbox_id": "sb-4"}]}]})),
    ];
    let m = merge_metrics("us4", mine, theirs, &[]);
    assert_eq!(m["deployments"].as_array().unwrap().len(), 1, "listed once");
    let s = &m["deployments"][0];
    assert_eq!(s["host"], "us4");
    assert_eq!(s["hosts"], json!(["us4", "us5", "us6"]));
    assert_eq!(
        s["vms"],
        json!([
            {"sandbox_id": "sb-1"},
            {"sandbox_id": "sb-2", "host": "us5"},
            {"sandbox_id": "sb-3", "host": "us6"},
            {"sandbox_id": "sb-4", "host": "us6"},
        ]),
        "this host's VM is untagged (the entry's host); the others name theirs",
    );
    assert_eq!(m["matched"], 1);
}

/// `lxc` runs through Incus, which heyvmd never lists: a host with Incus
/// says so itself, and then places lxc pools.
#[test]
fn a_host_with_incus_publishes_lxc_and_receives_lxc_pools() {
    assert_eq!(with_lxc(vec!["firecracker".into()], true), ["firecracker", "lxc"]);
    assert_eq!(with_lxc(vec!["firecracker".into()], false), ["firecracker"]);
    assert_eq!(with_lxc(vec!["lxc".into()], true), ["lxc"], "never listed twice");
    let members = vec![
        row("us4", "active", facts(&["firecracker", "lxc"], 10)),
        row("us5", "active", facts(&["firecracker"], 50)),
    ];
    assert_eq!(choose_home("us4", &members, "lxc", false).unwrap(), "us4");
}

/// A member's answer is refused as it streams past the cap, whether or not
/// it declared its length.
#[tokio::test]
async fn an_oversized_answer_is_refused_without_holding_it_all() {
    use axum::{Router, routing::get};
    let app = Router::new()
        .route("/sized", get(|| async { vec![b'x'; 4096] }))
        .route("/chunked", get(|| async {
            let chunks = (0..8).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b'y'; 1024])));
            Body::from_stream(futures::stream::iter(chunks))
        }))
        .route("/small", get(|| async { "ok" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let get = |p: &str| reqwest::get(format!("{base}{p}"));
    assert!(read_capped(get("/sized").await.unwrap(), 1024).await.is_err());
    assert!(read_capped(get("/chunked").await.unwrap(), 2048).await.is_err());
    assert_eq!(read_capped(get("/small").await.unwrap(), 1024).await.unwrap(), b"ok");
    server.abort();
}

#[test]
fn a_merged_etag_is_strong_and_follows_the_body() {
    let a = merged_etag(b"[1]");
    assert!(a.starts_with("\"fleet-") && a.ends_with('"'), "{a}");
    assert_eq!(a, merged_etag(b"[1]"));
    assert_ne!(a, merged_etag(b"[2]"));
}
