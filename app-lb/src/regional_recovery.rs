//! A cold gateway may attest predecessor process exit, never inferred drain.
//! The controller lock excludes an old manager; surviving forwarding workers
//! must also be gone. No signal, timeout, or empty counter is used as proof.
use std::{collections::HashSet, path::PathBuf, sync::OnceLock};
use std::os::unix::ffi::OsStrExt;
use serde::{Deserialize, Serialize};

struct Startup {
    predecessors: Vec<(u32,u64)>,
    boots: HashSet<String>,
    manager_start: u64,
}
static STARTUP: OnceLock<Startup> = OnceLock::new();

fn process(pid: u32) -> Result<Option<(u64, bool)>, String> {
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let fields: Vec<_> = stat.get(stat.rfind(')').ok_or("invalid process identity")?+2..)
        .ok_or("invalid process identity")?.split_whitespace().collect();
    Ok(Some((fields.get(19).ok_or("process start missing")?.parse().map_err(|_| "invalid process start")?,
        fields.first() == Some(&"Z"))))
}

/// Called only while both manager locks are held, before serving or reloading
/// deployments. Runtime-only boot identities are deliberately not persisted.
pub fn initialize(registry: &crate::registry::Registry, workers: PathBuf, exclusive: bool) {
    if !exclusive { return; }
    let result=(|| -> Result<Startup,String> {
        let (manager_start,false)=process(std::process::id())?.ok_or("manager identity missing")? else {
            return Err("manager is not alive".into());
        };
        let workers=workers.canonicalize().map_err(|e|e.to_string())?;
        let mut predecessors=Vec::new();
        // The manager locks are already held: no predecessor can create more
        // workers. Capture all generations, not just worker.json's latest PID.
        for entry in std::fs::read_dir("/proc").map_err(|e|e.to_string())? {
            let entry=entry.map_err(|e|e.to_string())?;
            let Ok(pid)=entry.file_name().to_string_lossy().parse::<u32>() else {continue};
            let Some((start,zombie))=process(pid)? else {continue};
            if zombie {continue;}
            let args=match std::fs::read(entry.path().join("cmdline")) {
                Ok(args)=>args,
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>continue,
                Err(e)=>return Err(e.to_string()),
            };
            let args:Vec<_>=args.split(|b|*b==0).collect();
            if args.get(1)==Some(&&b"--forwarding-worker"[..]) {
                let directory=std::path::Path::new(std::ffi::OsStr::from_bytes(args.get(2).ok_or("worker directory missing")?));
                // Relative paths belong to the worker's cwd, not this manager's.
                // Resolve symlinks too: spelling differences cannot hide workers.
                let directory=entry.path().join("cwd").join(directory).canonicalize();
                let directory=match directory {
                    Ok(directory)=>directory,
                    Err(_) if process(pid)?.is_none_or(|(now,zombie)|now!=start || zombie)=>continue,
                    Err(error)=>return Err(error.to_string()),
                };
                if directory!=workers {continue;}
                predecessors.push((pid,start));
            }
        }
        let boots=registry.deployments().values().filter_map(|d|d.regional.as_ref().map(|r|r.boot_id.clone())).collect();
        Ok(Startup {predecessors,boots,manager_start})
    })();
    match result {
        Ok(startup)=>{let _=STARTUP.set(startup);},
        Err(error)=>tracing::warn!(%error,"regional cold recovery disabled: predecessor inventory unavailable"),
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub struct Request {
    pub operation_id: String,
    pub prior_boot_id: String,
    pub replacement_boot_id: String,
    pub challenge: String,
    pub service_id: String,
    pub admission: serde_json::Value,
}

pub fn attest(router: &crate::regional::Router, request: &Request) -> Result<serde_json::Value, String> {
    let startup = STARTUP.get().ok_or("exclusive startup fencing unavailable")?;
    if request.operation_id.is_empty() || request.challenge.len()!=64
        || !request.challenge.bytes().all(|b| b.is_ascii_hexdigit())
        || request.prior_boot_id == request.replacement_boot_id || request.replacement_boot_id != router.boot_id
        || !startup.boots.contains(&router.boot_id) || startup.boots.contains(&request.prior_boot_id) {
        return Err("recovery must address a cold startup replacement of an earlier manager".into());
    }
    if !router.is_cold() { return Err("recovery gateway already has routing authority".into()); }
    // Unknown /proc state is not process exit. PID reuse is distinguished by
    // the captured kernel start time; a zombie cannot forward requests.
    for &(pid,start) in &startup.predecessors {
        if process(pid)?.is_some_and(|(now,zombie)|now==start && !zombie) {
            return Err("predecessor forwarding worker is still alive".into());
        }
    }
    let kernel_boot=std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e|e.to_string())?;
    Ok(serde_json::json!({"protocolVersion":1,"request":request,"gatewayBootId":router.boot_id,
        "managerPid":std::process::id(),"managerStart":startup.manager_start,"kernelBootId":kernel_boot.trim(),
        "predecessorWorkersExited":true}))
}
