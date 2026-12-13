//! `reuse: inputs` — take an earlier job's result when its inputs were the same.
//!
//! app-lb's release build takes most of an hour cold, and a submission that
//! changed nothing under `app-lb/` (a rebase onto a trunk that moved elsewhere,
//! a resubmit after an unrelated failure) used to pay it again. A job that opts
//! in is keyed on what it was built from, and a job with the key of an earlier
//! successful one is given that job's result — status, steps, outputs and
//! artifacts — without a VM.
//!
//! # The key
//!
//! Computed here, by the orchestrator, from the run's own source descriptor: the
//! base commit is fetched (shallow), the submitted patch applied to an index,
//! the tree checked against the descriptor's, and every file under the
//! workflow's `on.submit.paths` (plus the workflow file itself) hashed by mode,
//! object id and path. The client's word is never part of it. The job's key
//! adds the repository, namespace, workflow, job key and matrix cell, and the
//! repository's `vars`. Secrets are not part of it: rotating a credential does
//! not change what is built.
//!
//! What the key does *not* see is anything outside the job's declared inputs.
//! `crate::plan` refuses `reuse:` on a job that reads `needs.*` or uses an
//! action other than `ci/upload-artifact`, which are the ways a job reaches
//! past them. `ci.*` values (`ci.sha`, `ci.run_id`) in a reused job are the
//! source job's: a binary built by run A and reused by run B reports A's
//! commit, which is the truth about it. Consumers that check a build's
//! revision ask [`crate::submission::artifact_built`] for it.
//!
//! # Trust
//!
//! Only a job that ran — never one that was itself reused or carried — from a
//! run that may publish (not `validation_only`), in the same repository and
//! namespace, is a source. The release gates check every reused job against its
//! source again ([`sound`]), so a row edited after the fact is refused rather
//! than published.
//!
//! Reuse never fails a job: if the key cannot be computed, the job runs.

use crate::dispatch::Dispatcher;
use crate::plan::{JobPlan, ReusePlan};
use crate::store::{Run, Store};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::BTreeMap;
use std::path::Path;

/// Bumped whenever what goes into a key changes, so old keys stop matching.
const KEY_VERSION: u32 = 1;

/// How long the source fetch may take before the job simply runs.
const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// The SQL condition that `source` (an expression naming a job id) is a
/// sound source for a job whose key is `key` and whose run is `run`: a fresh,
/// complete, successful job with the same key, from a run that may publish, in
/// the same repository and namespace. Shared by the lookup here and by every
/// gate that admits validation evidence, so the two cannot drift.
fn source_check(source: &str, key: &str, run: &str) -> String {
    format!(
        "EXISTS (
    SELECT 1 FROM ci_job d
      JOIN ci_run dr ON dr.id = d.run_id
      JOIN ci_run jr ON jr.id = {run}
     WHERE d.id = {source}
       AND d.input_key IS NOT NULL AND d.input_key = {key}
       AND d.status = 'success' AND d.reused_from IS NULL AND d.carried_from IS NULL
       AND NOT dr.validation_only
       AND dr.namespace = jr.namespace AND dr.repo_id IS NOT DISTINCT FROM jr.repo_id
       AND jsonb_array_length(d.plan->'steps') > 0
       AND (SELECT count(*) FROM ci_step s WHERE s.job_id = d.id AND s.idx >= 0 AND s.status = 'success')
           = jsonb_array_length(d.plan->'steps')
       AND NOT EXISTS (SELECT 1 FROM ci_step s WHERE s.job_id = d.id AND s.idx >= 0 AND s.status <> 'success'))"
    )
}

/// A boolean SQL expression over `j`, the job being judged: true unless it was
/// reused from something that is not a sound source for it.
pub fn sound() -> String {
    format!(
        "(j.reused_from IS NULL OR {})",
        source_check("j.reused_from", "j.input_key", "j.run_id")
    )
}

/// One file the key covers: `(path, mode, object id)`.
type Entry = (String, String, String);

/// Pick the entries of `git ls-tree -r -z --full-tree` output that the key
/// covers: blobs and submodule commits under `globs`, and the workflow file.
fn select_entries(
    ls_tree: &[u8],
    globs: &[String],
    workflow_path: &str,
) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    for record in ls_tree.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let record =
            std::str::from_utf8(record).map_err(|_| "a path in the source is not UTF-8")?;
        let (meta, path) = record
            .split_once('\t')
            .ok_or("unreadable git ls-tree record")?;
        let mut meta = meta.split(' ');
        let (Some(mode), Some(_kind), Some(oid)) = (meta.next(), meta.next(), meta.next()) else {
            return Err("unreadable git ls-tree record".into());
        };
        if path == workflow_path || globs.iter().any(|g| crate::paths::matches(g, path)) {
            out.push((path.to_string(), mode.to_string(), oid.to_string()));
        }
    }
    out.sort();
    Ok(out)
}

/// The digest of the selected entries. Order-independent by construction.
fn inputs_digest(entries: &[Entry]) -> String {
    let mut hash = Sha256::new();
    hash.update(format!("heyo-ci-inputs-v{KEY_VERSION}\0"));
    for (path, mode, oid) in entries {
        hash.update(mode.as_bytes());
        hash.update(b" ");
        hash.update(oid.as_bytes());
        hash.update(b" ");
        hash.update(path.as_bytes());
        hash.update([0]);
    }
    hex::encode(hash.finalize())
}

/// Identifies a set of globs for the per-run cache.
fn paths_id(globs: &[String], workflow_path: &str) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(&(KEY_VERSION, workflow_path, globs)).unwrap_or_default(),
    ))
}

/// The key one job is looked up and recorded under.
fn job_key(run: &Run, plan: &JobPlan, inputs: &str, vars: &BTreeMap<String, String>) -> String {
    let identity = serde_json::json!({
        "version": KEY_VERSION,
        "repo": run.repo_id.as_deref().unwrap_or(&run.repo_url),
        "namespace": run.namespace,
        "workflow": run.workflow_path,
        "job": plan.key,
        "matrix": plan.matrix,
        "inputs": inputs,
        "vars": vars,
    });
    hex::encode(Sha256::digest(
        serde_json::to_vec(&identity).unwrap_or_default(),
    ))
}

async fn git(dir: &Path, env: &[(String, String)], args: &[&str]) -> Result<Vec<u8>, String> {
    let out = tokio::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .output()
        .await
        .map_err(|e| format!("git {}: {e}", args.first().copied().unwrap_or("")))?;
    if !out.status.success() {
        // stderr can echo the remote URL, never the credential: it travels in
        // a config header, which git does not print.
        let stderr = String::from_utf8_lossy(&out.stderr);
        let last = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        return Err(format!(
            "git {} failed: {last}",
            args.first().copied().unwrap_or("")
        ));
    }
    Ok(out.stdout)
}

/// Rebuild the run's submitted tree and digest the files under `globs`.
async fn source_digest(
    repo_url: &str,
    workflow_path: &str,
    descriptor: &crate::trigger::GitPatchSource,
    globs: &[String],
    token: Option<&str>,
) -> Result<String, String> {
    let dir = tempfile::TempDir::new().map_err(|e| format!("create input checkout: {e}"))?;
    let home = tempfile::TempDir::new().map_err(|e| format!("create isolated git home: {e}"))?;
    let home = home.path().to_string_lossy().into_owned();
    let mut env: Vec<(String, String)> = [
        ("HOME", home.as_str()),
        ("XDG_CONFIG_HOME", home.as_str()),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let mut config = vec![("protocol.ext.allow".to_string(), "never".to_string())];
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        use base64::Engine;
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{token}"));
        config.push((
            format!("http.{repo_url}.extraHeader"),
            format!("Authorization: Basic {basic}"),
        ));
    }
    env.push(("GIT_CONFIG_COUNT".into(), config.len().to_string()));
    for (i, (k, v)) in config.into_iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{i}"), k));
        env.push((format!("GIT_CONFIG_VALUE_{i}"), v));
    }
    let base = descriptor.base_revision.as_str();
    if base.len() != 40 || !base.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("source descriptor has no exact base commit".into());
    }
    let d = dir.path();
    git(d, &env, &["init", "--quiet"]).await?;
    git(d, &env, &["remote", "add", "origin", repo_url]).await?;
    git(
        d,
        &env,
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--depth",
            "1",
            "origin",
            base,
        ],
    )
    .await?;
    git(d, &env, &["read-tree", base]).await?;
    let patch = descriptor.patch().map_err(|e| e.to_string())?;
    if !patch.is_empty() {
        let file = d.join(".heyo-ci-input.patch");
        tokio::fs::write(&file, &patch)
            .await
            .map_err(|e| format!("stage patch: {e}"))?;
        // What the job's own checkout runs, minus the working tree.
        git(
            d,
            &env,
            &["apply", "--cached", "--binary", &file.to_string_lossy()],
        )
        .await?;
    }
    let tree = String::from_utf8_lossy(&git(d, &env, &["write-tree"]).await?)
        .trim()
        .to_string();
    if tree != descriptor.target_tree {
        return Err("rebuilt source tree does not match the submitted tree".into());
    }
    let listing = git(d, &env, &["ls-tree", "-r", "-z", "--full-tree", &tree]).await?;
    Ok(inputs_digest(&select_entries(
        &listing,
        globs,
        workflow_path,
    )?))
}

/// The run's input digest under `reuse`, computed once per run and glob set.
async fn run_inputs(
    store: &Store,
    run: &Run,
    reuse: &ReusePlan,
    token: Option<&str>,
) -> Result<String, String> {
    let id = paths_id(&reuse.paths, &run.workflow_path);
    let cached: Option<String> =
        sqlx::query_scalar("SELECT digest FROM ci_run_inputs WHERE run_id=$1 AND paths_sha256=$2")
            .bind(&run.id)
            .bind(&id)
            .fetch_optional(store.pool())
            .await
            .map_err(|e| format!("read input digest: {e}"))?;
    if let Some(digest) = cached {
        return Ok(digest);
    }
    let descriptor = store
        .source_descriptor(&run.id)
        .await
        .map_err(|e| e.to_string())?;
    let digest = tokio::time::timeout(
        FETCH_TIMEOUT,
        source_digest(
            &run.repo_url,
            &run.workflow_path,
            &descriptor,
            &reuse.paths,
            token,
        ),
    )
    .await
    .map_err(|_| "fetching the source to key the job took too long".to_string())??;
    sqlx::query("INSERT INTO ci_run_inputs (run_id, paths_sha256, digest) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind(&run.id)
        .bind(&id)
        .bind(&digest)
        .execute(store.pool())
        .await
        .map_err(|e| format!("record input digest: {e}"))?;
    Ok(digest)
}

/// An earlier job this one may take the result of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub job_id: String,
    pub run_id: String,
}

/// The newest sound source for `key`, other than `job_id` itself. A source
/// whose artifacts are not all content-addressed is passed over: a copied row
/// must name the same bytes, not a path on some runner's disk.
async fn find_source(store: &Store, key: &str, job_id: &str) -> Result<Option<Source>, String> {
    let query = format!(
        "SELECT j.id, j.run_id FROM ci_job j JOIN ci_job me ON me.id = $2
          WHERE j.id <> me.id AND j.reused_from IS NULL AND j.carried_from IS NULL
            AND j.status = 'success' AND j.input_key = $1 AND me.input_key = $1
            AND {sound}
            AND NOT EXISTS (SELECT 1 FROM ci_artifact a WHERE a.job_id = j.id
                AND (a.sink <> 'artifacts' OR a.digest IS NULL))
          ORDER BY j.finished_at DESC NULLS LAST LIMIT 1",
        sound = source_check("j.id", "me.input_key", "me.run_id"),
    );
    let row = sqlx::query(&query)
        .bind(key)
        .bind(job_id)
        .fetch_optional(store.pool())
        .await
        .map_err(|e| format!("look up a reusable job: {e}"))?;
    Ok(row.map(|r| Source {
        job_id: r.get("id"),
        run_id: r.get("run_id"),
    }))
}

/// Give `job_id` the result of `source`: status, outputs, steps (with their
/// logs) and artifacts. Only from `pending`, so a scheduler pass racing this
/// one changes nothing. Returns whether it did.
async fn adopt(store: &Store, job_id: &str, source: &Source) -> Result<bool, String> {
    let mut tx = store.pool().begin().await.map_err(|e| e.to_string())?;
    let row = sqlx::query(
        "UPDATE ci_job j SET status = 'success', outputs = d.outputs, reused_from = d.id,
                error = NULL, started_at = now(), finished_at = now()
           FROM ci_job d
          WHERE j.id = $1 AND d.id = $2 AND j.status = 'pending' AND j.input_key = d.input_key
          RETURNING j.run_id, j.job_key",
    )
    .bind(job_id)
    .bind(&source.job_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| format!("adopt reused result: {e}"))?;
    let Some(row) = row else {
        return Ok(false);
    };
    sqlx::query(
        "INSERT INTO ci_step (id, job_id, idx, name, uses, status, exit_code, log_path, log_bytes, error, started_at, finished_at)
         SELECT $1 || '.' || idx, $1, idx, name, uses, status, exit_code, log_path, log_bytes, error, started_at, finished_at
           FROM ci_step WHERE job_id = $2 AND idx >= 0",
    )
    .bind(job_id)
    .bind(&source.job_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("copy reused steps: {e}"))?;
    sqlx::query(
        "INSERT INTO ci_step_log (step_id, byte_offset, bytes)
         SELECT $1 || '.' || s.idx, l.byte_offset, l.bytes
           FROM ci_step_log l JOIN ci_step s ON s.id = l.step_id
          WHERE s.job_id = $2 AND s.idx >= 0",
    )
    .bind(job_id)
    .bind(&source.job_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("copy reused logs: {e}"))?;
    sqlx::query(
        "INSERT INTO ci_artifact (id, run_id, job_id, name, sink, digest, size_bytes, uri, public_url, step_id)
         SELECT 'reuse-' || md5($1 || '/' || a.id), $3, $1, a.name, a.sink, a.digest, a.size_bytes, a.uri, a.public_url,
                CASE WHEN s.idx IS NULL THEN NULL ELSE $1 || '.' || s.idx END
           FROM ci_artifact a LEFT JOIN ci_step s ON s.id = a.step_id
          WHERE a.job_id = $2",
    )
    .bind(job_id)
    .bind(&source.job_id)
    .bind(row.get::<String, _>("run_id"))
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("copy reused artifacts: {e}"))?;
    let note = format!(
        "reused job {} of run {}: identical inputs (reuse: inputs)",
        source.job_id, source.run_id
    );
    Store::add_event(
        &mut tx,
        &row.get::<String, _>("run_id"),
        Some(job_id),
        Some(&row.get::<String, _>("job_key")),
        None,
        "ci.job.status.v1",
        "success",
        Some(&note),
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(true)
}

/// Key an opted-in job and, when an earlier identical job succeeded, give it
/// that result. `Ok(false)` means "run it": nothing matched. The key is
/// recorded either way, which is what makes a job that does run a source for
/// the next one.
pub async fn try_reuse(
    d: &Dispatcher,
    run_id: &str,
    job_id: &str,
    plan: &JobPlan,
) -> Result<bool, String> {
    let Some(reuse) = &plan.reuse else {
        return Ok(false);
    };
    let run = d
        .store
        .get_run(run_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("run not found")?;
    let environment = plan
        .env
        .get("CI_ENVIRONMENT")
        .cloned()
        .unwrap_or_else(|| "default".into());
    let resolved = d
        .secrets
        .resolve_run(&d.store, &run, &environment)
        .await
        .map_err(|e| format!("resolve repository credential: {e}"))?;
    let token = resolved
        .secrets
        .get("CI_GIT_AUTH_TOKEN")
        .or_else(|| resolved.secrets.get("GITHUB_TOKEN"))
        .map(String::as_str);
    let inputs = run_inputs(&d.store, &run, reuse, token).await?;
    let key = job_key(&run, plan, &inputs, &resolved.vars);
    sqlx::query("UPDATE ci_job SET input_key = $2 WHERE id = $1 AND status = 'pending'")
        .bind(job_id)
        .bind(&key)
        .execute(d.store.pool())
        .await
        .map_err(|e| format!("record input key: {e}"))?;
    let Some(source) = find_source(&d.store, &key, job_id).await? else {
        tracing::info!(run = run_id, job = %plan.key, "reuse: no earlier job with these inputs; building");
        return Ok(false);
    };
    let adopted = adopt(&d.store, job_id, &source).await?;
    if adopted {
        tracing::info!(run = run_id, job = %plan.key, source_run = %source.run_id, source_job = %source.job_id,
            "reuse: identical inputs; took the earlier result");
    }
    Ok(adopted)
}

/// The commit an artifact's bytes were built from: the producing job's run,
/// or, for a reused job, its source's run.
pub async fn built_revision(store: &Store, job_id: &str) -> Result<String, String> {
    sqlx::query_scalar(
        "SELECT r.sha FROM ci_job j JOIN ci_job p ON p.id = COALESCE(j.reused_from, j.id)
           JOIN ci_run r ON r.id = p.run_id WHERE j.id = $1",
    )
    .bind(job_id)
    .fetch_optional(store.pool())
    .await
    .map_err(|e| format!("read built revision: {e}"))?
    .ok_or_else(|| "artifact producer not found".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ls_tree(entries: &[(&str, &str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (mode, oid, path) in entries {
            let kind = if *mode == "160000" { "commit" } else { "blob" };
            out.extend_from_slice(format!("{mode} {kind} {oid}\t{path}").as_bytes());
            out.push(0);
        }
        out
    }

    #[test]
    fn only_declared_inputs_and_the_workflow_are_keyed() {
        let listing = ls_tree(&[
            ("100644", "aaa", "app-lb/src/main.rs"),
            ("100644", "bbb", "ci/src/main.rs"),
            ("100644", "ccc", ".ci/workflows/app-lb.yml"),
            ("100644", "ddd", ".ci/workflows/ci.yml"),
            ("100755", "eee", "pg-fc/api/x.sh"),
        ]);
        let globs = vec!["app-lb/**".to_string(), "pg-fc/api/**".to_string()];
        let picked = select_entries(&listing, &globs, ".ci/workflows/app-lb.yml").unwrap();
        let paths: Vec<_> = picked.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                ".ci/workflows/app-lb.yml",
                "app-lb/src/main.rs",
                "pg-fc/api/x.sh"
            ]
        );
    }

    #[test]
    fn a_change_outside_the_inputs_keeps_the_key_and_one_inside_changes_it() {
        let globs = vec!["app-lb/**".to_string()];
        let key = |entries: &[(&str, &str, &str)]| {
            inputs_digest(
                &select_entries(&ls_tree(entries), &globs, ".ci/workflows/app-lb.yml").unwrap(),
            )
        };
        let base = key(&[("100644", "a1", "app-lb/x.rs"), ("100644", "c1", "ci/y.rs")]);
        // A rebase that only moved ci/: the same key, so the build is reused.
        assert_eq!(
            base,
            key(&[("100644", "a1", "app-lb/x.rs"), ("100644", "c2", "ci/y.rs")])
        );
        // Content, mode, a new file and a rename each change it.
        assert_ne!(
            base,
            key(&[("100644", "a2", "app-lb/x.rs"), ("100644", "c1", "ci/y.rs")])
        );
        assert_ne!(
            base,
            key(&[("100755", "a1", "app-lb/x.rs"), ("100644", "c1", "ci/y.rs")])
        );
        assert_ne!(
            base,
            key(&[
                ("100644", "a1", "app-lb/x.rs"),
                ("100644", "n1", "app-lb/new.rs")
            ])
        );
        assert_ne!(base, key(&[("100644", "a1", "app-lb/renamed.rs")]));
        // Listing order is irrelevant.
        assert_eq!(
            key(&[
                ("100644", "a1", "app-lb/a.rs"),
                ("100644", "b1", "app-lb/b.rs")
            ]),
            key(&[
                ("100644", "b1", "app-lb/b.rs"),
                ("100644", "a1", "app-lb/a.rs")
            ]),
        );
    }

    /// A repository with a base commit and two descendants, one touching only
    /// `ci/` and one touching `app-lb/`; returns its path and the commits.
    fn repo() -> (tempfile::TempDir, [String; 3]) {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let write = |path: &str, body: &str| {
            let p = dir.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        git(&["init", "--quiet", "-b", "main"]);
        git(&["config", "user.email", "t@invalid"]);
        git(&["config", "user.name", "t"]);
        git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
        write("app-lb/src/main.rs", "fn main() {}\n");
        write("ci/src/main.rs", "fn main() {}\n");
        write("build.yml", "jobs: {}\n");
        git(&["add", "-A"]);
        git(&["commit", "--quiet", "-m", "base"]);
        let base = git(&["rev-parse", "HEAD"]);
        write("ci/src/main.rs", "fn main() { println!(\"ci\"); }\n");
        git(&["commit", "--quiet", "-am", "ci only"]);
        let ci_only = git(&["rev-parse", "HEAD"]);
        write("app-lb/src/main.rs", "fn main() { println!(\"lb\"); }\n");
        git(&["commit", "--quiet", "-am", "app-lb"]);
        let app_lb = git(&["rev-parse", "HEAD"]);
        (dir, [base, ci_only, app_lb])
    }

    /// The descriptor `git submit` sends for `commit` against `base`.
    fn descriptor(dir: &Path, base: &str, commit: &str) -> crate::trigger::GitPatchSource {
        use base64::Engine;
        let out = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .unwrap()
                .stdout
        };
        let patch = out(&["diff", "--binary", base, commit]);
        let tree = String::from_utf8_lossy(&out(&["rev-parse", &format!("{commit}^{{tree}}")]))
            .trim()
            .to_string();
        crate::trigger::GitPatchSource {
            base_revision: base.to_string(),
            target_tree: tree,
            patch_base64: base64::engine::general_purpose::STANDARD.encode(patch),
            workflows: Default::default(),
            changes: Default::default(),
        }
    }

    #[tokio::test]
    async fn the_key_is_rebuilt_from_the_submitted_source_and_ignores_other_paths() {
        let (dir, [base, ci_only, app_lb]) = repo();
        let url = format!("file://{}", dir.path().display());
        let globs = vec!["app-lb/**".to_string()];
        let digest = |commit: String| {
            let (url, globs, d) = (
                url.clone(),
                globs.clone(),
                descriptor(dir.path(), &base, &commit),
            );
            async move { source_digest(&url, "build.yml", &d, &globs, None).await }
        };
        let at_base = digest(base.clone()).await.unwrap();
        assert_eq!(
            digest(ci_only).await.unwrap(),
            at_base,
            "a change outside the inputs reuses"
        );
        assert_ne!(
            digest(app_lb).await.unwrap(),
            at_base,
            "a change inside them rebuilds"
        );

        // A descriptor whose patch does not produce its tree is refused.
        let mut lying = descriptor(dir.path(), &base, &base);
        lying.target_tree = "0".repeat(40);
        let err = source_digest(&url, "build.yml", &lying, &globs, None)
            .await
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }

    // ---- against Postgres ------------------------------------------------
    //
    //   CI_TEST_DATABASE_URL=postgres://… cargo test -- --ignored reuse::

    async fn fixture() -> (Store, tempfile::TempDir) {
        let base = std::env::var("CI_TEST_DATABASE_URL").expect("disposable CI_TEST_DATABASE_URL");
        let admin = sqlx::PgPool::connect(&base).await.unwrap();
        let schema = format!("reuse_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
        let mut url = reqwest::Url::parse(&base).unwrap();
        url.query_pairs_mut()
            .append_pair("options", &format!("-c search_path={schema}"));
        let dir = tempfile::tempdir().unwrap();
        let store = Store::connect(
            url.as_str(),
            dir.path().join("logs"),
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
        store.migrate().await.unwrap();
        (store, dir)
    }

    const KEY: &str = "k1";
    const OLD: &str = "1111111111111111111111111111111111111111";
    const NEW: &str = "2222222222222222222222222222222222222222";

    /// A run of `build.yml` at `sha` with one two-step job `build`. A finished
    /// one ran: both steps succeeded, with a log, and it uploaded `app-lb`.
    async fn run(store: &Store, id: &str, sha: &str, finished: bool, key: Option<&str>) {
        sqlx::query("INSERT INTO ci_run(id,workflow_id,workflow_path,repo_url,sha,release_base_sha,changes,status,namespace)
            VALUES($1,'build.yml','build.yml','repo',$2,'base','{\"kind\":\"known\",\"paths\":[\"x\"]}'::jsonb,$3,'ops')")
            .bind(id).bind(sha).bind(if finished { "success" } else { "running" })
            .execute(store.pool()).await.unwrap();
        let workflow = crate::workflow::Workflow::parse("build.yml",
            "on: { submit: { paths: ['app-lb/**'] } }\njobs:\n  build:\n    reuse: inputs\n    steps:\n      - run: cargo build\n      - uses: ci/upload-artifact\n        with: { name: app-lb, path: dist }\n").unwrap();
        let plan = crate::plan::Plan::build(&workflow).unwrap().jobs.remove(0);
        assert!(plan.reuse.is_some());
        let job = format!("{id}.build");
        sqlx::query("INSERT INTO ci_job(id,run_id,job_key,base_id,display,status,plan,input_key,finished_at,outputs)
            VALUES($1,$2,'build','build','build',$3,$4,$5,CASE WHEN $6 THEN now() END,$7)")
            .bind(&job).bind(id).bind(if finished { "success" } else { "pending" })
            .bind(serde_json::to_value(plan).unwrap()).bind(key).bind(finished)
            .bind(serde_json::json!({"version": "1.2.3"}))
            .execute(store.pool()).await.unwrap();
        if finished {
            for idx in 0..2 {
                sqlx::query("INSERT INTO ci_step(id,job_id,idx,name,status) VALUES($1,$2,$3,'step','success')")
                    .bind(format!("{job}.{idx}")).bind(&job).bind(idx).execute(store.pool()).await.unwrap();
            }
            sqlx::query(
                "INSERT INTO ci_step_log(step_id,byte_offset,bytes) VALUES($1,0,'compiling')",
            )
            .bind(format!("{job}.0"))
            .execute(store.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO ci_artifact(id,run_id,job_id,name,sink,digest,size_bytes,uri,step_id)
                VALUES($1,$2,$3,'app-lb','artifacts',$4,42,'ci-build-app-lb',$5)",
            )
            .bind(format!("{id}-art"))
            .bind(id)
            .bind(&job)
            .bind("d".repeat(64))
            .bind(format!("{job}.1"))
            .execute(store.pool())
            .await
            .unwrap();
        }
    }

    async fn sound_for(store: &Store, job: &str) -> bool {
        sqlx::query_scalar(&format!("SELECT {} FROM ci_job j WHERE j.id=$1", sound()))
            .bind(job)
            .fetch_one(store.pool())
            .await
            .unwrap()
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn an_identical_job_takes_the_earlier_result_and_only_a_sound_one() {
        let (store, _dir) = fixture().await;
        run(&store, "old", OLD, true, Some(KEY)).await;
        run(&store, "new", NEW, false, Some(KEY)).await;

        let source = find_source(&store, KEY, "new.build")
            .await
            .unwrap()
            .expect("the earlier build is a source");
        assert_eq!(
            source,
            Source {
                job_id: "old.build".into(),
                run_id: "old".into()
            }
        );
        assert!(
            find_source(&store, "other", "new.build")
                .await
                .unwrap()
                .is_none(),
            "a different key never matches"
        );

        assert!(adopt(&store, "new.build", &source).await.unwrap());
        assert!(
            !adopt(&store, "new.build", &source).await.unwrap(),
            "only ever from pending"
        );
        let job = sqlx::query(
            "SELECT status, reused_from, outputs, carried_from FROM ci_job WHERE id='new.build'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(job.get::<String, _>("status"), "success");
        assert_eq!(
            job.get::<Option<String>, _>("reused_from").as_deref(),
            Some("old.build")
        );
        assert_eq!(
            job.get::<Option<String>, _>("carried_from"),
            None,
            "a reuse is not a carry-over"
        );
        assert_eq!(
            job.get::<serde_json::Value, _>("outputs")["version"],
            "1.2.3"
        );
        let steps: Vec<(i32, String)> =
            sqlx::query_as("SELECT idx, status FROM ci_step WHERE job_id='new.build' ORDER BY idx")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert_eq!(
            steps,
            [(0, "success".to_string()), (1, "success".to_string())]
        );
        let log: Vec<u8> =
            sqlx::query_scalar("SELECT bytes FROM ci_step_log WHERE step_id='new.build.0'")
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert_eq!(log, b"compiling");
        let art = sqlx::query(
            "SELECT run_id, digest, uri, step_id FROM ci_artifact WHERE job_id='new.build'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(art.get::<String, _>("run_id"), "new");
        assert_eq!(
            art.get::<Option<String>, _>("digest"),
            Some("d".repeat(64)),
            "the same bytes, not a copy"
        );
        assert_eq!(
            art.get::<Option<String>, _>("step_id").as_deref(),
            Some("new.build.1")
        );

        // The bytes were built from the old commit, and say so.
        assert_eq!(built_revision(&store, "new.build").await.unwrap(), OLD);
        assert_eq!(built_revision(&store, "old.build").await.unwrap(), OLD);

        // Sound as it stands, and not once the source stops being one.
        assert!(sound_for(&store, "new.build").await);
        assert!(sound_for(&store, "old.build").await, "a fresh job is sound");
        sqlx::query("UPDATE ci_job SET input_key='tampered' WHERE id='old.build'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(!sound_for(&store, "new.build").await, "keys must match");
        sqlx::query("UPDATE ci_job SET input_key=$1 WHERE id='old.build'")
            .bind(KEY)
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE ci_step SET status='failure' WHERE id='old.build.1'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            !sound_for(&store, "new.build").await,
            "the source's evidence must be complete"
        );
        sqlx::query("UPDATE ci_step SET status='success' WHERE id='old.build.1'")
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("UPDATE ci_run SET validation_only=true WHERE id='old'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            !sound_for(&store, "new.build").await,
            "a validation-only run is never a source"
        );
        sqlx::query("UPDATE ci_run SET validation_only=false WHERE id='old'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(sound_for(&store, "new.build").await);
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn only_fresh_content_addressed_builds_in_the_same_scope_are_sources() {
        let (store, _dir) = fixture().await;
        run(&store, "new", NEW, false, Some(KEY)).await;
        // Another namespace.
        run(&store, "theirs", OLD, true, Some(KEY)).await;
        sqlx::query("UPDATE ci_run SET namespace='tenant' WHERE id='theirs'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            find_source(&store, KEY, "new.build")
                .await
                .unwrap()
                .is_none(),
            "another namespace"
        );
        // A validation-only run.
        run(&store, "dry", OLD, true, Some(KEY)).await;
        sqlx::query("UPDATE ci_run SET validation_only=true WHERE id='dry'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            find_source(&store, KEY, "new.build")
                .await
                .unwrap()
                .is_none(),
            "validation-only"
        );
        // A job that was itself reused, or carried.
        run(&store, "second", OLD, true, Some(KEY)).await;
        sqlx::query("UPDATE ci_job SET reused_from='dry.build' WHERE id='second.build'")
            .execute(store.pool())
            .await
            .unwrap();
        run(&store, "carried", OLD, true, Some(KEY)).await;
        sqlx::query("UPDATE ci_job SET carried_from='x' WHERE id='carried.build'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            find_source(&store, KEY, "new.build")
                .await
                .unwrap()
                .is_none(),
            "reused or carried"
        );
        // An artifact on some runner's disk.
        run(&store, "disk", OLD, true, Some(KEY)).await;
        sqlx::query("UPDATE ci_artifact SET sink='disk' WHERE job_id='disk.build'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            find_source(&store, KEY, "new.build")
                .await
                .unwrap()
                .is_none(),
            "disk artifact"
        );
        // A good one is found, the newest first.
        run(&store, "good", OLD, true, Some(KEY)).await;
        assert_eq!(
            find_source(&store, KEY, "new.build")
                .await
                .unwrap()
                .unwrap()
                .job_id,
            "good.build"
        );
    }

    #[tokio::test]
    #[ignore = "needs disposable CI_TEST_DATABASE_URL"]
    async fn a_reused_build_passes_the_gate_and_reports_where_its_bytes_came_from() {
        let (store, _dir) = fixture().await;
        run(&store, "old", OLD, true, Some(KEY)).await;
        run(&store, "new", NEW, false, Some(KEY)).await;
        sqlx::query("INSERT INTO ci_run(id,workflow_id,workflow_path,repo_url,sha,release_base_sha,changes,status,namespace)
            SELECT 'release','release.yml','release.yml',repo_url,sha,release_base_sha,changes,'running',namespace FROM ci_run WHERE id='new'")
            .execute(store.pool()).await.unwrap();
        let mut tx = store.pool().begin().await.unwrap();
        crate::submission::record(&mut tx, "release", &["new".into()])
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let source = find_source(&store, KEY, "new.build")
            .await
            .unwrap()
            .unwrap();
        assert!(adopt(&store, "new.build", &source).await.unwrap());
        sqlx::query("UPDATE ci_run SET status='success' WHERE id='new'")
            .execute(store.pool())
            .await
            .unwrap();

        assert_eq!(
            crate::submission::gate(&store, "release").await.unwrap(),
            crate::submission::Gate::Ready
        );
        // A consumer that checks revisions is told the truth, and the rest refuse.
        let (stored, built) =
            crate::submission::artifact_built(&store, "release", "build.yml", "app-lb", None)
                .await
                .unwrap();
        assert_eq!(stored.digest, Some("d".repeat(64)));
        assert_eq!(built, OLD);
        let refused = crate::submission::artifact(&store, "release", "build.yml", "app-lb", None)
            .await
            .unwrap_err();
        assert!(refused.contains("reused"), "{refused}");

        // Evidence tampered after the fact is refused, not published.
        sqlx::query("UPDATE ci_job SET input_key='tampered' WHERE id='old.build'")
            .execute(store.pool())
            .await
            .unwrap();
        assert!(
            matches!(crate::submission::gate(&store, "release").await.unwrap(),
            crate::submission::Gate::Rejected(r) if r.contains("reused"))
        );
    }

    #[test]
    fn unreadable_listings_are_refused_rather_than_keyed_empty() {
        assert!(select_entries(b"garbage\0", &["**".to_string()], "w.yml").is_err());
    }
}
