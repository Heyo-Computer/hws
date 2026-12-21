//! Company build layers never enter the host's shared Docker build cache.
use super::*;
use crate::company_deletion::Reservation;

impl Jobs {
    pub(super) fn company_copy_root(&self) -> PathBuf {
        self.cfg.work_dir.join(".company-copies")
    }

    fn docker_command(&self, args: &[&str]) -> tokio::process::Command {
        let mut command = tokio::process::Command::new("docker");
        command.args(args);
        if let Some(home) = &self.cfg.home { command.env("HOME", home); }
        command
    }

    async fn docker(&self, args: &[&str]) -> Result<String, String> {
        let output = tokio::time::timeout(Duration::from_secs(120),
            self.docker_command(args).kill_on_drop(true).output()).await
            .map_err(|_| "Docker ownership inventory timed out")?.map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!("Docker ownership inventory failed: {}", String::from_utf8_lossy(&output.stderr)));
        }
        String::from_utf8(output.stdout).map(|value| value.trim().to_string()).map_err(|e| e.to_string())
    }

    async fn verify_builder_absent(&self, name: &str) -> Result<(), String> {
        let container = format!("buildx_buildkit_{name}");
        let volume = format!("{container}_state");
        let containers = self.docker(&["container", "ls", "--all", "--format", "{{.Names}}"] ).await?;
        let volumes = self.docker(&["volume", "ls", "--format", "{{.Name}}"] ).await?;
        if containers.lines().any(|line| line == container) || volumes.lines().any(|line| line == volume) {
            return Err("company BuildKit container or cache volume still exists".into());
        }
        Ok(())
    }

    pub(super) async fn create_company_builder(&self, job: &str, spec: &crate::config::DeploymentSpec)
        -> Result<(Reservation, String), String> {
        let daemon = self.docker(&["info", "--format", "{{.ID}}"] ).await?;
        if daemon.is_empty() { return Err("Docker daemon identity unavailable".into()); }
        let reservation = self.registry.company_deletions.reserve(spec, "build_cache",
            self.registry.fleet_host().unwrap_or("local"), vec![daemon])?.ok_or("company build has no identity")?;
        let name = format!("company-{}", reservation.id);
        self.verify_builder_absent(&name).await?;
        self.step(job, "isolated builder", self.docker_command(&["buildx", "create", "--name", &name,
            "--node", &name, "--driver", "docker-container", "--bootstrap"]), self.cfg.timeout).await?;
        Ok((reservation, name))
    }

    pub(super) async fn remove_company_builder(&self, job: &str, reservation: &Reservation, name: &str) -> Result<(), String> {
        let resources = self.registry.company_deletions.resources(&reservation.identity)?;
        let resource = resources.get(&reservation.id).ok_or("builder reservation missing")?;
        let daemon = self.docker(&["info", "--format", "{{.ID}}"] ).await?;
        if resource.locations != [daemon] { return Err("Docker daemon changed during build".into()); }
        self.step(job, "isolated builder cleanup", self.docker_command(&["buildx", "rm", "--force", name]),
            self.cfg.timeout).await?;
        self.verify_builder_absent(name).await?;
        self.registry.company_deletions.finish(reservation, &[])
    }

    pub async fn erase_company_copy(&self, reservation: &Reservation) -> Result<(), String> {
        let resources = self.registry.company_deletions.resources(&reservation.identity)?;
        let resource = resources.get(&reservation.id).ok_or("copy reservation missing")?;
        if matches!(resource.kind.as_str(), "mount_directory" | "mount_materialization_owned") {
            let directories: Vec<_> = resources.iter().filter(|(_, resource)| resource.kind == "mount_directory"
                && resource.host == self.registry.fleet_host().unwrap_or("local")).collect();
            if directories.len() != 1 { return Err("mount directory ownership requires reconciliation".into()); }
            let directory = crate::company_deletion::Reservation { identity: reservation.identity.clone(), id: directories[0].0.clone() };
            self.registry.company_deletions.erase_directory(&directory,
                self.registry.fleet_host().unwrap_or("local"), &self.cfg.mounts.company_root())?;
            return self.registry.company_deletions.record_erased(reservation);
        }
        if resource.kind == "private_materialization" {
            let root = [self.company_copy_root(), self.puller.company_copy_root()].into_iter()
                .filter_map(|root| root.canonicalize().ok())
                .find(|root| resource.locations == [root.join(&reservation.id).to_string_lossy().as_ref()])
                .ok_or("historical copy root is unavailable")?;
            return self.registry.company_deletions.erase_directory(reservation,
                self.registry.fleet_host().unwrap_or("local"), &root);
        }
        if resource.kind != "build_cache" || resource.host != self.registry.fleet_host().unwrap_or("local")
            || !resource.writer_finished || !resource.shared_with.is_empty() {
            return Err("build cache ownership or writer drain is incomplete".into());
        }
        let operation = self.registry.company_deletions.get(&reservation.identity)?.ok_or("company is not deleted")?;
        if now_secs() < operation.purge_after { return Err("company retention is incomplete".into()); }
        let daemon = self.docker(&["info", "--format", "{{.ID}}"] ).await?;
        if resource.locations != [daemon] { return Err("historical Docker daemon is unavailable".into()); }
        // Cleanup already removed the builder. A reappeared name is never
        // adopted or deleted during a later company purge.
        self.verify_builder_absent(&format!("company-{}", reservation.id)).await?;
        self.registry.company_deletions.record_erased(reservation)
    }
}
