//! Company publications use immutable private destinations and a durable head.
//! Ordinary workspace tags and user-owned artifacts retain their existing API.
use super::*;
use crate::company_deletion::{Reservation, WorkspacePublication};

impl Workspaces {
    pub(super) fn publication_disk_config(&self) -> crate::disks::DiskConfig {
        crate::disks::DiskConfig {
            state_path: self.cfg.root.clone(), ttl_secs: 0, sweep_secs: 0,
            aws_bin: self.cfg.aws_bin.clone(), bucket: None, prefix: String::new(),
            endpoint: self.cfg.s3_endpoint.clone(), archive_on_expire: false,
            archive_timeout: self.cfg.timeout, orphan_ttl_secs: 0,
        }
    }

    fn publication_location(&self, ws: &WorkspaceSpec, reservation: &Reservation, digest: &str) -> Result<String, String> {
        let name = format!("{}-{}.tar.gz", crate::company_deletion::Store::key(&reservation.identity), reservation.id);
        match ws.backend().ok_or("invalid workspace store")? {
            WorkspaceStore::S3 { bucket, prefix } => Ok(format!("s3://{bucket}/{}", s3_key(&prefix, ".company-workspaces", &name))),
            WorkspaceStore::Remote(base) => Ok(format!("{base}/blobs/{digest}")),
            WorkspaceStore::Local(root) => Ok(Path::new(&root).join(".company-workspaces").join(name).to_string_lossy().into_owned()),
        }
    }

    fn publication_spec(publication: &WorkspacePublication) -> WorkspaceSpec {
        WorkspaceSpec { path: None, store: publication.store.clone(), artifact_ref: None,
            auth: publication.auth.clone(), snapshot_interval_secs: None }
    }

    pub(super) async fn push_company(&self, ws: &WorkspaceSpec, reservation: &Reservation, digest: &str,
        bundle: &Path, previous: Option<&str>) -> Result<(), String> {
        if !verify_file(bundle, digest)? { return Err("workspace bundle digest changed before publication".into()); }
        let key = if matches!(ws.backend(), Some(WorkspaceStore::Remote(_))) {
            Some(self.api_key(ws)?.ok_or("company publication requires a store service credential")?)
        } else { None };
        let location = self.publication_location(ws, reservation, digest)?;
        let publication = WorkspacePublication { store: ws.store.clone(), digest: digest.into(),
            location: location.clone(), auth: ws.auth.clone(), endpoint: self.cfg.s3_endpoint.clone() };
        let ledger = &self.registry.company_deletions;
        ledger.prepare_workspace(reservation, publication, previous)?;
        // Prepare first so a concurrent resource admission sees this writer;
        // then recheck shared exclusions before creating a legacy-token copy.
        self.check_publication_live(ws, digest)?;
        match ws.backend().ok_or("invalid workspace store")? {
            WorkspaceStore::S3 { .. } => {
                crate::erasure::verify_object_absent(&self.publication_disk_config(), &location).await?;
                self.aws(&["s3", "cp", &bundle.to_string_lossy(), &location, "--only-show-errors"], None).await?;
            }
            WorkspaceStore::Local(_) => {
                let parent = Path::new(&location).parent().ok_or("invalid publication path")?;
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
                if std::fs::symlink_metadata(parent).map_err(|error| error.to_string())?.file_type().is_symlink() {
                    return Err("company publication directory must not be a symlink".into());
                }
                let mut source = std::fs::File::open(bundle).map_err(|error| error.to_string())?;
                let mut target = std::fs::OpenOptions::new().write(true).create_new(true)
                    .open(&location).map_err(|error| error.to_string())?;
                std::io::copy(&mut source, &mut target).map_err(|error| error.to_string())?;
                target.sync_all().map_err(|error| error.to_string())?;
                std::fs::File::open(parent).and_then(|file| file.sync_all()).map_err(|error| error.to_string())?;
            }
            WorkspaceStore::Remote(_) => {
                let owner = crate::company_deletion::Store::key(&reservation.identity);
                let file = tokio::fs::File::open(bundle).await.map_err(|error| error.to_string())?;
                let response = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
                    .timeout(self.cfg.timeout).build().map_err(|error| error.to_string())?
                    .put(&location).header("x-api-key", key.as_deref().expect("remote publication credential checked"))
                    .header("x-art-company-owner", &owner)
                    .body(reqwest::Body::from(file)).send().await.map_err(|error| error.to_string())?;
                if !response.status().is_success() { return Err(format!("workspace store answered {}", response.status())); }
                let receipt: serde_json::Value = response.json().await.map_err(|error| error.to_string())?;
                if receipt["digest"] != digest || receipt["company_owner"] != owner || !receipt["company_exclusive"].is_boolean() {
                    return Err("workspace store did not confirm publication ownership".into());
                }
            }
        }
        ledger.finish_workspace(reservation)
    }

    pub async fn revoke_company_publications(&self, identity: &crate::erasure::CompanyIdentity) -> Result<(), String> {
        let resources = self.registry.company_deletions.resources(identity)?;
        let mut revoked = std::collections::BTreeSet::new();
        for publication in resources.values().filter_map(|resource| resource.workspace.as_ref()) {
            let ws = Self::publication_spec(publication);
            if let Some(WorkspaceStore::Remote(base)) = ws.backend() && revoked.insert(base.clone()) {
                crate::store_gateway::GlobalStore::new(&base, self.api_key(&ws)?)?
                    .company_cleanup(&crate::company_deletion::Store::key(identity), false).await?;
            }
        }
        Ok(())
    }

    pub async fn erase_company_publication(&self, reservation: &Reservation) -> Result<(), String> {
        let ledger = &self.registry.company_deletions;
        let operation = ledger.get(&reservation.identity)?.ok_or("company deletion was not requested")?;
        let resources = ledger.resources(&reservation.identity)?;
        if now_secs() < operation.purge_after || resources.values().any(|resource| !resource.writer_finished) {
            return Err("company retention or writer drain is incomplete".into());
        }
        let resource = resources.get(&reservation.id).ok_or("workspace publication is missing")?;
        if resource.host != self.registry.fleet_host().unwrap_or("local") || !resource.shared_with.is_empty() {
            return Err("publication belongs to another host or has shared consumers".into());
        }
        let publication = resource.workspace.as_ref().ok_or("legacy publication has no exclusive destination")?;
        let ws = Self::publication_spec(publication);
        if self.publication_location(&ws, reservation, &publication.digest)? != publication.location {
            return Err("workspace publication destination changed".into());
        }
        match ws.backend().ok_or("invalid publication store")? {
            WorkspaceStore::S3 { .. } => {
                if publication.endpoint != self.cfg.s3_endpoint { return Err("historical workspace S3 endpoint requires reconciliation".into()); }
                if resource.erased {
                    crate::erasure::verify_object_absent(&self.publication_disk_config(), &publication.location).await?;
                } else {
                    crate::erasure::erase_object(&self.publication_disk_config(), &publication.location).await?;
                }
            }
            WorkspaceStore::Remote(base) => {
                let receipt = crate::store_gateway::GlobalStore::new(&base, self.api_key(&ws)?)?
                    .company_cleanup(&crate::company_deletion::Store::key(&reservation.identity), true).await?;
                if !receipt["resources"].as_array().is_some_and(|rows| rows.iter().any(|row|
                    row["digest"] == publication.digest && row["status"] == "erased")) {
                    return Err("workspace artifact remains shared, pending or unconfirmed".into());
                }
            }
            WorkspaceStore::Local(_) => {
                let path = Path::new(&publication.location);
                let parent = path.parent().ok_or("invalid publication path")?;
                if std::fs::symlink_metadata(parent).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
                    return Err("publication parent changed identity".into());
                }
                match std::fs::symlink_metadata(path) {
                    Ok(metadata) => {
                        if resource.erased || !metadata.is_file() || metadata.file_type().is_symlink()
                            || !verify_file(path, &publication.digest)? {
                            return Err("workspace publication changed or reappeared; retained for reconciliation".into());
                        }
                        std::fs::remove_file(path).map_err(|error| error.to_string())?;
                        std::fs::File::open(parent).and_then(|file| file.sync_all()).map_err(|error| error.to_string())?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
        ledger.record_erased(reservation)
    }

    pub(super) async fn fetch_company_publication(&self, identity: &crate::erasure::CompanyIdentity,
        publication: &WorkspacePublication, target: &Path) -> Result<(), String> {
        let ws = Self::publication_spec(publication);
        match ws.backend().ok_or("invalid publication store")? {
            WorkspaceStore::S3 { .. } => {
                if publication.endpoint != self.cfg.s3_endpoint { return Err("workspace S3 endpoint changed".into()); }
                self.aws(&["s3", "cp", &publication.location, &target.to_string_lossy(), "--only-show-errors"], None).await?;
            }
            WorkspaceStore::Local(_) => { std::fs::copy(&publication.location, target).map_err(|error| error.to_string())?; }
            WorkspaceStore::Remote(_) => {
                let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
                    .timeout(self.cfg.timeout).build().map_err(|error| error.to_string())?;
                let response = self.authed(client.get(&publication.location), self.api_key(&ws)?.as_deref())
                    .header("x-art-company-owner", crate::company_deletion::Store::key(identity))
                    .send().await.map_err(|error| error.to_string())?;
                if !response.status().is_success() { return Err(format!("workspace read answered {}", response.status())); }
                use futures::StreamExt;
                use tokio::io::AsyncWriteExt;
                let mut file = tokio::fs::File::create(target).await.map_err(|error| error.to_string())?;
                let mut stream = response.bytes_stream();
                while let Some(bytes) = stream.next().await {
                    file.write_all(&bytes.map_err(|error| error.to_string())?).await.map_err(|error| error.to_string())?;
                }
                file.flush().await.map_err(|error| error.to_string())?;
            }
        }
        Ok(())
    }
}
