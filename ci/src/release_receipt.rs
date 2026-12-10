//! Read-only evidence for promotion between independent CI databases.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub environment: String,
    pub service: String,
    pub repository: String,
    pub revision: String,
    pub artifact_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub selection: Selection,
    pub deployment_id: String,
    pub run_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Exact operator-owned HTTPS receipt endpoint with a read-only bearer.
    pub url: String,
    pub token_secret: String,
}

impl Source {
    pub fn validate(&self) -> Result<()> {
        let url = reqwest::Url::parse(&self.url)?;
        ensure!(url.scheme() == "https" && url.host_str().is_some()
            && url.username().is_empty() && url.password().is_none()
            && url.query().is_none() && url.fragment().is_none(),
            "receipt source requires an HTTPS URL without credentials or query");
        ensure!(!self.token_secret.is_empty() && !self.token_secret.contains("${{"),
            "receipt source requires a secret name");
        Ok(())
    }
}

pub async fn export(store: &crate::store::Store, selection: Selection) -> Result<Option<Receipt>> {
    // A settled successful service history entry already incorporates all of
    // its declared deployment and verification obligations. Never export a
    // build success or an operator-supplied flag as deployment evidence.
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT h.id,h.run_id FROM ci_release_service_deployment h
        JOIN ci_run r ON r.id=h.run_id
        JOIN ci_release_service_promotion p ON p.run_id=h.run_id
        JOIN ci_release_bundle b ON b.id=h.bundle_id
        WHERE h.environment=$1 AND h.service=$2 AND h.status='success'
        AND r.status='success' AND h.completed_at IS NOT NULL AND p.completed_at IS NOT NULL
        AND p.environment=h.environment AND p.service=h.service
        AND EXISTS(SELECT 1 FROM ci_job d WHERE d.run_id=h.run_id
            AND d.plan->'steps'->0->>'uses' <> 'ci/verify-deployment')
        AND NOT EXISTS(
            SELECT 1 FROM ci_job d WHERE d.run_id=h.run_id
            AND d.plan->'steps'->0->>'uses' <> 'ci/verify-deployment'
            AND NOT EXISTS(
                SELECT 1 FROM ci_job j JOIN ci_step s ON s.job_id=j.id
                JOIN ci_release_verification v ON v.step_id=s.id
                WHERE j.run_id=h.run_id AND j.job_key='verify-' || d.job_key
                AND j.status='success' AND s.status='success'
                AND s.uses='ci/verify-deployment'
                AND v.run_id=h.run_id AND v.revision=$4
                AND v.suite=p.policy->'verification'->d.job_key
                AND v.suite=(j.plan->'steps'->s.idx->'with'->>'suite')::jsonb))
        AND b.manifest->>'repository'=$3 AND h.revision=$4
        AND b.manifest->>'revision'=$4
        AND b.manifest->'components'->$2->>'sha256'=$5
        AND EXISTS(SELECT 1 FROM ci_release_verification v WHERE v.run_id=h.run_id AND v.revision=$4)
        ORDER BY h.completed_at DESC,h.id LIMIT 1")
        .bind(&selection.environment).bind(&selection.service).bind(&selection.repository)
        .bind(&selection.revision).bind(&selection.artifact_sha256)
        .fetch_optional(store.pool()).await?;
    Ok(row.map(|(deployment_id, run_id)| Receipt { selection, deployment_id, run_id }))
}

pub async fn fetch(source: &Source, token: &str, selection: &Selection) -> Result<Receipt> {
    source.validate()?;
    ensure!(!token.is_empty(), "receipt credential is empty");
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none()).build()?;
    let mut response = http.get(&source.url).bearer_auth(token).query(selection)
        .send().await.map_err(|_| anyhow::anyhow!("staging receipt request failed"))?;
    ensure!(response.status() == reqwest::StatusCode::OK,
        "staging receipt unavailable ({})", response.status());
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| anyhow::anyhow!("staging receipt read failed"))? {
        ensure!(bytes.len() + chunk.len() <= 65536, "staging receipt exceeds size limit");
        bytes.extend_from_slice(&chunk);
    }
    let receipt: Receipt = serde_json::from_slice(&bytes)?;
    ensure!(&receipt.selection == selection && !receipt.run_id.is_empty()
        && !receipt.deployment_id.is_empty(), "staging receipt does not match selected release");
    Ok(receipt)
}
