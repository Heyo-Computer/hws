//! Namespace-scoped OVN networks. Host controls remain operator-only.
use crate::{api::{Client, seg}, error::Result, transport::{Method, Request}};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetworkSelection { pub network: String, pub groups: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivateNetworkDirection { Ingress, Egress }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivateNetworkProtocol { Tcp, Udp, Icmp }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetworkRule {
    pub direction: PrivateNetworkDirection,
    pub protocol: PrivateNetworkProtocol,
    pub peer_group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetworkGroup { pub id: String, pub rules: Vec<PrivateNetworkRule> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetworkSpec { pub id: String, pub subnet: String, pub groups: Vec<PrivateNetworkGroup> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetworkMember { pub sandbox: String, pub ip: String, pub groups: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetwork {
    #[serde(flatten)]
    pub spec: PrivateNetworkSpec,
    pub revision: u64,
    pub status: String,
    pub members: Vec<PrivateNetworkMember>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateNetworkDeleted { pub deleted: bool }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PrivateNetworkReconciled { Network(PrivateNetwork), Deleted(PrivateNetworkDeleted) }

pub struct PrivateNetworksClient { client: Client, namespace: String }
impl Client {
    pub fn private_networks(&self, namespace: impl Into<String>) -> PrivateNetworksClient {
        PrivateNetworksClient { client: self.clone(), namespace: namespace.into() }
    }
}
impl PrivateNetworksClient {
    async fn call<T: DeserializeOwned>(&self, method: Method, suffix: &str, body: Option<Value>) -> Result<T> {
        let mut request = Request::new(method, format!("/namespaces/{}/private-networks{suffix}", seg(&self.namespace)));
        if let Some(body) = body { request = request.json(body); }
        self.client.read(request, "namespace", &self.namespace).await
    }
    pub async fn list(&self) -> Result<Vec<PrivateNetwork>> { self.call(Method::Get, "", None).await }
    pub async fn get(&self, id: &str) -> Result<PrivateNetwork> { self.call(Method::Get, &format!("/{}", seg(id)), None).await }
    pub async fn create(&self, spec: &PrivateNetworkSpec) -> Result<PrivateNetwork> { self.call(Method::Post, "", Some(json!(spec))).await }
    pub async fn update(&self, id: &str, revision: u64, groups: &[PrivateNetworkGroup]) -> Result<PrivateNetwork> {
        self.call(Method::Put, &format!("/{}", seg(id)), Some(json!({"revision":revision,"groups":groups}))).await
    }
    pub async fn delete(&self, id: &str, revision: u64) -> Result<PrivateNetworkDeleted> {
        self.call(Method::Delete, &format!("/{}?revision={revision}", seg(id)), None).await
    }
    pub async fn reconcile(&self, id: &str) -> Result<PrivateNetworkReconciled> {
        self.call(Method::Post, &format!("/{}/reconcile", seg(id)), None).await
    }
}
