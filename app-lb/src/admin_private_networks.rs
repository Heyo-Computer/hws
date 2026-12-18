//! Namespace customer API. Host enrollment, IP assignment and raw controller
//! actions deliberately have no public route.
use super::*;
use serde_json::{json, Value};

pub(super) fn target<'a>(matched: &str, path: &'a str) -> Option<&'a str> {
    if matched != "/namespaces/:name/private-networks"
        && !matched.starts_with("/namespaces/:name/private-networks/") { return None; }
    path.split('/').nth(2).filter(|s| !s.is_empty())
}

fn scope(state: &AdminState, ns: &str, caller: Option<&Caller>) -> Result<Value, Response> {
    let caller = caller.filter(|c| !matches!(c, Caller::Ungated))
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "private networks require authentication").into_response())?;
    if !caller.reaches_namespace(ns) {
        return Err(err(StatusCode::FORBIDDEN, "namespace is outside this credential's scope").into_response());
    }
    let account = state.namespaces.get(ns).and_then(|n| n.owner_account.clone())
        .filter(|a| !a.is_empty())
        .ok_or_else(|| err(StatusCode::CONFLICT, "namespace must have a recorded account owner").into_response())?;
    if let Caller::Federated(g) = caller {
        if g.account_for(ns) != Some(account.as_str()) {
            return Err(err(StatusCode::FORBIDDEN, "namespace owner does not match the authorization grant").into_response());
        }
    }
    Ok(json!({"account":account,"namespace":ns}))
}

async fn control(state: &AdminState, scope: Value, action: Value) -> Result<Value, Response> {
    let config = state.private_network_controller.as_ref()
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "customer private networking is not configured").into_response())?;
    let perform = async {
        let url = reqwest::Url::parse(&config.url)?;
        if !(url.scheme() == "https" || (url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]")))) {
            return Err("authority requires TLS or loopback".into());
        }
        if !url.username().is_empty() || url.password().is_some()
            || url.query().is_some() || url.fragment().is_some() {
            return Err("invalid authority URL".into());
        }
        let token = state.secrets.resolve(&config.auth)?;
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(190)).build()?;
        let mut response = client.post(format!("{}/private-network-v1/control", config.url.trim_end_matches('/')))
            .bearer_auth(token).json(&json!({"scope":scope,"action":action})).send().await?;
        let status = response.status();
        // Never forward controller stderr or host configuration to customers.
        if !status.is_success() { return Ok::<_, Box<dyn std::error::Error + Send + Sync>>((status, Value::Null)); }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > 1024 * 1024 { return Err("authority response exceeds limit".into()); }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, serde_json::from_slice(&bytes)?))
    }.await;
    match perform {
        Ok((status, value)) if status.is_success() => Ok(value),
        Ok((status, _)) if status == reqwest::StatusCode::CONFLICT => Err(err(StatusCode::CONFLICT,
            "network request conflicts with current state; check revision, group references and reserved members, or reconcile pending intent").into_response()),
        Ok(_) | Err(_) => Err(err(StatusCode::BAD_GATEWAY,
            "network authority unavailable; read network status before retrying mutations").into_response()),
    }
}

async fn dispatch(state: AdminState, ns: String, caller: Option<axum::Extension<Caller>>, action: Value) -> Response {
    let scope = match scope(&state, &ns, caller.as_ref().map(|c| &c.0)) { Ok(s) => s, Err(r) => return r };
    match control(&state, scope, action).await { Ok(v) => Json(v).into_response(), Err(r) => r }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Create { id: String, subnet: String, groups: Vec<Value> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Update { revision: u64, groups: Vec<Value> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Revision { revision: u64 }

pub(super) async fn list(State(s): State<AdminState>, Path(ns): Path<String>, c: Option<axum::Extension<Caller>>) -> Response {
    let Some(caller) = c.as_ref().map(|c| &c.0).filter(|c| !matches!(c, Caller::Ungated)) else {
        return err(StatusCode::UNAUTHORIZED, "private networks require authentication").into_response();
    };
    if !caller.reaches_namespace(&ns) {
        return err(StatusCode::FORBIDDEN, "namespace is outside this credential's scope").into_response();
    }
    // An installation without this feature, or a namespace that has never
    // had an owner, cannot have created a managed private network.
    if s.private_network_controller.is_none()
        || s.namespaces.get(&ns).and_then(|n| n.owner_account.clone()).is_none() {
        return Json(json!([])).into_response();
    }
    dispatch(s, ns, c, json!({"action":"list"})).await
}
pub(super) async fn get(State(s): State<AdminState>, Path((ns,id)): Path<(String,String)>, c: Option<axum::Extension<Caller>>) -> Response {
    dispatch(s, ns, c, json!({"action":"get","network":id})).await
}
pub(super) async fn create(State(s): State<AdminState>, Path(ns): Path<String>, c: Option<axum::Extension<Caller>>, Json(spec): Json<Create>) -> Response {
    dispatch(s, ns, c, json!({"action":"create","spec":spec})).await
}
pub(super) async fn update(State(s): State<AdminState>, Path((ns,id)): Path<(String,String)>, c: Option<axum::Extension<Caller>>, Json(change): Json<Update>) -> Response {
    dispatch(s, ns, c, json!({"action":"update","network":id,"revision":change.revision,"groups":change.groups})).await
}
pub(super) async fn delete(State(s): State<AdminState>, Path((ns,id)): Path<(String,String)>, c: Option<axum::Extension<Caller>>, Query(change): Query<Revision>) -> Response {
    dispatch(s, ns, c, json!({"action":"delete","network":id,"revision":change.revision})).await
}
pub(super) async fn reconcile(State(s): State<AdminState>, Path((ns,id)): Path<(String,String)>, c: Option<axum::Extension<Caller>>) -> Response {
    dispatch(s, ns, c, json!({"action":"reconcile","network":id})).await
}

pub(super) async fn admit(state: &AdminState, spec: &mut DeploymentSpec, caller: Option<&Caller>) -> Result<(), Response> {
    let Some(selection) = spec.vm.as_ref().and_then(|vm| vm.private_network.as_ref()) else { return Ok(()); };
    if let Err(detail) = selection.validate() {
        return Err(err(StatusCode::BAD_REQUEST, detail).into_response());
    }
    let scope = scope(state, &spec.namespace, caller)?;
    let network = control(state, scope.clone(), json!({"action":"get","network":selection.network})).await?;
    if network["status"] != "ready" || selection.groups.iter().any(|id|
        !network["groups"].as_array().is_some_and(|groups| groups.iter().any(|g| g["id"] == *id))) {
        return Err(err(StatusCode::CONFLICT, "network is not ready or a selected security group does not exist").into_response());
    }
    spec.account_id = scope["account"].as_str().map(str::to_owned);
    Ok(())
}

/// Removing ownership must not make durable network records unreachable.
pub(super) async fn require_empty(state: &AdminState, ns: &str) -> Result<(), Response> {
    if state.private_network_controller.is_none() { return Ok(()); }
    let Some(account) = state.namespaces.get(ns).and_then(|n| n.owner_account.clone()) else { return Ok(()); };
    let networks = control(state, json!({"account":account,"namespace":ns}), json!({"action":"list"})).await?;
    if !networks.as_array().is_some_and(|rows| rows.is_empty()) {
        return Err(err(StatusCode::CONFLICT, "delete this namespace's private networks before removing or changing its owner").into_response());
    }
    Ok(())
}
