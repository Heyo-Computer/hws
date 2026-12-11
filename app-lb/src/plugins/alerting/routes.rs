//! The namespace surface: `/namespaces/<ns>/plugins/alerting/…`.
//!
//! Every handler reads its namespace from the [`NamespaceScope`] the host put
//! on the request and touches only that namespace's alerts, silences, checks
//! and deliveries — a fingerprint or silence id from another namespace is a
//! 404 here, not a 403, because to this namespace it does not exist.

// Every handler answers its errors as a ready `Response`.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::AlertingPlugin;
use super::config::{AlertingConfig, Check, Format, Receiver, Rule};
use super::delivery::{self, AlertPayload, DeliveryRecord, Job};
use super::engine::{
    Actor, ActorKind, Alert, AlertStatus, CheckResult, EntryKind, Event, MAX_PROPOSALS,
    MAX_SILENCES, Matchers, NsState, Phase, Proposal, ProposalKind, ProposalStatus, Silence,
};
use crate::deployment::now_secs;
use crate::plugins::NamespaceScope;
use crate::plugins::ns_proxy::{NamespaceActor, fail};

const MAX_BODY: usize = 8 * 1024;
const MAX_COMMENT: usize = 1024;
const MAX_SILENCE_SECS: u64 = 90 * 86_400;

pub(super) fn router(p: Arc<AlertingPlugin>) -> Router {
    Router::new()
        .route("/ui", get(ui))
        .route("/api/status", get(status))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/:fingerprint", get(one_alert))
        .route("/api/alerts/:fingerprint/ack", post(ack))
        .route("/api/alerts/:fingerprint/notes", post(note))
        .route("/api/alerts/:fingerprint/escalate", post(escalate))
        .route("/api/alerts/:fingerprint/resolve", post(resolve))
        .route("/api/alerts/:fingerprint/proposals", post(propose))
        .route(
            "/api/alerts/:fingerprint/proposals/:proposal/:decision",
            post(decide),
        )
        .route("/api/incidents", get(incidents))
        .route("/api/rules", get(list_rules))
        .route(
            "/api/rules/:rule",
            axum::routing::put(put_rule).delete(delete_rule),
        )
        .route("/api/receivers", get(list_receivers))
        .route(
            "/api/receivers/:receiver",
            axum::routing::put(put_receiver).delete(delete_receiver),
        )
        .route(
            "/api/checks/:check",
            axum::routing::put(put_check).delete(delete_check),
        )
        .route("/api/silences", get(silences).post(create_silence))
        .route("/api/silences/:silence", delete(delete_silence))
        .route("/api/checks", get(checks))
        .route("/api/deliveries", get(deliveries))
        .route("/api/receivers/:receiver/test", post(test_receiver))
        .fallback(|| async { fail(StatusCode::NOT_FOUND, "no alerting plugin route here") })
        .with_state(p)
}

#[allow(clippy::result_large_err)]
fn scope(req: &Request) -> Result<String, Response> {
    req.extensions()
        .get::<NamespaceScope>()
        .map(|s| s.0.clone())
        .ok_or_else(|| fail(StatusCode::INTERNAL_SERVER_ERROR, "no namespace scope on the request"))
}

/// A path parameter by name. Nested under `/namespaces/:name/plugins/:id`,
/// the request carries the outer parameters too, so a positional `Path<String>`
/// would fail to extract (a 500) on every real request — and these names must
/// not be `name` or `id`, which the outer route already uses.
#[allow(clippy::result_large_err)]
fn param(params: &HashMap<String, String>, key: &str) -> Result<String, Response> {
    params
        .get(key)
        .cloned()
        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, format!("no {key} in the path")))
}

fn actor(req: &Request) -> Option<String> {
    req.extensions()
        .get::<NamespaceActor>()
        .and_then(|a| a.principal.clone().or_else(|| a.email.clone()))
}

/// Who is acting, for the timeline: a token is an agent, a person or the
/// operator is a human.
fn who(req: &Request) -> Actor {
    match req.extensions().get::<NamespaceActor>() {
        // No actor on the request: the gate was off or it is the operator.
        None => Actor::of_principal(None),
        Some(a) => match (&a.principal, &a.email) {
            (Some(p), _) => Actor::of_principal(Some(p)),
            (None, Some(e)) => Actor {
                kind: ActorKind::Human,
                id: e.clone(),
            },
            (None, None) => Actor::of_principal(None),
        },
    }
}

/// Whether the caller administers all of the namespace.
fn namespace_admin(req: &Request) -> bool {
    req.extensions()
        .get::<NamespaceActor>()
        .is_none_or(|a| a.admin)
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn json_ok<T: Serialize>(v: T) -> Response {
    no_store(axum::Json(v).into_response())
}

#[allow(clippy::result_large_err)]
async fn read_body<T: for<'de> Deserialize<'de>>(req: Request, empty_ok: bool) -> Result<T, Response> {
    let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY)
        .await
        .map_err(|_| fail(StatusCode::PAYLOAD_TOO_LARGE, "request body is too large"))?;
    let bytes: &[u8] = if empty_ok && bytes.iter().all(u8::is_ascii_whitespace) { b"{}" } else { &bytes };
    serde_json::from_slice(bytes).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("invalid body: {e}")))
}

#[allow(clippy::result_large_err)]
fn writable(p: &AlertingPlugin) -> Result<(), Response> {
    match &p.store.broken {
        Some(e) => Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("the alerting plugin's state cannot be read ({e}); an operator must fix it"),
        )),
        None => Ok(()),
    }
}

/// `GET …/ui`
async fn ui(req: Request) -> Response {
    match scope(&req) {
        Ok(ns) => crate::plugins::page(super::PAGE_HTML, &ns, &req),
        Err(r) => r,
    }
}

#[derive(Debug, Serialize)]
struct ReceiverView {
    id: String,
    format: Format,
    /// Scheme, host and port only: a webhook path is often itself a secret.
    endpoint: String,
    signed: bool,
}

/// `GET …/api/status`
async fn status(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let cfg = p.install(&ns).unwrap_or_default();
    let receivers = receiver_views(&cfg);
    let (firing, pending, silences, escalated, rev) = {
        let all = p.store.namespaces.lock().unwrap();
        all.get(&ns).map_or((0, 0, 0, 0, 0), |s| {
            let firing = s
                .alerts
                .values()
                .filter(|a| a.status == AlertStatus::Firing)
                .count();
            let escalated = s
                .alerts
                .values()
                .filter(|a| a.phase == Phase::Escalated)
                .count();
            (
                firing,
                s.alerts.len() - firing,
                s.silences.len(),
                escalated,
                s.rev,
            )
        })
    };
    let rules: Vec<_> = cfg
        .rules
        .iter()
        .map(|r| {
            json!({"id": r.id, "deployment": r.deployment, "condition": r.condition.kind(),
            "severity": r.severity, "receivers": r.receivers, "escalation": r.escalation})
        })
        .collect();
    json_ok(json!({
        "namespace": ns,
        "receivers": receivers,
        "rules": rules,
        "checks": cfg.checks.len(),
        "firing": firing,
        "pending": pending,
        "escalated": escalated,
        "rev": rev.to_string(),
        "silences": silences,
        "last_tick": p.runtime.lock().unwrap().last_tick,
        "state_error": p.store.broken,
    }))
}

#[derive(Debug, Serialize)]
struct AlertView {
    #[serde(flatten)]
    alert: Alert,
    silenced: bool,
}

/// Find `fp` among the namespace's active alerts, then its resolved ones.
fn find(state: &NsState, fp: &str) -> Option<Alert> {
    state.alerts.get(fp).cloned().or_else(|| {
        state
            .resolved
            .iter()
            .rev()
            .find(|a| a.fingerprint == fp)
            .cloned()
    })
}

fn no_alert(fp: &str, ns: &str) -> Response {
    fail(
        StatusCode::NOT_FOUND,
        format!("no active alert {fp:?} in namespace \"{ns}\""),
    )
}

/// Change one active alert, stamp its revision, and save — or change
/// nothing. The caller holds `p.writes`.
#[allow(clippy::result_large_err)]
fn change<T>(
    p: &AlertingPlugin,
    ns: &str,
    fp: &str,
    f: impl FnOnce(&mut Alert, u64) -> Result<T, Response>,
) -> Result<(Alert, T, u64), Response> {
    let now = now_secs();
    let mut all = p.store.namespaces.lock().unwrap();
    let Some(state) = all.get_mut(ns) else {
        return Err(no_alert(fp, ns));
    };
    let before = state.clone();
    let Some(alert) = state.alerts.get_mut(fp) else {
        return Err(no_alert(fp, ns));
    };
    if alert.status != AlertStatus::Firing {
        return Err(fail(
            StatusCode::CONFLICT,
            format!("alert {fp:?} is pending, not firing: there is no incident yet"),
        ));
    }
    let out = f(alert, now)?;
    let rev = state.next_rev();
    let alert = state.alerts.get_mut(fp).expect("still there");
    alert.rev = rev;
    let view = alert.clone();
    if let Err(e) = p.store.persist(&all) {
        all.insert(ns.to_string(), before);
        return Err(fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("could not save: {e}"),
        ));
    }
    Ok((view, out, rev))
}

fn bounded(what: &str, text: &str, max: usize) -> Result<(), Response> {
    if text.len() > max {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            format!("{what} is longer than {max} bytes"),
        ));
    }
    Ok(())
}

/// `GET …/api/alerts/:fingerprint` — one alert, active or recently resolved,
/// with its timeline.
async fn one_alert(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let (fp, ns) = match (param(&params, "fingerprint"), scope(&req)) {
        (Ok(f), Ok(n)) => (f, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let now = now_secs();
    let all = p.store.namespaces.lock().unwrap();
    let Some(state) = all.get(&ns) else {
        return no_alert(&fp, &ns);
    };
    match find(state, &fp) {
        Some(a) => {
            let silenced = a.status != AlertStatus::Resolved && state.silenced(&a, now);
            json_ok(AlertView { alert: a, silenced })
        }
        None => no_alert(&fp, &ns),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteBody {
    text: String,
    /// `note` (default) or `action`: something the caller did about it.
    #[serde(default)]
    kind: Option<String>,
}

/// `POST …/api/alerts/:fingerprint/notes` — `{text, kind?: note|action}`.
async fn note(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let (fp, ns) = match (param(&params, "fingerprint"), scope(&req)) {
        (Ok(f), Ok(n)) => (f, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let by = who(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: NoteBody = match read_body(req, false).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.text.trim().is_empty() {
        return fail(StatusCode::BAD_REQUEST, "text is empty");
    }
    if let Err(r) = bounded("text", &body.text, MAX_COMMENT) {
        return r;
    }
    let kind = match body.kind.as_deref() {
        None | Some("note") => EntryKind::Note,
        Some("action") => EntryKind::Action,
        Some(k) => {
            return fail(
                StatusCode::BAD_REQUEST,
                format!("kind {k:?} is neither note nor action"),
            );
        }
    };
    let _held = p.writes.lock().await;
    match change(&p, &ns, &fp, |a, now| {
        a.record(now, kind, by, body.text.trim());
        Ok(())
    }) {
        Ok((a, _, _)) => json_ok(a),
        Err(r) => r,
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReasonBody {
    #[serde(default, alias = "comment")]
    reason: Option<String>,
}

/// `POST …/api/alerts/:fingerprint/escalate` — `{reason}`. Hands the incident
/// to people now: the rule's `human_receivers` (its `receivers` without an
/// escalation policy) are notified.
async fn escalate(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let (fp, ns) = match (param(&params, "fingerprint"), scope(&req)) {
        (Ok(f), Ok(n)) => (f, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let by = who(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: ReasonBody = match read_body(req, false).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let reason = body.reason.unwrap_or_default();
    if reason.trim().is_empty() {
        return fail(StatusCode::BAD_REQUEST, "say why: reason is required");
    }
    if let Err(r) = bounded("reason", &reason, MAX_COMMENT) {
        return r;
    }
    let cfg = p.install(&ns).unwrap_or_default();
    let _held = p.writes.lock().await;
    let result = change(&p, &ns, &fp, |a, now| {
        if a.phase == Phase::Escalated {
            return Err(fail(StatusCode::CONFLICT, "already escalated"));
        }
        super::engine::escalate(a, now, by.clone(), reason.trim());
        Ok(())
    });
    let (alert, _, rev) = match result {
        Ok(v) => v,
        Err(r) => return r,
    };
    let rule = cfg.rules.iter().find(|r| r.id == alert.rule);
    let receivers = super::engine::audience(rule, &alert, Event::Escalated);
    for job in p.jobs_for(&ns, &cfg, Event::Escalated, &alert, &receivers, rev) {
        p.deliverer.enqueue(job);
    }
    json_ok(alert)
}

/// `POST …/api/alerts/:fingerprint/resolve` — `{comment?}`. Only for a
/// condition driven by events (`security_events`): every other kind resolves
/// itself when what it watches recovers.
async fn resolve(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let (fp, ns) = match (param(&params, "fingerprint"), scope(&req)) {
        (Ok(f), Ok(n)) => (f, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let by = who(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: ReasonBody = match read_body(req, true).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let comment = body.reason.unwrap_or_default();
    if let Err(r) = bounded("comment", &comment, MAX_COMMENT) {
        return r;
    }
    let cfg = p.install(&ns).unwrap_or_default();
    let _held = p.writes.lock().await;
    let (alert, rev) = {
        let mut all = p.store.namespaces.lock().unwrap();
        let Some(state) = all.get_mut(&ns) else {
            return no_alert(&fp, &ns);
        };
        let Some(a) = state.alerts.get(&fp) else {
            return no_alert(&fp, &ns);
        };
        let rule = cfg.rules.iter().find(|r| r.id == a.rule);
        if rule.is_some_and(|r| !r.condition.event_driven()) {
            return fail(
                StatusCode::CONFLICT,
                format!(
                    "a {} alert resolves by itself when the condition clears; acknowledge it or \
                     silence it instead",
                    a.condition
                ),
            );
        }
        let before = state.clone();
        let text = if comment.trim().is_empty() {
            "resolved by hand".to_string()
        } else {
            comment.trim().to_string()
        };
        let alert = state
            .resolve(&fp, now_secs(), by, text)
            .expect("present above");
        let rev = state.rev;
        if let Err(e) = p.store.persist(&all) {
            all.insert(ns.clone(), before);
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("could not save: {e}"),
            );
        }
        (alert, rev)
    };
    // Start the rule's window over, so the same findings do not fire it again.
    if let Some(w) = p
        .runtime
        .lock()
        .unwrap()
        .security
        .get_mut(&(ns.clone(), alert.rule.clone()))
    {
        w.reset();
    }
    if alert.notified {
        let rule = cfg.rules.iter().find(|r| r.id == alert.rule);
        let receivers = super::engine::audience(rule, &alert, Event::Resolved);
        for job in p.jobs_for(&ns, &cfg, Event::Resolved, &alert, &receivers, rev) {
            p.deliverer.enqueue(job);
        }
    }
    json_ok(alert)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewProposal {
    kind: ProposalKind,
    body: serde_json::Value,
    rationale: String,
}

/// A proposed change to a security group: add addresses to one that exists,
/// or write a whole group.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupProposal {
    name: String,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    group: Option<crate::security_groups::GroupSpec>,
}

#[allow(clippy::result_large_err)]
fn validate_proposal(kind: ProposalKind, body: &serde_json::Value) -> Result<(), Response> {
    let bad = |m: String| Err(fail(StatusCode::BAD_REQUEST, m));
    match kind {
        ProposalKind::GuardRule => {
            let spec: crate::guard::RuleSpec = match serde_json::from_value(body.clone()) {
                Ok(s) => s,
                Err(e) => return bad(format!("body is not a guard rule: {e}")),
            };
            if let Err(e) = spec.build(now_secs()) {
                return bad(format!("body is not a valid guard rule: {e}"));
            }
        }
        ProposalKind::Silence => {
            let s: NewSilence = match serde_json::from_value(body.clone()) {
                Ok(s) => s,
                Err(e) => return bad(format!("body is not a silence: {e}")),
            };
            if let Err(e) = s.until.secs() {
                return bad(e);
            }
        }
        ProposalKind::SecurityGroup => {
            let g: GroupProposal = match serde_json::from_value(body.clone()) {
                Ok(g) => g,
                Err(e) => return bad(format!("body is not a security group change: {e}")),
            };
            if !crate::security_groups::is_valid_name(&g.name) {
                return bad(format!("{:?} is not a security group name", g.name));
            }
            if g.add.is_empty() == g.group.is_none() {
                return bad(
                    "give either add (addresses for an existing group) or group (a whole group)"
                        .into(),
                );
            }
            if let Some(c) = g
                .add
                .iter()
                .find(|c| crate::guard::IpPrefix::parse(c).is_none())
            {
                return bad(format!("{c:?} is not an IP address or CIDR block"));
            }
        }
    }
    Ok(())
}

/// `POST …/api/alerts/:fingerprint/proposals` — `{kind: guard_rule | silence
/// | security_group, body, rationale}`. An action for a person to approve.
async fn propose(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let (fp, ns) = match (param(&params, "fingerprint"), scope(&req)) {
        (Ok(f), Ok(n)) => (f, n),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let by = who(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: NewProposal = match read_body(req, false).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.rationale.trim().is_empty() {
        return fail(StatusCode::BAD_REQUEST, "say why: rationale is required");
    }
    if let Err(r) = bounded("rationale", &body.rationale, MAX_COMMENT) {
        return r;
    }
    if let Err(r) = validate_proposal(body.kind, &body.body) {
        return r;
    }
    let mut id = [0u8; 6];
    if openssl::rand::rand_bytes(&mut id).is_err() {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "no entropy for a proposal id",
        );
    }
    let id = format!("prop_{}", super::engine::hex(&id));
    let _held = p.writes.lock().await;
    let result = change(&p, &ns, &fp, |a, now| {
        if a.pending_proposals() >= MAX_PROPOSALS || a.proposals.len() >= 2 * MAX_PROPOSALS {
            return Err(fail(
                StatusCode::CONFLICT,
                format!("this incident already holds {MAX_PROPOSALS} proposals"),
            ));
        }
        a.proposals.push(Proposal {
            id: id.clone(),
            kind: body.kind,
            body: body.body.clone(),
            rationale: body.rationale.trim().to_string(),
            status: ProposalStatus::Pending,
            proposed_by: by.clone(),
            proposed_at: now,
            decided_by: None,
            decided_at: None,
            outcome: None,
        });
        a.record(
            now,
            EntryKind::Proposal,
            by.clone(),
            format!("{id}: {}", body.rationale.trim()),
        );
        Ok(())
    });
    match result {
        Ok((a, _, _)) => (
            StatusCode::CREATED,
            json_ok(json!({"proposal": id, "incident": a})),
        )
            .into_response(),
        Err(r) => r,
    }
}

/// Apply an approved proposal. Returns what happened.
fn apply(
    p: &AlertingPlugin,
    ns: &str,
    prop: &Proposal,
    approver: &Actor,
    admin: bool,
) -> Result<String, String> {
    let now = now_secs();
    match prop.kind {
        // Fleet guard rules are the operator's: approving records the
        // decision, and the operator applies it.
        ProposalKind::GuardRule => Ok(
            "approved; guard rules are fleet-wide, so the operator applies it with POST /security/rules \
             and this body"
                .into(),
        ),
        ProposalKind::Silence => {
            let s: NewSilence = serde_json::from_value(prop.body.clone()).map_err(|e| e.to_string())?;
            let until = s.until.secs()?;
            if until <= now {
                return Err("the silence it proposed has already ended".into());
            }
            if until > now + MAX_SILENCE_SECS {
                return Err("a silence may last at most 90 days".into());
            }
            let mut id = [0u8; 8];
            openssl::rand::rand_bytes(&mut id).map_err(|e| e.to_string())?;
            let silence = Silence {
                id: format!("sil_{}", super::engine::hex(&id)),
                matchers: s.matchers,
                until,
                comment: if s.comment.is_empty() { prop.rationale.clone() } else { s.comment },
                created_by: Some(approver.id.clone()),
                created_at: now,
            };
            let mut all = p.store.namespaces.lock().unwrap();
            let state = all.entry(ns.to_string()).or_default();
            state.silences.retain(|s| s.until > now);
            if state.silences.len() >= MAX_SILENCES {
                return Err(format!("namespace already has {MAX_SILENCES} silences"));
            }
            state.silences.push(silence.clone());
            Ok(format!("silence {} until {until}", silence.id))
        }
        ProposalKind::SecurityGroup => {
            if !admin {
                return Err("changing security groups needs admin over all of the namespace".into());
            }
            let groups = p.security_groups.get().ok_or("this app-lb keeps no security groups")?;
            let g: GroupProposal = serde_json::from_value(prop.body.clone()).map_err(|e| e.to_string())?;
            let spec = match g.group {
                Some(spec) => spec,
                None => {
                    let cur = groups
                        .get(ns, &g.name)
                        .ok_or_else(|| format!("no security group {:?} to add to", g.name))?;
                    crate::security_groups::GroupSpec {
                        description: cur.description,
                        cidrs: cur.cidrs.into_iter().chain(g.add).collect(),
                        deployments: cur.deployments,
                        mode: cur.mode,
                    }
                }
            };
            let (view, _) = groups
                .put(ns, &g.name, spec, Some(approver.id.clone()), now)
                .map_err(|e| e.to_string())?;
            Ok(format!("security group {} now lists {} address(es)", view.name, view.cidrs.len()))
        }
    }
}

/// `POST …/api/alerts/:fingerprint/proposals/:proposal/approve|reject` —
/// `{comment?}`. A person decides; the agent that proposed it may withdraw
/// it (reject) but never approve.
async fn decide(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let (fp, ns, pid, decision) = match (
        param(&params, "fingerprint"),
        scope(&req),
        param(&params, "proposal"),
        param(&params, "decision"),
    ) {
        (Ok(f), Ok(n), Ok(i), Ok(d)) => (f, n, i, d),
        (Err(r), ..) | (_, Err(r), ..) | (_, _, Err(r), _) | (.., Err(r)) => return r,
    };
    let approve = match decision.as_str() {
        "approve" => true,
        "reject" => false,
        _ => return fail(StatusCode::NOT_FOUND, "decide with …/approve or …/reject"),
    };
    let by = who(&req);
    let admin = namespace_admin(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: ReasonBody = match read_body(req, true).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let comment = body.reason.unwrap_or_default();
    if let Err(r) = bounded("comment", &comment, MAX_COMMENT) {
        return r;
    }
    let _held = p.writes.lock().await;
    // Find it first: applying happens outside the state lock.
    let prop = {
        let all = p.store.namespaces.lock().unwrap();
        let Some(a) = all.get(&ns).and_then(|s| s.alerts.get(&fp)) else {
            return no_alert(&fp, &ns);
        };
        match a.proposals.iter().find(|x| x.id == pid) {
            Some(x) if x.status == ProposalStatus::Pending => x.clone(),
            Some(_) => {
                return fail(
                    StatusCode::CONFLICT,
                    format!("proposal {pid:?} was already decided"),
                );
            }
            None => {
                return fail(
                    StatusCode::NOT_FOUND,
                    format!("no proposal {pid:?} on this incident"),
                );
            }
        }
    };
    if approve && by.kind != ActorKind::Human {
        return fail(
            StatusCode::FORBIDDEN,
            "a proposal is approved by a person, not by a token",
        );
    }
    if !approve && by.kind != ActorKind::Human && by != prop.proposed_by {
        return fail(
            StatusCode::FORBIDDEN,
            "only a person, or the agent that proposed it, may reject a proposal",
        );
    }
    let outcome = if approve {
        match apply(&p, &ns, &prop, &by, admin) {
            Ok(o) => o,
            Err(e) => {
                return fail(
                    StatusCode::CONFLICT,
                    format!("could not apply the proposal: {e}"),
                );
            }
        }
    } else if comment.trim().is_empty() {
        "rejected".to_string()
    } else {
        format!("rejected: {}", comment.trim())
    };
    let result = change(&p, &ns, &fp, |a, now| {
        if let Some(x) = a.proposals.iter_mut().find(|x| x.id == pid) {
            x.status = if approve {
                ProposalStatus::Approved
            } else {
                ProposalStatus::Rejected
            };
            x.decided_by = Some(by.clone());
            x.decided_at = Some(now);
            x.outcome = Some(outcome.clone());
        }
        a.record(
            now,
            if approve {
                EntryKind::Approved
            } else {
                EntryKind::Rejected
            },
            by.clone(),
            format!("{pid}: {outcome}"),
        );
        Ok(())
    });
    match result {
        Ok((a, _, _)) => json_ok(a),
        Err(r) => r,
    }
}

struct IncidentQuery {
    after: Option<String>,
    status: Option<String>,
    limit: Option<usize>,
}

/// `GET …/api/incidents?after=<rev>&status=<phase>&limit=` — incidents that
/// changed after `after`, oldest change first, each at its latest state.
/// Pass back `next_after` to resume; `rev` is the namespace's newest, so a
/// cursor above it means the history was reset.
async fn incidents(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let pairs: HashMap<String, String> =
        url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let q = IncidentQuery {
        after: pairs.get("after").cloned(),
        status: pairs.get("status").cloned(),
        limit: match pairs.get("limit").map(|l| l.parse::<usize>()) {
            None => None,
            Some(Ok(n)) => Some(n),
            Some(Err(_)) => return fail(StatusCode::BAD_REQUEST, "limit must be a number"),
        },
    };
    let after: u64 = match q.after.as_deref().filter(|s| !s.is_empty()) {
        None => 0,
        Some(a) => match a.parse() {
            Ok(n) => n,
            Err(_) => {
                return fail(
                    StatusCode::BAD_REQUEST,
                    format!("after must be a revision; got {a:?}"),
                );
            }
        },
    };
    let phase: Option<Phase> = match q.status.as_deref().filter(|s| !s.is_empty()) {
        None => None,
        Some(s) => match serde_json::from_value(json!(s)) {
            Ok(p) => Some(p),
            Err(_) => {
                return fail(
                    StatusCode::BAD_REQUEST,
                    format!("status must be open, acknowledged, escalated or resolved; got {s:?}"),
                );
            }
        },
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let now = now_secs();
    let all = p.store.namespaces.lock().unwrap();
    let (mut list, rev): (Vec<AlertView>, u64) = match all.get(&ns) {
        None => (vec![], 0),
        Some(s) => (
            s.alerts
                .values()
                .filter(|a| a.status == AlertStatus::Firing)
                .map(|a| AlertView {
                    silenced: s.silenced(a, now),
                    alert: a.clone(),
                })
                .chain(s.resolved.iter().map(|a| AlertView {
                    silenced: false,
                    alert: a.clone(),
                }))
                .filter(|v| v.alert.rev > after)
                .filter(|v| phase.is_none_or(|ph| v.alert.phase == ph))
                .collect(),
            s.rev,
        ),
    };
    drop(all);
    list.sort_by_key(|v| v.alert.rev);
    let more = list.len() > limit;
    list.truncate(limit);
    let next_after = list.last().map_or(after.min(rev), |v| v.alert.rev);
    json_ok(json!({
        "namespace": ns,
        "incidents": list,
        "next_after": next_after.to_string(),
        "rev": rev.to_string(),
        "more": more,
    }))
}

// ---- rules, receivers and checks at runtime ------------------------------------

/// Edit the namespace's install configuration and save it through the
/// plugin host, which validates it exactly as an install would.
async fn edit_install(
    p: &Arc<AlertingPlugin>,
    ns: &str,
    by: Option<String>,
    f: impl FnOnce(&mut AlertingConfig) -> Result<(), Response>,
) -> Result<Arc<AlertingConfig>, Response> {
    let Some(host) = p.host.get().and_then(std::sync::Weak::upgrade) else {
        return Err(fail(
            StatusCode::NOT_IMPLEMENTED,
            "rules cannot be edited here; reinstall the plugin with the new configuration",
        ));
    };
    let _held = p.writes.lock().await;
    let mut cfg = (*p.install(ns).unwrap_or_default()).clone();
    f(&mut cfg)?;
    let value = serde_json::to_value(&cfg)
        .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match host.install(super::PLUGIN_ID, ns, value, by).await {
        Ok(_) => Ok(p.install(ns).unwrap_or_default()),
        Err(crate::plugins::SetError::Invalid(e)) => Err(fail(StatusCode::BAD_REQUEST, e)),
        Err(e) => Err(fail(StatusCode::CONFLICT, e.to_string())),
    }
}

/// Put `item` in `list` by id, replacing one with the same id.
fn upsert<T>(list: &mut Vec<T>, item: T, id: impl Fn(&T) -> &str) -> bool {
    let key = id(&item).to_string();
    match list.iter().position(|x| id(x) == key) {
        Some(i) => {
            list[i] = item;
            false
        }
        None => {
            list.push(item);
            true
        }
    }
}

/// The body of a `PUT …/:id`: the object, its `id` taken from the path when
/// absent and refused when it disagrees.
#[allow(clippy::result_large_err)]
async fn item_body<T: for<'de> Deserialize<'de>>(req: Request, id: &str) -> Result<T, Response> {
    let mut v: serde_json::Value = read_body(req, false).await?;
    let Some(obj) = v.as_object_mut() else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "the body must be a JSON object",
        ));
    };
    match obj.get("id").and_then(|x| x.as_str()) {
        Some(given) if given != id => {
            return Err(fail(
                StatusCode::BAD_REQUEST,
                format!("the body's id {given:?} is not the path's {id:?}"),
            ));
        }
        _ => {
            obj.insert("id".into(), json!(id));
        }
    }
    serde_json::from_value(v)
        .map_err(|e| fail(StatusCode::BAD_REQUEST, format!("invalid body: {e}")))
}

fn rule_view(r: &Rule) -> serde_json::Value {
    serde_json::to_value(r).unwrap_or_default()
}

/// `GET …/api/rules`
async fn list_rules(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let cfg = p.install(&ns).unwrap_or_default();
    json_ok(json!({"namespace": ns, "rules": cfg.rules.iter().map(rule_view).collect::<Vec<_>>()}))
}

macro_rules! item_routes {
    ($put:ident, $delete:ident, $param:literal, $ty:ty, $field:ident, $what:literal) => {
        async fn $put(
            State(p): State<Arc<AlertingPlugin>>,
            Path(params): Path<HashMap<String, String>>,
            req: Request,
        ) -> Response {
            let (id, ns) = match (param(&params, $param), scope(&req)) {
                (Ok(i), Ok(n)) => (i, n),
                (Err(r), _) | (_, Err(r)) => return r,
            };
            let by = actor(&req);
            let item: $ty = match item_body(req, &id).await {
                Ok(i) => i,
                Err(r) => return r,
            };
            let mut created = false;
            match edit_install(&p, &ns, by, |cfg| {
                created = upsert(&mut cfg.$field, item, |x| x.id.as_str());
                Ok(())
            })
            .await
            {
                Ok(cfg) => {
                    let saved = cfg.$field.iter().find(|x| x.id == id).map(|x| serde_json::to_value(x).unwrap_or_default());
                    let status = if created { StatusCode::CREATED } else { StatusCode::OK };
                    (status, json_ok(saved)).into_response()
                }
                Err(r) => r,
            }
        }

        async fn $delete(
            State(p): State<Arc<AlertingPlugin>>,
            Path(params): Path<HashMap<String, String>>,
            req: Request,
        ) -> Response {
            let (id, ns) = match (param(&params, $param), scope(&req)) {
                (Ok(i), Ok(n)) => (i, n),
                (Err(r), _) | (_, Err(r)) => return r,
            };
            let by = actor(&req);
            match edit_install(&p, &ns, by, |cfg| {
                let before = cfg.$field.len();
                cfg.$field.retain(|x| x.id != id);
                if cfg.$field.len() == before {
                    return Err(fail(StatusCode::NOT_FOUND, format!(concat!("no ", $what, " {:?} in namespace \"{}\""), id, ns)));
                }
                Ok(())
            })
            .await
            {
                Ok(_) => json_ok(json!({"deleted": id})),
                Err(r) => r,
            }
        }
    };
}

item_routes!(put_rule, delete_rule, "rule", Rule, rules, "rule");
item_routes!(
    put_receiver,
    delete_receiver,
    "receiver",
    Receiver,
    receivers,
    "receiver"
);
item_routes!(put_check, delete_check, "check", Check, checks, "check");

/// `GET …/api/receivers` — origins only: a webhook path is often a secret.
async fn list_receivers(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let cfg = p.install(&ns).unwrap_or_default();
    json_ok(json!({"namespace": ns, "receivers": receiver_views(&cfg)}))
}

fn receiver_views(cfg: &AlertingConfig) -> Vec<ReceiverView> {
    cfg.receivers
        .iter()
        .map(|r| ReceiverView {
            id: r.id.clone(),
            format: r.format,
            endpoint: url::Url::parse(&r.url)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_default(),
            signed: r.secret.is_some(),
        })
        .collect()
}

/// `GET …/api/alerts` — pending and firing, then the recently resolved
/// (newest first).
async fn alerts(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let now = now_secs();
    let all = p.store.namespaces.lock().unwrap();
    let (active, resolved): (Vec<AlertView>, Vec<AlertView>) = match all.get(&ns) {
        None => (vec![], vec![]),
        Some(s) => (
            s.alerts
                .values()
                .map(|a| AlertView { silenced: s.silenced(a, now), alert: a.clone() })
                .collect(),
            s.resolved
                .iter()
                .rev()
                .map(|a| AlertView { silenced: false, alert: a.clone() })
                .collect(),
        ),
    };
    drop(all);
    json_ok(json!({"namespace": ns, "active": active, "resolved": resolved}))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBody {
    #[serde(default)]
    comment: Option<String>,
}

/// `POST …/api/alerts/:fingerprint/ack` — `{comment?}`. Stops the repeats
/// until the alert resolves.
async fn ack(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let fp = match param(&params, "fingerprint") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let by = actor(&req).unwrap_or_else(|| "operator".into());
    let actor_ = who(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: AckBody = match read_body(req, true).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.comment.as_ref().is_some_and(|c| c.len() > MAX_COMMENT) {
        return fail(StatusCode::BAD_REQUEST, format!("comment is longer than {MAX_COMMENT} bytes"));
    }
    let _held = p.writes.lock().await;
    let mut all = p.store.namespaces.lock().unwrap();
    let Some(state) = all.get_mut(&ns) else {
        return no_alert(&fp, &ns);
    };
    let before = state.clone();
    let Some(alert) = state.alerts.get_mut(&fp) else {
        return no_alert(&fp, &ns);
    };
    let now = now_secs();
    alert.acked_by = Some(by);
    alert.acked_at = Some(now);
    alert.ack_comment = body.comment.clone();
    if alert.status == AlertStatus::Firing {
        // A person's acknowledgement takes the incident; an agent's stops
        // the escalation clock but does not take it back from people.
        let human = actor_.kind == ActorKind::Human;
        if human || alert.phase != Phase::Escalated {
            alert.phase = Phase::Acknowledged;
        }
        if human || alert.owner.is_none() {
            alert.owner = Some(actor_.clone());
        }
        alert.record(
            now,
            EntryKind::Acked,
            actor_,
            body.comment.unwrap_or_default(),
        );
        let rev = state.next_rev();
        state.alerts.get_mut(&fp).expect("present").rev = rev;
    }
    let view = state.alerts[&fp].clone();
    if let Err(e) = p.store.persist(&all) {
        all.insert(ns.clone(), before);
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("could not save the acknowledgement: {e}"),
        );
    }
    drop(all);
    json_ok(view)
}

/// `GET …/api/silences`
async fn silences(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let now = now_secs();
    let list: Vec<Silence> = p
        .store
        .namespaces
        .lock()
        .unwrap()
        .get(&ns)
        .map(|s| s.silences.iter().filter(|s| s.until > now).cloned().collect())
        .unwrap_or_default();
    json_ok(json!({"namespace": ns, "silences": list}))
}

/// `until` as unix seconds or RFC 3339.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Until {
    Unix(u64),
    Text(String),
}

impl Until {
    fn secs(&self) -> Result<u64, String> {
        match self {
            Until::Unix(n) => Ok(*n),
            Until::Text(s) => chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| format!("until {s:?} is not RFC 3339: {e}"))
                .and_then(|t| u64::try_from(t.timestamp()).map_err(|_| "until is before 1970".into())),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSilence {
    #[serde(default)]
    matchers: Matchers,
    until: Until,
    #[serde(default)]
    comment: String,
}

/// `POST …/api/silences` — `{matchers: {rule?, deployment?, severity?},
/// until, comment?}`. An empty matcher set silences the whole namespace.
async fn create_silence(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let by = actor(&req);
    if let Err(r) = writable(&p) {
        return r;
    }
    let body: NewSilence = match read_body(req, false).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let now = now_secs();
    let until = match body.until.secs() {
        Ok(t) => t,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e),
    };
    if until <= now {
        return fail(StatusCode::BAD_REQUEST, "until must be in the future");
    }
    if until > now + MAX_SILENCE_SECS {
        return fail(StatusCode::BAD_REQUEST, "a silence may last at most 90 days");
    }
    if body.comment.len() > MAX_COMMENT {
        return fail(StatusCode::BAD_REQUEST, format!("comment is longer than {MAX_COMMENT} bytes"));
    }
    for v in [&body.matchers.rule, &body.matchers.deployment].into_iter().flatten() {
        if v.is_empty() || v.len() > 128 {
            return fail(StatusCode::BAD_REQUEST, "a matcher must be 1–128 bytes");
        }
    }
    let mut id = [0u8; 8];
    if openssl::rand::rand_bytes(&mut id).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "no entropy for a silence id");
    }
    let silence = Silence {
        id: format!("sil_{}", super::engine::hex(&id)),
        matchers: body.matchers,
        until,
        comment: body.comment,
        created_by: by,
        created_at: now,
    };
    let _held = p.writes.lock().await;
    let mut all = p.store.namespaces.lock().unwrap();
    let state = all.entry(ns.clone()).or_default();
    state.silences.retain(|s| s.until > now);
    if state.silences.len() >= MAX_SILENCES {
        return fail(StatusCode::CONFLICT, format!("namespace \"{ns}\" already has {MAX_SILENCES} silences"));
    }
    state.silences.push(silence.clone());
    if let Err(e) = p.store.persist(&all) {
        if let Some(s) = all.get_mut(&ns) {
            s.silences.retain(|s| s.id != silence.id);
        }
        return fail(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save the silence: {e}"));
    }
    drop(all);
    (StatusCode::CREATED, json_ok(silence)).into_response()
}

/// `DELETE …/api/silences/:id`
async fn delete_silence(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let id = match param(&params, "silence") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    if let Err(r) = writable(&p) {
        return r;
    }
    let _held = p.writes.lock().await;
    let mut all = p.store.namespaces.lock().unwrap();
    let Some(state) = all.get_mut(&ns) else {
        return fail(StatusCode::NOT_FOUND, format!("no silence {id:?} in namespace \"{ns}\""));
    };
    let Some(pos) = state.silences.iter().position(|s| s.id == id) else {
        return fail(StatusCode::NOT_FOUND, format!("no silence {id:?} in namespace \"{ns}\""));
    };
    let removed = state.silences.remove(pos);
    if let Err(e) = p.store.persist(&all) {
        if let Some(s) = all.get_mut(&ns) {
            s.silences.insert(pos, removed);
        }
        return fail(StatusCode::INTERNAL_SERVER_ERROR, format!("could not save: {e}"));
    }
    drop(all);
    json_ok(json!({"deleted": id}))
}

#[derive(Debug, Serialize)]
struct CheckView {
    id: String,
    deployment: String,
    path: String,
    interval_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expect_status: Option<u16>,
    min_passing: u32,
    /// `None` until the check first runs.
    result: Option<CheckResult>,
}

/// `GET …/api/checks`
async fn checks(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let cfg = p.install(&ns).unwrap_or_default();
    let rt = p.runtime.lock().unwrap();
    let results = rt.checks.get(&ns);
    let list: Vec<CheckView> = cfg
        .checks
        .iter()
        .map(|c| CheckView {
            id: c.id.clone(),
            deployment: c.deployment.clone(),
            path: c.path.clone(),
            interval_secs: c.interval_secs,
            expect_status: c.expect_status,
            min_passing: c.min_passing,
            result: results.and_then(|r| r.get(&c.id)).cloned(),
        })
        .collect();
    drop(rt);
    json_ok(json!({"namespace": ns, "checks": list}))
}

/// `GET …/api/deliveries` — the last webhooks, newest first.
async fn deliveries(State(p): State<Arc<AlertingPlugin>>, req: Request) -> Response {
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let list: Vec<DeliveryRecord> = p.deliverer.log(&ns);
    json_ok(json!({"namespace": ns, "deliveries": list}))
}

/// `POST …/api/receivers/:id/test` — queue an `alert.test` webhook.
async fn test_receiver(
    State(p): State<Arc<AlertingPlugin>>,
    Path(params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let id = match param(&params, "receiver") {
        Ok(v) => v,
        Err(r) => return r,
    };
    let ns = match scope(&req) {
        Ok(ns) => ns,
        Err(r) => return r,
    };
    let by = actor(&req).unwrap_or_else(|| "operator".into());
    let Some(cfg) = p.install(&ns) else {
        return fail(StatusCode::NOT_FOUND, format!("no receiver {id:?} in namespace \"{ns}\""));
    };
    let Some(receiver) = cfg.receivers.iter().find(|r| r.id == id) else {
        return fail(StatusCode::NOT_FOUND, format!("no receiver {id:?} in namespace \"{ns}\""));
    };
    let now = now_secs();
    let payload = AlertPayload {
        fingerprint: "test".into(),
        rule: "test".into(),
        deployment: String::new(),
        severity: "info".into(),
        summary: format!("test notification for receiver {id}, sent by {by}"),
        started_at: Some(now),
        resolved_at: None,
        labels: [("namespace".to_string(), ns.clone())].into(),
    };
    let delivery_id = delivery::new_delivery_id();
    p.deliverer.enqueue(Job {
        namespace: ns.clone(),
        receiver: receiver.clone(),
        event: delivery::event_header("test"),
        fingerprint: None,
        body: delivery::body(
            receiver.format,
            &ns,
            "test",
            &payload,
            &delivery_id,
            &Default::default(),
        ),
        delivery_id: delivery_id.clone(),
    });
    (
        StatusCode::ACCEPTED,
        json_ok(json!({"delivery_id": delivery_id, "receiver": id, "status": "queued"})),
    )
        .into_response()
}
