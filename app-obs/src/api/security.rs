//! `…/api/security/events` and `…/api/security/summary`: app-lb's security
//! findings, durable and fleet-wide.
//!
//! app-lb keeps a few hundred recent findings in memory on each host; this is
//! the record that survives a restart and spans every host that ships here.
//! See [`crate::query::security`] for the two read modes. A namespace route
//! sees only findings attributed to one of its deployments; a finding app-lb
//! could not attribute is the operator's alone.

use super::{
    ApiError, ApiState, namespace_param, non_empty, resolve_range, resolve_window, visible_in,
};
use crate::query::{Cursor, FEED_SETTLE_MS, MAX_SECURITY_LIMIT, SecurityFilter};
use crate::store::schema::severity_rank;
use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Deserialize)]
pub(super) struct SecurityParams {
    window: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    /// Minimum severity: info, low, medium, high, critical.
    severity: Option<String>,
    /// A rule, or a prefix ending in `.` (`auth.`).
    rule: Option<String>,
    deployment: Option<String>,
    class: Option<String>,
    client: Option<String>,
    limit: Option<usize>,
    /// List mode: page backward from here (epoch ms, inclusive).
    before: Option<i64>,
    /// Feed mode: every snapshot after this cursor, in ingest order. `0`
    /// starts from the beginning of retention; a returned `next_after` resumes.
    after: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(super) enum EventsResponse {
    List {
        mode: &'static str,
        from_ms: i64,
        to_ms: i64,
        #[serde(flatten)]
        page: crate::query::security::ListPage,
    },
    Feed {
        mode: &'static str,
        /// How far behind ingest the feed runs; see `settled_to`.
        settle_ms: i64,
        #[serde(flatten)]
        page: crate::query::security::FeedPage,
    },
}

#[derive(Debug, Serialize)]
pub(super) struct SummaryResponse {
    from_ms: i64,
    to_ms: i64,
    #[serde(flatten)]
    summary: crate::query::security::Summary,
}

fn filter(params: &SecurityParams, namespace: Option<&str>) -> Result<SecurityFilter, ApiError> {
    let min_severity = match non_empty(params.severity.clone()) {
        None => None,
        Some(s) => Some(severity_rank(&s).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "severity must be one of info, low, medium, high, critical; got {s:?}"
            ))
        })?),
    };
    Ok(SecurityFilter {
        namespace: namespace.map(str::to_string),
        deployment: non_empty(params.deployment.clone()),
        min_severity,
        rule: non_empty(params.rule.clone()),
        class: non_empty(params.class.clone()),
        client: non_empty(params.client.clone()),
        limit: params.limit.unwrap_or(200).clamp(1, MAX_SECURITY_LIMIT),
    })
}

/// A namespace may only name its own deployments.
fn check_scope(state: &ApiState, ns: &str, params: &SecurityParams) -> Result<(), ApiError> {
    match non_empty(params.deployment.clone()) {
        Some(id) if !visible_in(state, ns, &id) => Err(ApiError::NotFound),
        _ => Ok(()),
    }
}

async fn events_view(
    state: &ApiState,
    params: SecurityParams,
    namespace: Option<&str>,
) -> Result<Json<EventsResponse>, ApiError> {
    let filter = filter(&params, namespace)?;
    if let Some(raw) = non_empty(params.after.clone()) {
        let cursor = Cursor::parse(&raw).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "after must be a cursor returned as next_after (or 0 to start); got {raw:?}"
            ))
        })?;
        let page = state
            .engine
            .security_feed(&cursor, &filter, Utc::now().timestamp_millis())
            .await?;
        return Ok(Json(EventsResponse::Feed {
            mode: "feed",
            settle_ms: FEED_SETTLE_MS,
            page,
        }));
    }
    let (_, window) = resolve_window(params.window.as_deref());
    let window = resolve_range(window, params.from, params.to);
    let page = state
        .engine
        .security_list(window, &filter, params.before)
        .await?;
    Ok(Json(EventsResponse::List {
        mode: "list",
        from_ms: window.start_ms(),
        to_ms: window.end_ms(),
        page,
    }))
}

async fn summary_view(
    state: &ApiState,
    params: SecurityParams,
    namespace: Option<&str>,
) -> Result<Json<SummaryResponse>, ApiError> {
    let filter = filter(&params, namespace)?;
    let (_, window) = resolve_window(params.window.as_deref());
    let window = resolve_range(window, params.from, params.to);
    let summary = state.engine.security_summary(window, &filter).await?;
    Ok(Json(SummaryResponse {
        from_ms: window.start_ms(),
        to_ms: window.end_ms(),
        summary,
    }))
}

/// `GET /api/security/events`
pub(super) async fn events(
    State(state): State<ApiState>,
    Query(params): Query<SecurityParams>,
) -> Result<Json<EventsResponse>, ApiError> {
    events_view(&state, params, None).await
}

/// `GET /ns/{ns}/api/security/events`
pub(super) async fn ns_events(
    State(state): State<ApiState>,
    Path(ns): Path<String>,
    Query(params): Query<SecurityParams>,
) -> Result<Json<EventsResponse>, ApiError> {
    let ns = namespace_param(&ns)?;
    check_scope(&state, ns, &params)?;
    events_view(&state, params, Some(ns)).await
}

/// `GET /api/security/summary`
pub(super) async fn summary(
    State(state): State<ApiState>,
    Query(params): Query<SecurityParams>,
) -> Result<Json<SummaryResponse>, ApiError> {
    summary_view(&state, params, None).await
}

/// `GET /ns/{ns}/api/security/summary`
pub(super) async fn ns_summary(
    State(state): State<ApiState>,
    Path(ns): Path<String>,
    Query(params): Query<SecurityParams>,
) -> Result<Json<SummaryResponse>, ApiError> {
    let ns = namespace_param(&ns)?;
    check_scope(&state, ns, &params)?;
    summary_view(&state, params, Some(ns)).await
}
