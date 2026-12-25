//! The approval routes of approval-gated grants (ADR 0050).
//!
//! The app reads the held calls of its environment and decides them with an
//! API key that has a `grant_approvals` scope. The agent reads the request
//! of its own grant with its grant token, and can wait for the decision.

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use serde_json::{Value, json};
use uuid::Uuid;

use super::grants::GrantHolder;
use super::{ApiError, ApiResult, Env, invalid, query_get, query_pairs};
use crate::error::Error;
use crate::service::{
    ApprovalHistory, ApprovalStatus, DecisionCounts, GrantApproval, MAX_GRANT_APPROVALS, SanMateo,
};

/// The default number of rows of the list.
const DEFAULT_APPROVALS: u32 = 100;

fn approval_id(id: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| ApiError(Error::UnknownApproval(id.to_owned())))
}

/// The approval routes, for [`super::router`].
pub(super) fn routes() -> axum::Router<SanMateo> {
    use axum::routing::{get, post};
    axum::Router::new()
        .route("/grant-approvals", get(list_approvals))
        .route("/grant-approvals/{id}", get(get_approval))
        .route("/grant-approvals/{id}/history", get(approval_history))
        .route("/grant-approvals/{id}/approve", post(approve))
        .route("/grant-approvals/{id}/deny", post(deny))
        .route("/grant/approvals/{id}", get(holder_approval))
}

/// Refuses each query parameter that is not in `known`.
fn only_known(pairs: &[(String, String)], known: &[&str]) -> ApiResult<()> {
    match pairs.iter().find(|(k, _)| !known.contains(&k.as_str())) {
        Some((name, _)) => Err(invalid(format!("unknown query parameter {name}"))),
        None => Ok(()),
    }
}

/// `GET /grant-approvals`: the approval requests of the environment, newest
/// first. `status` filters, `limit` caps the rows (default 100, at most
/// 1000).
pub(super) async fn list_approvals(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let pairs = query_pairs(q.as_deref());
    only_known(&pairs, &["status", "limit"])?;
    let status = query_get(&pairs, "status")
        .map(|s| {
            ApprovalStatus::parse(s)
                .ok_or_else(|| invalid("status must be pending, approved, denied, used or expired"))
        })
        .transpose()?;
    let limit = match query_get(&pairs, "limit") {
        Some(v) => v
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=MAX_GRANT_APPROVALS).contains(n))
            .ok_or_else(|| invalid("limit must be a whole number from 1 to 1000"))?,
        None => DEFAULT_APPROVALS,
    };
    let rows = san.list_grant_approvals(&env, status, limit).await?;
    let data: Vec<Value> = rows.iter().map(GrantApproval::to_json).collect();
    Ok(axum::Json(super::list_reply("data", data)))
}

/// `GET /grant-approvals/{id}`: one approval request.
pub(super) async fn get_approval(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let a = san.get_grant_approval(&env, approval_id(&id)?).await?;
    Ok(axum::Json(json!({ "data": a.to_json() })))
}

/// `GET /grant-approvals/{id}/history`: how a person decided the earlier
/// calls that are like the held call (ADR 0056).
pub(super) async fn approval_history(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let h = san.grant_approval_history(&env, approval_id(&id)?).await?;
    Ok(axum::Json(json!({ "data": history_json(&h) })))
}

fn history_json(h: &ApprovalHistory) -> Value {
    let part = |c: &DecisionCounts| {
        json!({
            "approved": c.approved,
            "denied": c.denied,
            "last": c.last.map(|d| json!({
                "id": d.id,
                "decision": if d.approved { "approved" } else { "denied" },
                "decided_at": d.decided_at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            })),
        })
    };
    json!({
        "approval_id": h.approval_id,
        "precedent": h.precedent.as_str(),
        "same_call": part(&h.same_call),
        "same_path": part(&h.same_path),
        "similar": part(&h.similar),
        "similar_path": h.similar_path,
        "complete": h.complete,
    })
}

/// `POST /grant-approvals/{id}/approve`: the next same call goes through,
/// once. The body must be empty or `{}`.
pub(super) async fn approve(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    decide(&san, &env, &id, &body, true).await
}

/// `POST /grant-approvals/{id}/deny`: the same call is refused until the
/// denial ends. The body must be empty or `{}`.
pub(super) async fn deny(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    decide(&san, &env, &id, &body, false).await
}

async fn decide(
    san: &SanMateo,
    env: &str,
    id: &str,
    body: &Bytes,
    approve: bool,
) -> ApiResult<axum::Json<Value>> {
    let id = approval_id(id)?;
    match super::body_json::<Option<Value>>(body)? {
        None => {}
        Some(Value::Object(m)) if m.is_empty() => {}
        Some(_) => return Err(invalid("the body must be empty or {}")),
    }
    let a = san.decide_grant_approval(env, id, approve).await?;
    Ok(axum::Json(json!({ "data": a.to_json() })))
}

/// `GET /grant/approvals/{id}`: the holder reads a request of its own grant.
/// `wait_ms` (at most 25000) waits while the request is pending. The token
/// passes the DPoP sender check of [`GrantHolder`] (ADR 0046).
pub(super) async fn holder_approval(
    State(san): State<SanMateo>,
    holder: GrantHolder,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    let pairs = query_pairs(q.as_deref());
    only_known(&pairs, &["wait_ms"])?;
    let wait = match query_get(&pairs, "wait_ms") {
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| *n <= crate::service::MAX_APPROVAL_POLL_MS)
            .ok_or_else(|| invalid("wait_ms must be a whole number from 0 to 25000"))?,
        None => 0,
    };
    let a = san.grant_approval(token, approval_id(&id)?, wait).await?;
    Ok(axum::Json(json!({ "data": a.to_json() })))
}
