//! The grant routes.
//!
//! An API key with a `grants` scope manages the grants of its environment.
//! An agent holds only a grant token. With it, the agent narrows its grant
//! and calls the proxy. The grant token never reaches a route that takes a
//! secret key.

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequestParts, Path, RawQuery, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::{IntoResponse as _, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::dpop::{one_proof, presented_token, request_urls};
use super::{
    ApiError, ApiResult, Caller, Env, body_json, header_str, invalid, proxy_request,
    proxy_response, query_get, query_pairs, rfc3339,
};
use crate::error::Error;
use crate::purpose::{CallPurpose, GOAL_HEADER, INTENT_HEADER};
use crate::service::{
    AuditRows, AuthorizationDetail, DEFAULT_RUNWAY_WINDOW_MS, Grant, GrantCall, GrantCreated,
    GrantRunway, GrantSpec, GrantTree, NarrowSpec, RehearsalSpec, SanMateo, TokenPresentation,
    from_authorization_details, to_authorization_details, verdict_name,
};
use crate::store::{ApprovalMode, GrantCallRow, GrantIntegration};

/// The default number of call log rows.
const DEFAULT_CALLS: u32 = 100;

fn grant_json(g: &Grant) -> Value {
    json!({
        "id": g.id,
        "parent_id": g.parent_id,
        "display_name": g.display_name,
        "end_user_id": g.end_user_id,
        "integrations": g.integrations,
        "authorization_details": to_authorization_details(&g.integrations),
        "expires_at": rfc3339(g.expires_at),
        "require_purpose": g.require_purpose,
        "approval": g.approval,
        "max_uses": g.max_uses,
        "uses": g.uses,
        "created_at": rfc3339(g.created_at),
        "revoked_at": g.revoked_at.map(rfc3339),
        "last_used_at": g.last_used_at.map(rfc3339),
        "require_dpop": g.require_dpop,
        "dpop_jkt": g.dpop_jkt,
        "actor": g.actor,
    })
}

fn created_json(c: &GrantCreated) -> Value {
    let mut v = grant_json(&c.grant);
    v["token"] = json!(c.token.expose());
    json!({ "data": v })
}

fn call_json(c: &GrantCallRow) -> Value {
    json!({
        "id": c.id,
        "integration": c.integration,
        "connection_id": c.connection_id,
        "method": c.method,
        "path": c.path,
        "status": c.status,
        "verdict": verdict_name(c.verdict),
        "at": rfc3339(c.at),
        "goal": c.goal,
        "intent": c.intent,
    })
}

fn grant_id(id: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| ApiError(Error::UnknownGrant(id.to_owned())))
}

/// The grant token of a holder request, after the DPoP sender check of
/// [`SanMateo::grant_sender`] (ADR 0046). Each route that takes a grant
/// token takes it through this extractor.
pub(super) struct GrantHolder(pub(super) String);

/// A mark on an inner request of a grant MCP tool: the outer request
/// passed the sender check with this grant token. The mark is a request
/// extension, so no client can send it.
#[derive(Clone)]
pub(super) struct SenderChecked(pub(super) String);

impl FromRequestParts<SanMateo> for GrantHolder {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, san: &SanMateo) -> ApiResult<Self> {
        let (dpop_scheme, token) = presented_token(&parts.headers).ok_or_else(|| {
            ApiError(Error::Unauthorized(
                "send the grant token as Authorization: Bearer or Authorization: DPoP".to_owned(),
            ))
        })?;
        if parts
            .extensions
            .get::<SenderChecked>()
            .is_some_and(|c| c.0 == token)
        {
            return Ok(Self(token.to_owned()));
        }
        let proof = one_proof(&parts.headers)?;
        let urls = request_urls(san, parts, proof.filter(|_| dpop_scheme));
        san.grant_sender(&TokenPresentation {
            token,
            dpop_scheme,
            proof,
            method: parts.method.as_str(),
            urls: &urls,
        })
        .await?;
        Ok(Self(token.to_owned()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGrantBody {
    display_name: String,
    end_user_id: String,
    #[serde(default)]
    integrations: Option<Vec<GrantIntegration>>,
    #[serde(default)]
    authorization_details: Option<Vec<AuthorizationDetail>>,
    expires_in_ms: u64,
    #[serde(default)]
    max_uses: Option<u64>,
    #[serde(default)]
    require_purpose: bool,
    #[serde(default)]
    approval: ApprovalMode,
    #[serde(default)]
    require_dpop: bool,
    #[serde(default)]
    dpop_jkt: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct NarrowGrantBody {
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    integrations: Option<Vec<GrantIntegration>>,
    #[serde(default)]
    authorization_details: Option<Vec<AuthorizationDetail>>,
    #[serde(default)]
    expires_in_ms: Option<u64>,
    #[serde(default)]
    max_uses: Option<u64>,
    #[serde(default)]
    require_purpose: bool,
    #[serde(default)]
    approval: ApprovalMode,
    #[serde(default)]
    require_dpop: bool,
    #[serde(default)]
    dpop_jkt: Option<String>,
}

/// The integrations of a request: `integrations`, or RFC 9396
/// `authorization_details` (ADR 0047). Never both.
fn asked_integrations(
    integrations: Option<Vec<GrantIntegration>>,
    details: Option<Vec<AuthorizationDetail>>,
) -> ApiResult<Option<Vec<GrantIntegration>>> {
    match (integrations, details) {
        (Some(_), Some(_)) => Err(invalid(
            "give integrations or authorization_details, not both",
        )),
        (Some(list), None) => Ok(Some(list)),
        (None, Some(details)) => Ok(Some(from_authorization_details(&details)?)),
        (None, None) => Ok(None),
    }
}

pub(super) async fn create_grant(
    Env(_): Env,
    Caller(caller): Caller,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: CreateGrantBody = body_json(&body)?;
    let integrations = asked_integrations(b.integrations, b.authorization_details)?
        .ok_or_else(|| invalid("give integrations or authorization_details"))?;
    let created = san
        .create_grant_as(
            &caller,
            GrantSpec {
                display_name: b.display_name,
                end_user_id: b.end_user_id,
                integrations,
                expires_in_ms: b.expires_in_ms,
                max_uses: b.max_uses,
                require_purpose: b.require_purpose,
                approval: b.approval,
                require_dpop: b.require_dpop,
                dpop_jkt: b.dpop_jkt,
            },
        )
        .await?;
    Ok(axum::Json(created_json(&created)))
}

pub(super) async fn list_grants(
    Env(env): Env,
    State(san): State<SanMateo>,
) -> ApiResult<axum::Json<Value>> {
    let grants = san.list_grants(&env).await?;
    let data: Vec<Value> = grants.iter().map(grant_json).collect();
    Ok(axum::Json(super::list_reply("data", data)))
}

pub(super) async fn get_grant(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let g = san.get_grant(&env, grant_id(&id)?).await?;
    Ok(axum::Json(json!({ "data": grant_json(&g) })))
}

pub(super) async fn revoke_grant(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    san.revoke_grant(&env, grant_id(&id)?).await?;
    Ok(axum::Json(json!({ "success": true })))
}

/// `GET /grants/access?end_user_id=`: what the agents of one person can
/// reach now (ADR 0060).
pub(super) async fn agent_access(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let pairs = query_pairs(q.as_deref());
    let [(name, end_user_id)] = pairs.as_slice() else {
        return Err(invalid("give one query parameter: end_user_id"));
    };
    if name != "end_user_id" {
        return Err(invalid(format!("unknown query parameter {name}")));
    }
    let a = san.agent_access(&env, end_user_id).await?;
    let integrations: Vec<Value> = a
        .integrations
        .iter()
        .map(|i| {
            json!({
                "integration": i.integration,
                "access": fit_name(i.access),
                "grant_ids": i.grants,
            })
        })
        .collect();
    let grants: Vec<Value> = a
        .grants
        .iter()
        .map(|g| {
            let mut v = grant_json(&g.grant);
            v["calls_left"] = json!(g.calls_left);
            v
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "end_user_id": a.end_user_id,
        "integrations": integrations,
        "grants": grants,
    }})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeAccessBody {
    end_user_id: String,
}

/// `POST /grants/revoke`: stops each agent of one person (ADR 0060).
pub(super) async fn revoke_agent_access(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    // A stop cannot be undone. Take only an object: serde reads a JSON
    // array as a struct too. A map keeps only the last of two equal fields,
    // so read the struct from the body: it refuses a repeated field.
    body_json::<serde_json::Map<String, Value>>(&body)?;
    let b: RevokeAccessBody = body_json(&body)?;
    let ended = san.revoke_agent_access(&env, &b.end_user_id).await?;
    Ok(axum::Json(json!({ "data": {
        "end_user_id": b.end_user_id,
        "ended": ended,
    }})))
}

pub(super) async fn grant_calls(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let pairs = query_pairs(q.as_deref());
    let limit = match query_get(&pairs, "limit") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| invalid("limit must be a whole number"))?,
        None => DEFAULT_CALLS,
    };
    let calls = san.grant_calls(&env, grant_id(&id)?, limit).await?;
    let data: Vec<Value> = calls.iter().map(call_json).collect();
    Ok(axum::Json(super::list_reply("data", data)))
}

/// `GET /grants/{id}/fit`: the narrowest grant that allows each past call
/// of the grant and of its children (ADR 0038).
pub(super) async fn grant_fit(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let f = san.grant_fit(&env, grant_id(&id)?).await?;
    let integrations: Vec<Value> = f
        .integrations
        .iter()
        .map(|i| {
            json!({
                "key": i.key,
                "write": i.write,
                "calls": i.calls,
                "writes": i.writes,
                "fit": fit_name(i.fit),
                "methods": i.methods,
                "fit_methods": i.fit_methods,
                "tools": i.tools,
                "fit_tools": i.fit_tools,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "grant_id": f.grant_id,
        "change": f.change().name(),
        "grants": f.grants,
        "calls_read": f.calls_read,
        "complete": f.complete,
        "since": f.since.map(rfc3339),
        "integrations": integrations,
        "narrow": { "integrations": f.narrow() },
        "refused": f.refused,
        "not_granted": f.not_granted,
    }})))
}

/// `GET /grants/{id}/fit/paths`: the fit with the path patterns of the past
/// calls (ADR 0055).
pub(super) async fn grant_path_fit(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let p = san.grant_path_fit(&env, grant_id(&id)?).await?;
    let integrations: Vec<Value> = p
        .fit
        .integrations
        .iter()
        .zip(&p.paths)
        .map(|(i, paths)| {
            let fit_paths: Option<Vec<Value>> = paths.as_ref().ok().map(|list| {
                list.iter()
                    .map(|f| {
                        json!({
                            "path": f.path,
                            "calls": f.calls,
                            "distinct_paths": f.distinct_paths,
                        })
                    })
                    .collect()
            });
            json!({
                "key": i.key,
                "calls": i.used_paths.values().sum::<u64>(),
                "distinct_paths": i.used_paths.len(),
                "paths": i.paths,
                "fit_paths": fit_paths,
                "kept_because": paths.as_ref().err().map(|k| k.name()),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "grant_id": p.fit.grant_id,
        "change": p.change().name(),
        "grants": p.fit.grants,
        "calls_read": p.fit.calls_read,
        "complete": p.fit.complete,
        "since": p.fit.since.map(rfc3339),
        "integrations": integrations,
        "narrow": { "integrations": p.narrow() },
    }})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RehearseBody {
    #[serde(default)]
    integrations: Option<Vec<GrantIntegration>>,
    #[serde(default)]
    authorization_details: Option<Vec<AuthorizationDetail>>,
    #[serde(default)]
    max_uses: Option<u64>,
    #[serde(default)]
    require_purpose: bool,
    #[serde(default)]
    approval: ApprovalMode,
}

/// `POST /grants/{id}/rehearse`: what a narrower grant would do with the
/// past calls of the grant and of its children (ADR 0057). It makes no
/// grant and sends nothing.
pub(super) async fn rehearse_grant(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let id = grant_id(&id)?;
    let b: Option<RehearseBody> = body_json(&body)?;
    let b = b.unwrap_or_default();
    let spec = RehearsalSpec {
        integrations: asked_integrations(b.integrations, b.authorization_details)?,
        max_uses: b.max_uses,
        require_purpose: b.require_purpose,
        approval: b.approval,
    };
    let r = san.grant_rehearsal(&env, id, spec).await?;
    let refused_calls: Vec<Value> = r
        .refused_calls
        .iter()
        .map(|g| {
            json!({
                "integration": g.integration,
                "method": g.method,
                "path": g.path,
                "reason": verdict_name(g.verdict),
                "calls": g.calls,
                "first_at": rfc3339(g.first_at),
                "last_at": rfc3339(g.last_at),
            })
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "grant_id": r.grant_id,
        "grants": r.grants,
        "calls_read": r.calls_read,
        "complete": r.complete,
        "since": r.since.map(rfc3339),
        "integrations": r.integrations,
        "calls": r.calls,
        "allowed": r.allowed,
        "held": r.held,
        "refused": r.refused,
        "refused_groups": r.refused_groups,
        "refused_calls": refused_calls,
    }})))
}

/// `GET /grants/{id}/tree`: the delegation tree of a grant, with the
/// standing and the calls left of each grant in its full chain (ADR 0039).
pub(super) async fn grant_tree(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let t = san.grant_tree(&env, grant_id(&id)?).await?;
    Ok(axum::Json(tree_json(&t)))
}

/// `GET /grant/tree`: the holder of a grant token reads the tree below
/// its own grant, or with `grant_id` the tree of a grant narrowed from it
/// (ADR 0041). The reply has the shape of `GET /grants/{id}/tree`.
pub(super) async fn holder_tree(
    State(san): State<SanMateo>,
    holder: GrantHolder,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    let pairs = query_pairs(q.as_deref());
    if let Some((name, _)) = pairs.iter().find(|(k, _)| k != "grant_id") {
        return Err(invalid(format!("unknown query parameter {name}")));
    }
    let target = query_get(&pairs, "grant_id").map(grant_id).transpose()?;
    let t = san.holder_grant_tree(token, target).await?;
    Ok(axum::Json(tree_json(&t)))
}

/// `GET /grants/{id}/runway`: when the grant proxy starts to refuse the
/// calls of a grant, at its expiry or when the calls of its chain run out
/// at the rate of a recent window (ADR 0042).
pub(super) async fn grant_runway(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let id = grant_id(&id)?;
    let (_, window) = runway_query(q.as_deref(), &["window_ms"])?;
    let r = san.grant_runway(&env, id, window).await?;
    Ok(axum::Json(runway_json(&r)))
}

/// `GET /grant/runway`: the holder of a grant token reads the runway of
/// its own grant, or with `grant_id` of a grant narrowed from it
/// (ADR 0042). The chain shows no id of a grant above the holder.
pub(super) async fn holder_runway(
    State(san): State<SanMateo>,
    holder: GrantHolder,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    let (target, window) = runway_query(q.as_deref(), &["grant_id", "window_ms"])?;
    let r = san.holder_grant_runway(token, target, window).await?;
    Ok(axum::Json(runway_json(&r)))
}

/// The `grant_id` and the `window_ms` of a runway query. Only the names in
/// `known` are allowed.
fn runway_query(q: Option<&str>, known: &[&str]) -> ApiResult<(Option<Uuid>, u64)> {
    let pairs = query_pairs(q);
    if let Some((name, _)) = pairs.iter().find(|(k, _)| !known.contains(&k.as_str())) {
        return Err(invalid(format!("unknown query parameter {name}")));
    }
    let target = query_get(&pairs, "grant_id").map(grant_id).transpose()?;
    let window = query_get(&pairs, "window_ms")
        .map(|w| {
            w.parse::<u64>()
                .map_err(|_| invalid("window_ms must be a whole number"))
        })
        .transpose()?
        .unwrap_or(DEFAULT_RUNWAY_WINDOW_MS);
    crate::service::check_runway_window(window)?;
    Ok((target, window))
}

/// The reply of a runway route. It holds no token.
fn runway_json(r: &GrantRunway) -> Value {
    let chain: Vec<Value> = r
        .chain
        .iter()
        .map(|l| {
            json!({
                "grant_id": l.grant_id,
                "calls_left": l.calls_left,
                "calls": l.calls,
                "span_ms": l.span_ms,
                "runs_out_at": l.runs_out_at.map(rfc3339),
                "expires_at": rfc3339(l.expires_at),
            })
        })
        .collect();
    json!({ "data": {
        "grant_id": r.grant_id,
        "window_ms": r.window_ms,
        "standing": standing_name(r.standing),
        "ends_at": rfc3339(r.ends_at),
        "ends_by": r.ends_by.name(),
        "limit_grant_id": r.limit_grant_id(),
        "complete": r.complete,
        "chain": chain,
    }})
}

/// The reply of a tree route. Each node is the grant as [`grant_json`]
/// gives it, with its place in the tree. It holds no token.
fn tree_json(t: &GrantTree) -> Value {
    let nodes: Vec<Value> = t
        .nodes
        .iter()
        .map(|n| {
            let mut v = grant_json(&n.grant);
            v["depth"] = json!(n.depth);
            v["calls_left"] = json!(n.calls_left);
            v["standing"] = json!(standing_name(n.standing));
            v["effective_standing"] = json!(standing_name(n.effective_standing));
            v["effective_calls_left"] = json!(n.effective_calls_left);
            v["children"] = json!(n.children);
            v["promised"] = json!(n.promised);
            v["oversubscribed"] = json!(n.oversubscribed());
            v
        })
        .collect();
    json!({ "data": {
        "root_id": t.root_id,
        "grants": t.nodes.len(),
        "live": t.live(),
        "oversubscribed": t.oversubscribed(),
        "nodes": nodes,
    }})
}

/// The name of a standing: `live`, or the verdict name of the refusal.
const fn standing_name(standing: u8) -> &'static str {
    if standing == crate::policy::GRANT_ALLOW {
        "live"
    } else {
        verdict_name(standing)
    }
}

/// The name of a `FIT_*` value.
const fn fit_name(fit: u8) -> &'static str {
    match fit {
        crate::policy::FIT_DROP => "drop",
        crate::policy::FIT_READ => "read",
        _ => "write",
    }
}

/// The default page size of `GET /audit/ocsf`.
const DEFAULT_AUDIT_PAGE: u32 = 100;

/// `GET /audit/ocsf`: the grant call log as OCSF API Activity events
/// (ADR 0022), in the order in which the calls ended, with a cursor.
pub(super) async fn audit_ocsf(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<AuditRows>> {
    let pairs = query_pairs(q.as_deref());
    let limit = match query_get(&pairs, "limit") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| invalid("limit must be a whole number"))?,
        None => DEFAULT_AUDIT_PAGE,
    };
    let page = san
        .audit_rows(&env, query_get(&pairs, "cursor"), limit)
        .await?;
    Ok(axum::Json(page))
}

/// `GET /grant`: the holder of a grant token reads its grant, which
/// integrations its end user has connected, and where the end user can
/// connect the others. It needs no secret key, only the grant token.
pub(super) async fn view_grant(
    State(san): State<SanMateo>,
    holder: GrantHolder,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    let view = san.grant_view(token).await?;
    let mut data = grant_json(&view.grant);
    data["integrations"] = view
        .integrations
        .iter()
        .map(|i| {
            let mut v = json!(i.rules);
            v["connected"] = json!(i.connected);
            v["connect_url"] = json!(i.connect_url);
            v
        })
        .collect();
    Ok(axum::Json(json!({ "data": data })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckBody {
    integration: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    goal: Option<String>,
    #[serde(default)]
    intent: Option<String>,
}

/// `POST /grant/check`: the preflight of `/grant/proxy`. The holder of a
/// grant token asks whether a call would go through now. Nothing goes
/// upstream, no call is charged and the call log gets no entry. A refusal
/// has the error code that the proxy would give.
pub(super) async fn check_grant(
    State(san): State<SanMateo>,
    holder: GrantHolder,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    let b: CheckBody = body_json(&body)?;
    let method = b.method.unwrap_or_else(|| "GET".to_owned());
    if Method::from_bytes(method.as_bytes()).is_err() {
        return Err(invalid("method is not a valid HTTP method"));
    }
    let call = match (&b.tool, &b.path) {
        (Some(_), Some(_)) => return Err(invalid("give path or tool, not both")),
        (Some(name), None) => GrantCall::Tool { name },
        (None, path) => GrantCall::Proxy {
            method: &method,
            path: path.as_deref(),
        },
    };
    let purpose = CallPurpose {
        goal: b.goal,
        intent: b.intent,
    };
    let check = san
        .grant_preflight_call(token, &b.integration, call, purpose)
        .await?;
    let refusal = (!check.allowed()).then(|| Error::GrantRefused(check.verdict).code());
    Ok(axum::Json(json!({ "data": {
        "allowed": check.allowed(),
        "refusal": refusal,
        "connected": check.connected,
        "calls_left": check.calls_left,
        "window_calls_left": check.window_calls_left,
        "needs_approval": check.needs_approval,
    }})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ReleaseBody {
    #[serde(default)]
    grant_id: Option<String>,
}

/// `POST /grant/release`: the holder of a grant token ends its own grant,
/// or with `grant_id` a grant narrowed from it, and each grant below
/// (ADR 0040). `ended` is the number of grants that were live and are not.
pub(super) async fn release_grant(
    State(san): State<SanMateo>,
    holder: GrantHolder,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    // A release cannot be undone. Take only an object or no body, so that
    // a JSON array (which serde reads as a struct) does not release. A
    // `null` is an id that the caller did not set, not the default: an
    // agent that means to end a child must not end itself.
    let b = if body.is_empty() {
        ReleaseBody::default()
    } else {
        match body_json::<Value>(&body)? {
            Value::Object(m) if m.get("grant_id").is_some_and(Value::is_null) => {
                return Err(invalid("grant_id must be a grant id, not null"));
            }
            v @ Value::Object(_) => serde_json::from_value::<ReleaseBody>(v)
                .map_err(|e| invalid(format!("the body is not valid: {e}")))?,
            _ => return Err(invalid("the body must be a JSON object")),
        }
    };
    let target = b.grant_id.as_deref().map(grant_id).transpose()?;
    let released = san.release_grant(token, target).await?;
    let mut data = grant_json(&released.grant);
    data["ended"] = json!(released.ended);
    Ok(axum::Json(json!({ "data": data })))
}

/// `POST /grants/narrow`: the agent narrows its own grant. It needs no
/// secret key, only the grant token.
pub(super) async fn narrow_grant(
    State(san): State<SanMateo>,
    holder: GrantHolder,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let token = holder.0.as_str();
    let b: Option<NarrowGrantBody> = body_json(&body)?;
    let b = b.unwrap_or_default();
    let created = san
        .narrow_grant(
            token,
            NarrowSpec {
                display_name: b.display_name,
                integrations: asked_integrations(b.integrations, b.authorization_details)?,
                expires_in_ms: b.expires_in_ms,
                max_uses: b.max_uses,
                require_purpose: b.require_purpose,
                approval: b.approval,
                require_dpop: b.require_dpop,
                dpop_jkt: b.dpop_jkt,
            },
        )
        .await?;
    Ok(axum::Json(created_json(&created)))
}

/// Writes the call log entry of a grant call that a route refuses because
/// it cannot read the request (ADR 0023). The route then gives its own
/// refusal.
async fn log_unread(
    san: &SanMateo,
    token: &str,
    integration: &str,
    call: &GrantCall<'_>,
    headers: &HeaderMap,
) -> ApiResult<()> {
    let purpose = CallPurpose::valid_from_headers(
        header_str(headers, GOAL_HEADER),
        header_str(headers, INTENT_HEADER),
    );
    san.log_invalid_grant_call(token, integration, call, purpose)
        .await?;
    Ok(())
}

/// The goal and the intent of the request headers.
fn header_purpose(headers: &HeaderMap) -> ApiResult<CallPurpose> {
    Ok(CallPurpose::from_headers(
        header_str(headers, GOAL_HEADER),
        header_str(headers, INTENT_HEADER),
    )?)
}

/// `ANY /grant/proxy/{key}/{*path}`: the agent calls the provider for the
/// end user of its grant. The headers and retries are those of `/proxy`.
/// A request that this route cannot read is in the call log too.
pub(super) async fn grant_proxy(
    State(san): State<SanMateo>,
    Path((key, _path)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    holder: GrantHolder,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> ApiResult<Response> {
    let token = holder.0.as_str();
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |p| p.as_str().to_owned());
    // The route matched `/grant/proxy/{key}/`, so the prefix is there. The
    // key is percent-decoded in `key`, so cut the raw segment from the URI.
    let rest = path_and_query
        .strip_prefix("/grant/proxy/")
        .and_then(|r| r.split_once('/'))
        .map(|(_, r)| format!("/{r}"))
        .ok_or_else(|| invalid("the proxy path is not valid"))?;
    let path = rest.split_once('?').map_or(rest.as_str(), |(p, _)| p);
    let call = GrantCall::Proxy {
        method: method.as_str(),
        path: Some(path),
    };
    let body = match body {
        Ok(body) => body,
        Err(refusal) => {
            log_unread(&san, token, &key, &call, &headers).await?;
            return Ok(refusal.into_response());
        }
    };
    let read = proxy_request(&method, rest.clone(), &headers, &body).and_then(|mut request| {
        request.purpose = header_purpose(&headers)?;
        Ok(request)
    });
    let request = match read {
        Ok(request) => request,
        Err(refusal) => {
            log_unread(&san, token, &key, &call, &headers).await?;
            return Err(refusal);
        }
    };
    let reply = san.grant_proxy(token, &key, request).await?;
    Ok(proxy_response(reply))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct GrantToolBody {
    #[serde(default)]
    input: Value,
}

/// `POST /grant/tools/{key}/{name}`: the agent calls a tool (action) of an
/// integration for the end user of its grant (ADR 0047). The integration
/// must name the tool in each grant of the chain. A request that this route
/// cannot read is in the call log too.
pub(super) async fn grant_tool(
    State(san): State<SanMateo>,
    Path((key, name)): Path<(String, String)>,
    holder: GrantHolder,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> ApiResult<Response> {
    let token = holder.0.as_str();
    let call = GrantCall::Tool { name: &name };
    let body = match body {
        Ok(body) => body,
        Err(refusal) => {
            log_unread(&san, token, &key, &call, &headers).await?;
            return Ok(refusal.into_response());
        }
    };
    let read = body_json::<Option<GrantToolBody>>(&body)
        .and_then(|b| Ok((b.unwrap_or_default().input, header_purpose(&headers)?)));
    let (input, purpose) = match read {
        Ok(read) => read,
        Err(refusal) => {
            log_unread(&san, token, &key, &call, &headers).await?;
            return Err(refusal);
        }
    };
    let output = san.grant_tool(token, &key, &name, input, purpose).await?;
    Ok(axum::Json(output).into_response())
}
