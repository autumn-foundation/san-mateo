//! Approval-gated grants (ADR 0050): a grant call that waits until a person
//! approves it. Over HTTP, in the process, through a remote client and the
//! grant MCP server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::caller::{GrantCaller, ProviderCaller, RemoteClient, call_when_approved};
use san_mateo::clock::Clock as _;
use san_mateo::service::{APPROVAL_USE_MS, APPROVAL_WAIT_MS, ApprovalStatus};
use san_mateo::store::ApprovalMode;
use san_mateo::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use san_mateo::{Error, NarrowSpec, ProxyRequest, Secret, policy};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const REMOTE: &str = "https://sm.example.com/base";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth);
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A crm connection of `user-1` and a write grant on it with `approval`.
/// Returns the grant id and the bearer header of its token.
async fn with_grant(h: &Harness, approval: &str) -> (String, String) {
    connect_crm(h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    new_grant(h, approval).await
}

/// A write grant of `user-1` on crm with `approval`. Returns the grant id
/// and the bearer header of its token.
async fn new_grant(h: &Harness, approval: &str) -> (String, String) {
    let (status, body) = call(
        h,
        "POST",
        "/grants",
        AUTH,
        Some(json!({
            "display_name": "support-agent",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": true}],
            "expires_in_ms": 86_400_000,
            "approval": approval,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["approval"], approval);
    (
        body["data"]["id"].as_str().unwrap().to_owned(),
        format!("Bearer {}", body["data"]["token"].as_str().unwrap()),
    )
}

async fn post_note(h: &Harness, bearer: &str, text: &str) -> (StatusCode, Value) {
    call(
        h,
        "POST",
        "/grant/proxy/crm/v3/notes",
        bearer,
        Some(json!({ "text": text })),
    )
    .await
}

async fn log(h: &Harness, id: &str) -> Vec<Value> {
    let (status, body) = call(h, "GET", &format!("/grants/{id}/calls"), AUTH, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"].as_array().unwrap().clone()
}

fn posts(h: &Harness) -> usize {
    h.http
        .requests_to(NOTES)
        .iter()
        .filter(|r| r.method == "POST")
        .count()
}

#[tokio::test]
async fn a_held_write_waits_for_a_person_and_goes_through_once() {
    let h = ready().await;
    let (id, bearer) = with_grant(&h, "writes").await;

    // A read is not held.
    let (status, body) = call(&h, "GET", "/grant/proxy/crm/v3/notes", &bearer, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A write is held. The provider gets nothing.
    let (status, body) = post_note(&h, &bearer, "hello").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "approval_pending");
    let ticket = &body["error"]["approval"];
    let approval = ticket["id"].as_str().unwrap().to_owned();
    assert_eq!(ticket["grant_id"], id.as_str());
    let url = ticket["approval_url"].as_str().unwrap();
    assert!(url.starts_with(GRANT_APPROVAL), "{url}");
    let q = query_of(url);
    assert_eq!(q["approval_id"], approval);
    assert_eq!(q["grant_id"], id);
    assert_eq!(posts(&h), 0);

    // The same call again waits for the same request.
    let (status, body) = post_note(&h, &bearer, "hello").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["approval"]["id"], approval.as_str());

    // The owner sees one pending request, with no body or query.
    let (status, body) = call(&h, "GET", "/grant-approvals?status=pending", AUTH, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let list = body["data"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], approval.as_str());
    assert_eq!(list[0]["method"], "POST");
    assert_eq!(list[0]["path"], "/v3/notes");
    assert_eq!(list[0]["integration"], "crm");
    assert!(!list[0].to_string().contains("hello"));

    // The holder reads its request.
    let holder = format!("/grant/approvals/{approval}");
    let (status, body) = call(&h, "GET", &holder, &bearer, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "pending");

    // The owner approves. A second decision is a conflict.
    let decide = format!("/grant-approvals/{approval}/approve");
    let (status, body) = call(&h, "POST", &decide, AUTH, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "approved");
    let (status, _) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/deny"),
        AUTH,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Another call is not approved.
    let (status, body) = post_note(&h, &bearer, "other").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_ne!(body["error"]["approval"]["id"], approval.as_str());
    assert_eq!(posts(&h), 0);

    // The same call goes through, once.
    let (status, body) = post_note(&h, &bearer, "hello").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(posts(&h), 1);
    let (_, body) = call(&h, "GET", &holder, &bearer, None).await;
    assert_eq!(body["data"]["status"], "used");
    let (status, body) = post_note(&h, &bearer, "hello").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_ne!(body["error"]["approval"]["id"], approval.as_str());
    assert_eq!(posts(&h), 1);

    // The log has each held call and the one that went out.
    let verdicts: Vec<String> = log(&h, &id)
        .await
        .iter()
        .map(|c| c["verdict"].as_str().unwrap().to_owned())
        .collect();
    let count = |v: &str| verdicts.iter().filter(|x| *x == v).count();
    assert_eq!(
        (count("approval_pending"), count("allow")),
        (4, 2),
        "{verdicts:?}"
    );
    // Only the call that went out used the budget.
    let (_, g) = call(&h, "GET", &format!("/grants/{id}"), AUTH, None).await;
    assert_eq!(g["data"]["uses"], 2);
}

#[tokio::test]
async fn a_denial_holds_until_its_time_ends() {
    let h = ready().await;
    let (_, bearer) = with_grant(&h, "all").await;
    // Mode `all` holds a read too.
    let (status, body) = call(&h, "GET", "/grant/proxy/crm/v3/notes", &bearer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let approval = body["error"]["approval"]["id"].as_str().unwrap().to_owned();
    let (status, body) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/deny"),
        AUTH,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "denied");
    let (status, body) = call(&h, "GET", "/grant/proxy/crm/v3/notes", &bearer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "approval_denied");
    assert!(h.http.requests_to(NOTES).is_empty());

    // After the denial, the same call asks again.
    h.clock.advance(chrono::Duration::milliseconds(
        i64::try_from(san_mateo::service::APPROVAL_USE_MS).unwrap(),
    ));
    let (status, body) = call(&h, "GET", "/grant/proxy/crm/v3/notes", &bearer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "approval_pending");
    assert_ne!(body["error"]["approval"]["id"], approval.as_str());
}

#[tokio::test]
async fn a_request_that_nobody_decides_expires() {
    let h = ready().await;
    let (_, bearer) = with_grant(&h, "writes").await;
    let (_, body) = post_note(&h, &bearer, "x").await;
    let approval = body["error"]["approval"]["id"].as_str().unwrap().to_owned();
    h.clock.advance(chrono::Duration::milliseconds(
        i64::try_from(san_mateo::service::APPROVAL_WAIT_MS).unwrap(),
    ));
    let (_, body) = call(
        &h,
        "GET",
        &format!("/grant/approvals/{approval}"),
        &bearer,
        None,
    )
    .await;
    assert_eq!(body["data"]["status"], "expired");
    let (status, body) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/approve"),
        AUTH,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (_, body) = call(&h, "GET", "/grant-approvals?status=expired", AUTH, None).await;
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    let (_, body) = post_note(&h, &bearer, "x").await;
    assert_ne!(body["error"]["approval"]["id"], approval.as_str());
}

#[tokio::test]
async fn a_child_keeps_the_stricter_mode() {
    let h = ready().await;
    let (_, bearer) = with_grant(&h, "writes").await;
    let (status, body) = call(
        &h,
        "POST",
        "/grants/narrow",
        &bearer,
        Some(json!({"approval": "none"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["approval"], "writes");
    let child = format!("Bearer {}", body["data"]["token"].as_str().unwrap());
    let (status, body) = call(
        &h,
        "POST",
        "/grants/narrow",
        &child,
        Some(json!({"approval": "all"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["approval"], "all");

    // The preflight tells that a write waits.
    let (status, body) = call(
        &h,
        "POST",
        "/grant/check",
        &child,
        Some(json!({"integration": "crm", "method": "POST"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["allowed"], true);
    assert_eq!(body["data"]["needs_approval"], true);
    let (_, body) = call(
        &h,
        "POST",
        "/grant/check",
        &child,
        Some(json!({"integration": "crm", "method": "GET"})),
    )
    .await;
    assert_eq!(body["data"]["needs_approval"], false);

    // A bad mode is a bad request.
    let (status, body) = call(
        &h,
        "POST",
        "/grants/narrow",
        &child,
        Some(json!({"approval": "some"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn the_reach_of_each_caller_is_its_own() {
    let h = ready().await;
    let (_, bearer) = with_grant(&h, "writes").await;
    let (_, body) = post_note(&h, &bearer, "x").await;
    let approval = body["error"]["approval"]["id"].as_str().unwrap().to_owned();

    // Another grant of the same environment does not see the request.
    let (_, other) = with_grant(&h, "none").await;
    let (status, body) = call(
        &h,
        "GET",
        &format!("/grant/approvals/{approval}"),
        &other,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"]["code"], "unknown_approval");
    let (status, _) = call(&h, "GET", "/grant/approvals/nope", &bearer, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A read key lists but does not decide.
    let reader = h
        .san
        .create_api_key(
            "dev",
            "approval-reader",
            Some(vec!["environment:grant_approvals:read".to_owned()]),
        )
        .await
        .unwrap();
    let reader = format!("Bearer {}", reader.secret.expose());
    let (status, _) = call(&h, "GET", "/grant-approvals", &reader, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/approve"),
        &reader,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another environment does not see it.
    let prod = format!("Bearer {PROD_SECRET}");
    let (status, _) = call(
        &h,
        "GET",
        &format!("/grant-approvals/{approval}"),
        &prod,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The holder cannot decide its own call.
    let (status, _) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/approve"),
        &bearer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Query parameters and bodies are checked.
    for uri in [
        "/grant-approvals?status=maybe",
        "/grant-approvals?limit=0",
        "/grant-approvals?x=1",
    ] {
        let (status, _) = call(&h, "GET", uri, AUTH, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
    }
    let (status, _) = call(
        &h,
        "GET",
        &format!("/grant/approvals/{approval}?wait_ms=99999"),
        &bearer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/approve"),
        AUTH,
        Some(json!({"why": "x"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Approves the newest pending request of `dev` after a short time.
fn approve_soon(h: &Harness, approve: bool) {
    let san = h.san.clone();
    tokio::spawn(async move {
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let pending = san
                .list_grant_approvals("dev", Some(ApprovalStatus::Pending), 1)
                .await
                .unwrap();
            if let Some(a) = pending.first() {
                san.decide_grant_approval("dev", a.id, approve)
                    .await
                    .unwrap();
                return;
            }
        }
    });
}

fn note(body: &[u8]) -> ProxyRequest {
    let mut r = ProxyRequest::new("POST", "/v3/notes");
    r.body = body.to_vec();
    r
}

async fn grant_caller(h: &Harness) -> GrantCaller {
    connect_crm(h, "at-1", None, None).await;
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    let created = h
        .san
        .create_grant(
            "dev",
            san_mateo::service::GrantSpec {
                display_name: "agent".to_owned(),
                end_user_id: "user-1".to_owned(),
                integrations: vec![san_mateo::store::GrantIntegration::new("crm", true)],
                expires_in_ms: 86_400_000,
                max_uses: None,
                require_purpose: false,
                approval: ApprovalMode::Writes,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    GrantCaller::new(h.san.clone(), created.token)
}

#[tokio::test]
async fn a_caller_waits_for_the_approval_in_the_process() {
    let h = ready().await;
    let caller = grant_caller(&h).await;
    let request = note(b"{}");
    let e = caller.call("crm", request.clone()).await.unwrap_err();
    let Error::ApprovalPending(ticket) = e else {
        panic!("{e:?}")
    };
    assert!(ticket.approval_url.is_some());
    let seen = caller.approval(ticket.id, Duration::ZERO).await.unwrap();
    assert_eq!(seen.status, ApprovalStatus::Pending);

    approve_soon(&h, true);
    let reply = call_when_approved(&caller, "crm", request.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(reply.status, 201);
    assert_eq!(posts(&h), 1);

    // A denial ends the wait.
    approve_soon(&h, false);
    let e = call_when_approved(&caller, "crm", request.clone(), Duration::from_secs(10))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_APPROVAL_DENIED)),
        "{e:?}"
    );

    // Nobody decides: the wait ends with the ticket.
    let other = note(b"[]");
    let e = call_when_approved(&caller, "crm", other, Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ApprovalPending(_)), "{e:?}");
    assert_eq!(posts(&h), 1);

    // A child of the caller keeps the mode.
    let child = caller.narrow(NarrowSpec::default()).await.unwrap();
    let e = child.call("crm", request).await.unwrap_err();
    assert!(matches!(e, Error::ApprovalPending(_)), "{e:?}");
    // A child that asks for more holds more: a read waits too.
    let strict = caller
        .narrow(NarrowSpec {
            approval: ApprovalMode::All,
            ..NarrowSpec::default()
        })
        .await
        .unwrap();
    let e = strict
        .call("crm", ProxyRequest::get("/v3/notes"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ApprovalPending(_)), "{e:?}");
}

/// Sends each request to the San Mateo router in this process.
struct InProcess {
    app: axum::Router,
}

#[async_trait]
impl HttpTransport for InProcess {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request
            .url
            .strip_prefix(REMOTE)
            .ok_or_else(|| TransportError::Invalid(request.url.clone()))?;
        let mut req = Request::builder().method(request.method.as_str()).uri(path);
        for (k, v) in &request.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let res = self
            .app
            .clone()
            .oneshot(req.body(Body::from(request.body)).unwrap())
            .await
            .unwrap();
        let status = res.status().as_u16();
        let headers = res
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
            .collect();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[tokio::test]
async fn a_remote_client_waits_for_the_approval() {
    let h = ready().await;
    let local = grant_caller(&h).await;
    let net = Arc::new(InProcess {
        app: san_mateo::api::router(h.san.clone()),
    });
    let client = RemoteClient::new(REMOTE, Secret::new(local.token().expose()), net).unwrap();
    let request = note(b"{}");
    let e = client.call("crm", request.clone()).await.unwrap_err();
    let Error::ApprovalPending(ticket) = e else {
        panic!("{e:?}")
    };
    assert!(
        ticket
            .approval_url
            .as_deref()
            .is_some_and(|u| u.starts_with(GRANT_APPROVAL))
    );
    let seen = client.approval(ticket.id, Duration::ZERO).await.unwrap();
    assert_eq!(seen.status, ApprovalStatus::Pending);
    assert_eq!(seen.path, "/v3/notes");
    let e = client
        .approval(Uuid::from_u128(9), Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::UnknownApproval(_)), "{e:?}");

    approve_soon(&h, true);
    let reply = call_when_approved(&client, "crm", request, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(reply.status, 201);
    assert_eq!(posts(&h), 1);

    // A remote child that asks for more holds more: a read waits too.
    let strict = client
        .narrow(NarrowSpec {
            approval: ApprovalMode::All,
            ..NarrowSpec::default()
        })
        .await
        .unwrap();
    let e = strict
        .call("crm", ProxyRequest::get("/v3/notes"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ApprovalPending(_)), "{e:?}");
}

async fn rpc(h: &Harness, bearer: &str, params: Value) -> Value {
    let mut req = Request::builder()
        .method("POST")
        .uri("/grant/mcp")
        .header("authorization", bearer)
        .header("content-type", "application/json");
    // A modern message mirrors its version, method and name in headers.
    if let Some(v) = params["_meta"]["io.modelcontextprotocol/protocolVersion"].as_str() {
        req = req
            .header("mcp-protocol-version", v)
            .header("mcp-method", "tools/call")
            .header("mcp-name", params["name"].as_str().unwrap());
    }
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params});
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn the_mcp_proxy_tool_asks_for_the_approval() {
    let h = ready().await;
    let (_, bearer) = with_grant(&h, "writes").await;
    let args = json!({
        "integration": "crm",
        "method": "POST",
        "endpoint": "/v3/notes",
        "body": {"text": "hi"},
        "goal": "g",
        "intent": "i",
    });
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"url": {}}},
    });
    let body = rpc(
        &h,
        &bearer,
        json!({"name": "proxy", "arguments": args, "_meta": meta}),
    )
    .await;
    let result = &body["result"];
    assert_eq!(result["resultType"], "input_required", "{body}");
    let (key, request) = result["inputRequests"]
        .as_object()
        .unwrap()
        .iter()
        .next()
        .unwrap();
    assert!(key.starts_with("approve_"));
    assert_eq!(request["params"]["mode"], "url");
    let url = request["params"]["url"].as_str().unwrap();
    let approval = query_of(url)["approval_id"].clone();

    // A client with no URL elicitation gets a tool error with the id.
    let body = rpc(&h, &bearer, json!({"name": "proxy", "arguments": args})).await;
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(body.to_string().contains(&approval));

    // The approval tool reads the request.
    let status_args = json!({"approval_id": approval, "wait_ms": 0});
    let body = rpc(
        &h,
        &bearer,
        json!({"name": "grant_approval", "arguments": status_args}),
    )
    .await;
    assert!(body.to_string().contains("pending"), "{body}");

    let (status, _) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{approval}/approve"),
        AUTH,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = rpc(&h, &bearer, json!({"name": "proxy", "arguments": args})).await;
    assert_ne!(body["result"]["isError"], true, "{body}");
    assert_eq!(posts(&h), 1);

    // A bad id stays out of the path.
    let (status, body) = call(
        &h,
        "POST",
        "/grant/mcp",
        &bearer,
        Some(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "grant_approval", "arguments": {"approval_id": "../grant"}}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.get("error").is_some(), "{body}");
}

#[tokio::test]
async fn a_tool_call_waits_for_the_approval_of_its_input() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let created = h
        .san
        .create_grant(
            "dev",
            san_mateo::service::GrantSpec {
                display_name: "agent".to_owned(),
                end_user_id: "user-1".to_owned(),
                integrations: vec![san_mateo::store::GrantIntegration {
                    tools: Some(vec!["create-note".to_owned()]),
                    ..san_mateo::store::GrantIntegration::new("crm", true)
                }],
                expires_in_ms: 86_400_000,
                max_uses: None,
                require_purpose: false,
                approval: ApprovalMode::Writes,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let token = created.token.expose().to_owned();
    let tool = |input: Value| {
        let san = h.san.clone();
        let token = token.clone();
        async move {
            san.grant_tool(
                &token,
                "crm",
                "create-note",
                input,
                san_mateo::CallPurpose::default(),
            )
            .await
        }
    };
    // A tool call can change something, so it waits.
    let e = tool(json!({"text": "a"})).await.unwrap_err();
    let Error::ApprovalPending(ticket) = e else {
        panic!("{e:?}")
    };
    san_mateo_approve(&h, ticket.id).await;
    // The approved call passes the approval step. The crm has no such
    // action, so the call fails after the approval, not at it.
    let e = tool(json!({"text": "a"})).await.unwrap_err();
    assert!(
        !matches!(e, Error::ApprovalPending(_) | Error::GrantRefused(_)),
        "{e:?}"
    );
    // Another input is another call: it waits for its own approval.
    let e = tool(json!({"text": "b"})).await.unwrap_err();
    assert!(matches!(e, Error::ApprovalPending(_)), "{e:?}");
}

async fn san_mateo_approve(h: &Harness, id: Uuid) {
    h.san.decide_grant_approval("dev", id, true).await.unwrap();
}

/// One `method` call to `/v3/notes` with `Retries: 3` and `Retry-On: 500`.
async fn call_with_retries(h: &Harness, method: &str, bearer: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri("/grant/proxy/crm/v3/notes")
        .header("authorization", bearer)
        .header("retries", "3")
        .header("retry-on", "500")
        .body(Body::empty())
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A person approves one call. After a 5xx or a network error the provider
/// possibly did it, so a retry can do it twice (issue #158).
#[tokio::test]
async fn an_approved_call_is_sent_once_also_when_the_agent_asks_for_retries() {
    // A 5xx that the agent lists, a rate limit, and a network error of an
    // idempotent call: without an approval, the proxy retries each one.
    let cases = [
        (
            "writes",
            "POST",
            Some(500),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        ("writes", "POST", Some(429), StatusCode::TOO_MANY_REQUESTS),
        ("writes", "PUT", None, StatusCode::BAD_GATEWAY),
        ("all", "GET", Some(500), StatusCode::INTERNAL_SERVER_ERROR),
    ];
    for (mode, method, reply, expected) in cases {
        let case = format!("{mode} {method} {reply:?}");
        let h = ready().await;
        connect_crm(&h, "at-1", None, None).await;
        let (id, bearer) = new_grant(&h, mode).await;
        match reply {
            Some(status) => h.http.reply(method, NOTES, HttpResponse::new(status, "")),
            None => h.http.fail(method, NOTES, TransportError::Timeout),
        }

        // The person sees a call with no retries, as in the issue.
        let held = call(&h, method, "/grant/proxy/crm/v3/notes", &bearer, None).await;
        assert_eq!(held.0, StatusCode::FORBIDDEN, "{case}: {}", held.1);
        let approval: Uuid = held.1["error"]["approval"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        san_mateo_approve(&h, approval).await;

        let (status, body) = call_with_retries(&h, method, &bearer).await;
        assert_eq!(status, expected, "{case}: {body}");
        assert_eq!(h.http.requests_to(NOTES).len(), 1, "{case}");
        let (_, grant) = call(&h, "GET", &format!("/grants/{id}"), AUTH, None).await;
        assert_eq!(grant["data"]["uses"], 1, "{case}: {grant}");

        // The next send needs a new approval.
        let (status, body) = call_with_retries(&h, method, &bearer).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{case}: {body}");
        assert_eq!(body["error"]["code"], "approval_pending", "{case}");
        assert_eq!(h.http.requests_to(NOTES).len(), 1, "{case}");
    }
}

/// A 401 is a refusal: the provider did not do the call. So the send after
/// the token refresh stays on the same approval.
#[tokio::test]
async fn an_approved_call_still_gets_the_send_after_a_token_refresh() {
    let h = ready().await;
    connect_crm(&h, "at-1", Some("rt-1"), Some(86_400)).await;
    let (_, bearer) = new_grant(&h, "writes").await;
    h.http.reply("POST", NOTES, HttpResponse::new(401, ""));
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply("at-2", Some("rt-2"), Some(86_400)),
    );
    let (_, held) = post_note(&h, &bearer, "hello").await;
    let approval = held["error"]["approval"]["id"].as_str().unwrap();
    san_mateo_approve(&h, approval.parse().unwrap()).await;

    let (status, body) = post_note(&h, &bearer, "hello").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(posts(&h), 2);
}

/// The list of a status reads only the time in which a request can have
/// it. It must give the same requests as a filter of the full list, also
/// one millisecond before and after each end.
#[tokio::test]
async fn the_list_of_a_status_misses_no_request() {
    let h = ready().await;
    let (_, bearer) = with_grant(&h, "writes").await;
    let ms = chrono::Duration::milliseconds;
    let wait = ms(i64::try_from(APPROVAL_WAIT_MS).unwrap());
    let use_time = ms(i64::try_from(APPROVAL_USE_MS).unwrap());
    // Requests one minute and a part of a millisecond apart, with no
    // decision, an early one, or one in the last millisecond of the wait.
    let start = h.clock.now();
    let mut ends = Vec::new();
    for n in 0..8 {
        let at = start + (chrono::Duration::minutes(1) + chrono::Duration::microseconds(300)) * n;
        h.clock.set(at);
        let (_, body) = post_note(&h, &bearer, &format!("note {n}")).await;
        let id: Uuid = body["error"]["approval"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let decided = match n % 4 {
            0 => None,
            1 => Some((at + ms(1), true)),
            2 => Some((at + wait - ms(1), true)),
            _ => Some((at + ms(1), false)),
        };
        if let Some((decided, approve)) = decided {
            h.clock.set(decided);
            h.san
                .decide_grant_approval("dev", id, approve)
                .await
                .unwrap();
            ends.push(decided + use_time);
        }
        ends.push(at + wait);
    }
    let mut seen = std::collections::BTreeMap::new();
    for end in ends {
        for off in [-2, -1, 0, 1, 2] {
            h.clock.set(end + ms(off));
            let all = h.san.list_grant_approvals("dev", None, 100).await.unwrap();
            assert_eq!(all.len(), 8);
            for status in [
                ApprovalStatus::Pending,
                ApprovalStatus::Approved,
                ApprovalStatus::Denied,
                ApprovalStatus::Used,
                ApprovalStatus::Expired,
            ] {
                let filtered: Vec<_> = all.iter().filter(|a| a.status == status).cloned().collect();
                let got = h
                    .san
                    .list_grant_approvals("dev", Some(status), 100)
                    .await
                    .unwrap();
                assert_eq!(got, filtered, "{} at {end} {off:+} ms", status.as_str());
                *seen.entry(status.as_str()).or_insert(0) += got.len();
            }
        }
    }
    // The times show live and ended requests of each status but `used`.
    for status in ["pending", "approved", "denied", "expired"] {
        assert!(seen[status] > 0, "no {status} request");
    }
}
