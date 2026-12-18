//! The call budget of a grant counts each send that goes upstream, also a
//! retry that the grant holder asks for.
//!
//! Threat: an agent holds a write grant with `max_uses = 1`. It sends one
//! `POST` through `/grant/proxy` with `Retries: 9` and `Retry-On: 502`. After
//! a 5xx the provider possibly did the write (ADR 0004). Without this
//! check, the proxy charged one call and sent the `POST` ten times.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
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

/// Creates a grant over HTTP and returns `(id, token)`.
async fn new_grant(h: &Harness, write: bool, max_uses: u64) -> (String, String) {
    let body = json!({
        "display_name": "agent-1",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": write}],
        "expires_in_ms": DAY_MS,
        "max_uses": max_uses,
    });
    let (status, r) = call(h, "POST", "/grants", &[AUTH], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

async fn grant_proxy(h: &Harness, method: &str, token: &str, extra: &[(&str, &str)]) -> StatusCode {
    let auth = format!("Bearer {token}");
    let mut headers = vec![("authorization", auth.as_str())];
    headers.extend_from_slice(extra);
    call(h, method, "/grant/proxy/crm/v3/notes", &headers, None)
        .await
        .0
}

async fn uses(h: &Harness, id: &str) -> u64 {
    let (status, r) = call(h, "GET", &format!("/grants/{id}"), &[AUTH], None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["uses"].as_u64().unwrap()
}

#[tokio::test]
async fn a_one_call_write_grant_sends_one_post_when_the_agent_asks_for_retries() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply("POST", NOTES, HttpResponse::new(502, ""));
    let (id, token) = new_grant(&h, true, 1).await;

    let status = grant_proxy(&h, "POST", &token, &[("retries", "9"), ("retry-on", "502")]).await;

    assert_eq!(status.as_u16(), 502, "the agent gets the provider reply");
    let sent = h.http.requests_to(NOTES).len();
    assert_eq!(
        sent, 1,
        "a grant with a budget of 1 call sent {sent} POST requests upstream"
    );
    assert_eq!(uses(&h, &id).await, 1);
}

#[tokio::test]
async fn each_retry_uses_one_call_of_the_budget() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply("POST", NOTES, HttpResponse::new(502, ""));
    let (id, token) = new_grant(&h, true, 3).await;

    let status = grant_proxy(&h, "POST", &token, &[("retries", "9"), ("retry-on", "502")]).await;

    assert_eq!(status.as_u16(), 502);
    assert_eq!(
        h.http.requests_to(NOTES).len(),
        3,
        "the budget stops the retries"
    );
    assert_eq!(uses(&h, &id).await, 3, "each send used one call");

    let (status, r) = call(
        &h,
        "POST",
        "/grant/proxy/crm/v3/notes",
        &[("authorization", &format!("Bearer {token}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{r}");
    assert_eq!(r["error"]["code"], "grant_exhausted");
    assert_eq!(h.http.requests_to(NOTES).len(), 3);
}

#[tokio::test]
async fn a_retry_of_a_child_grant_charges_the_parent_too() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply("GET", NOTES, HttpResponse::new(503, ""));
    let (parent_id, parent) = new_grant(&h, false, 2).await;
    let (status, r) = call(
        &h,
        "POST",
        "/grants/narrow",
        &[("authorization", &format!("Bearer {parent}"))],
        Some(json!({"display_name": "child", "max_uses": 10})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let child = r["data"]["token"].as_str().unwrap().to_owned();

    // A GET retries after a 5xx without an opt-in. The parent has 2 calls.
    let status = grant_proxy(&h, "GET", &child, &[("retries", "9")]).await;

    assert_eq!(status.as_u16(), 503);
    assert_eq!(h.http.requests_to(NOTES).len(), 2);
    assert_eq!(uses(&h, &parent_id).await, 2);
}

#[tokio::test]
async fn a_success_after_a_retry_is_charged_once_for_each_send() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply("GET", NOTES, HttpResponse::new(503, ""));
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (id, token) = new_grant(&h, false, 5).await;

    let status = grant_proxy(&h, "GET", &token, &[("retries", "3")]).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.http.requests_to(NOTES).len(), 2);
    assert_eq!(uses(&h, &id).await, 2);
}

#[tokio::test]
async fn the_in_process_grant_caller_keeps_the_budget_too() {
    use san_mateo::caller::{GrantCaller, ProviderCaller as _};
    use san_mateo::proxy::ProxyRequest;
    use san_mateo::secret::Secret;

    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply("POST", NOTES, HttpResponse::new(500, ""));
    let (id, token) = new_grant(&h, true, 2).await;
    let caller = GrantCaller::new(h.san.clone(), Secret::new(token));

    let mut request = ProxyRequest::new("POST", "/v3/notes").retries(9);
    request.retry_on = vec![500];
    let reply = caller.call("crm", request).await.unwrap();

    assert_eq!(reply.status, 500);
    assert_eq!(h.http.requests_to(NOTES).len(), 2);
    assert_eq!(uses(&h, &id).await, 2);
}
