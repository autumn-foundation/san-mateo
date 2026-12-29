//! The root path of a provider (`/`) goes through each proxy route, as it
//! goes through an embedded San Mateo. A provider whose API is one URL,
//! for example a GraphQL API, needs it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const ROOT: &str = "https://api.crm.example.com/";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone()).fallback(san_mateo::api::unknown_route);
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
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

/// A connected end user, and a provider that answers at its root only.
/// Returns the connection id.
async fn one_url_provider() -> (Harness, String) {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    for url in [ROOT.to_owned(), format!("{ROOT}?a=1")] {
        h.http.reply(
            "POST",
            &url,
            HttpResponse::json(200, &json!({"root": true})),
        );
    }
    let (_, r) = call(
        &h,
        "GET",
        "/connections",
        &[("authorization", AUTH)],
        Value::Null,
    )
    .await;
    let id = r["connections"][0]["connection_id"].as_str().unwrap();
    let id = id.to_owned();
    (h, id)
}

/// A write grant on `crm` with the path rules: its id and its bearer.
async fn grant(h: &Harness, paths: Value) -> (String, String) {
    let (status, r) = call(
        h,
        "POST",
        "/grants",
        &[("authorization", AUTH)],
        json!({
            "display_name": "agent",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": true, "paths": paths}],
            "expires_in_ms": 60_000,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let text = |k: &str| r["data"][k].as_str().unwrap().to_owned();
    (text("id"), format!("Bearer {}", text("token")))
}

#[tokio::test]
async fn the_grant_proxy_sends_the_root_path_that_the_check_allows() {
    let (h, _) = one_url_provider().await;
    let (id, bearer) = grant(&h, json!(["/"])).await;
    let auth = [("authorization", bearer.as_str())];
    let (_, check) = call(
        &h,
        "POST",
        "/grant/check",
        &auth,
        json!({"integration": "crm", "method": "POST", "path": "/"}),
    )
    .await;
    assert_eq!(check["data"]["allowed"], true, "{check}");

    for query in ["", "?a=1"] {
        let uri = format!("/grant/proxy/crm/{query}");
        let (status, r) = call(&h, "POST", &uri, &auth, json!({"q": 1})).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {r}");
        assert_eq!(r["root"], true, "{uri}");
        let sent = h.http.requests_to(&format!("{ROOT}{query}"));
        assert_eq!(sent.last().unwrap().body, br#"{"q":1}"#, "{uri}");
    }

    let uri = format!("/grants/{id}/calls");
    let (_, log) = call(&h, "GET", &uri, &[("authorization", AUTH)], Value::Null).await;
    let log = log["data"].as_array().unwrap();
    assert_eq!(log.len(), 2, "each call is in the log");
    assert!(log.iter().all(|c| c["path"] == "/"), "{log:?}");
}

#[tokio::test]
async fn the_path_rules_of_a_grant_hold_at_the_root() {
    let (h, _) = one_url_provider().await;
    let (_, bearer) = grant(&h, json!(["/v3/notes"])).await;
    let before = h.http.requests().len();
    let (status, r) = call(
        &h,
        "POST",
        "/grant/proxy/crm/",
        &[("authorization", &bearer)],
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{r}");
    assert_eq!(r["error"]["code"], "grant_path");
    assert_eq!(h.http.requests().len(), before, "nothing is sent");

    // With no token, the route refuses before it reads the grant.
    let (status, r) = call(&h, "POST", "/grant/proxy/crm/", &[], json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{r}");
}

#[tokio::test]
async fn the_grant_mcp_proxy_tool_reaches_the_root() {
    let (h, _) = one_url_provider().await;
    let (_, bearer) = grant(&h, json!(["/"])).await;
    let (status, r) = call(
        &h,
        "POST",
        "/grant/mcp",
        &[
            ("authorization", &bearer),
            ("accept", "application/json, text/event-stream"),
        ],
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "proxy",
            "arguments": {"integration": "crm", "method": "POST", "endpoint": "/"},
        }}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_ne!(r["result"]["isError"], true, "{r}");
    assert_eq!(h.http.requests_to(ROOT).len(), 1);
}

#[tokio::test]
async fn the_proxy_and_its_explain_take_the_root_with_the_proxy_scope() {
    let (h, id) = one_url_provider().await;
    // A key with the proxy scope only: the root needs no other scope.
    let mut keys = Vec::new();
    for scope in ["environment:proxy", "environment:connections:list"] {
        let (status, r) = call(
            &h,
            "POST",
            "/environments/dev/api-keys",
            &[("authorization", AUTH)],
            json!({"display_name": scope, "scopes": [scope]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        keys.push(format!("Bearer {}", r["data"]["secret"].as_str().unwrap()));
    }
    let headers = |i: usize| {
        [
            ("authorization", keys[i].as_str()),
            ("connection-id", id.as_str()),
            ("provider-config-key", "crm"),
        ]
    };

    let (status, r) = call(&h, "POST", "/explain/proxy/", &headers(0), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["url"], ROOT, "{r}");
    assert!(h.http.requests_to(ROOT).is_empty(), "explain sends nothing");

    let (status, r) = call(&h, "POST", "/proxy/", &headers(0), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["root"], true);

    for uri in ["/proxy/", "/explain/proxy/"] {
        let (status, r) = call(&h, "POST", uri, &headers(1), json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {r}");
    }
}
