//! The shared webhook secret of a connection and the scope of the key
//! (ADR 0010, ADR 0011).
//!
//! A provider with no signature config uses the `webhookSecret` of the
//! connection metadata as the auth of `POST /webhook/{env}/{key}`. A key
//! that can only list connections must not read this secret. Else the key
//! can send webhooks that San Mateo accepts as verified: forward events to
//! the product and runs of the sync webhook handlers.
//!
//! The integration webhook secret never comes back from the API. The
//! connection secret must not come back either.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const ADMIN: &str = "Bearer sk_test_dev_0123456789";

/// A sentinel. It is not a real secret.
const SENTINEL: &str = "sentinel-shared-hook-secret";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, String) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn key(h: &Harness, scopes: Value) -> String {
    let (status, text) = call(
        h,
        "POST",
        "/environments/dev/api-keys",
        &[("authorization", ADMIN)],
        Some(json!({"display_name": "k", "scopes": scopes})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&text).unwrap();
    format!("Bearer {}", v["data"]["secret"].as_str().unwrap())
}

/// A connection of the `crm` integration (no provider signature) with a
/// shared webhook secret and one other metadata key.
async fn victim(h: &Harness) -> String {
    let conn = connect_crm(h, "sentinel-victim-at", None, None).await;
    let id = conn.connection_id;
    let (status, _) = call(
        h,
        "POST",
        "/connections/metadata",
        &[("authorization", ADMIN)],
        Some(json!({
            "connection_id": id,
            "provider_config_key": "crm",
            "metadata": {"webhookSecret": SENTINEL, "plan": "pro"},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    id
}

/// Sends a webhook for `id` with `secret` as the shared secret. Returns the
/// status and the count of forward events that went to the product.
async fn forge(h: &Harness, id: &str, secret: &str) -> (StatusCode, usize) {
    let before = forwards(h);
    let (status, _) = call(
        h,
        "POST",
        &format!("/webhook/dev/crm?connectionId={id}"),
        &[("x-nango-webhook-secret", secret)],
        Some(json!({"event": "invoice.paid", "amount": 1})),
    )
    .await;
    h.san.flush().await;
    (status, forwards(h) - before)
}

fn forwards(h: &Harness) -> usize {
    webhooks_sent(h)
        .iter()
        .filter(|w| w["type"] == "forward")
        .count()
}

/// Reads the `webhookSecret` that the list route gives, if any.
fn listed_secret(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    v["connections"]
        .as_array()?
        .iter()
        .find_map(|c| c["metadata"]["webhookSecret"].as_str().map(str::to_owned))
}

#[tokio::test]
async fn a_list_key_cannot_read_the_shared_webhook_secret() {
    let h = ready().await;
    let id = victim(&h).await;
    // The secret is the auth of the webhook route.
    assert_eq!(forge(&h, &id, SENTINEL).await, (StatusCode::OK, 1));

    let list = key(&h, json!(["environment:connections:list"])).await;
    for uri in ["/connections", "/connection"] {
        let (status, text) = call(&h, "GET", uri, &[("authorization", &list)], None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !text.contains(SENTINEL),
            "GET {uri} with a list key gives the shared webhook secret"
        );
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["connections"][0]["metadata"]["plan"], "pro",
            "other metadata stays"
        );
        // With what the list gives, a forged webhook does not go through.
        let stolen = listed_secret(&text).unwrap_or_default();
        let (status, sent) = forge(&h, &id, &stolen).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "GET {uri}");
        assert_eq!(sent, 0, "GET {uri}: a forged webhook went to the product");
    }
}

#[tokio::test]
async fn the_mcp_list_tool_does_not_give_the_shared_webhook_secret() {
    let h = ready().await;
    victim(&h).await;
    let agent = key(
        &h,
        json!(["environment:mcp", "environment:connections:list"]),
    )
    .await;
    let (status, text) = call(
        &h,
        "POST",
        "/mcp",
        &[("authorization", &agent)],
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "connections_list", "arguments": {}},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("\"isError\":false"), "the tool call failed");
    assert!(
        !text.contains(SENTINEL),
        "the MCP tool connections_list gives the shared webhook secret"
    );
}

#[tokio::test]
async fn a_credentials_key_still_reads_the_connection() {
    let h = ready().await;
    let id = victim(&h).await;
    let (status, text) = call(
        &h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm"),
        &[("authorization", ADMIN)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["metadata"]["plan"], "pro");
}
