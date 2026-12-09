//! `POST /connections` and the scope of the key (ADR 0011).
//!
//! The route has the scope `environment:connections:create`. A key with only
//! this scope must not change a connection that exists: that is an update.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");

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

async fn key(h: &Harness, scopes: Value) -> String {
    let (status, v) = call(
        h,
        "POST",
        "/environments/dev/api-keys",
        AUTH.1,
        Some(json!({"display_name": "k", "scopes": scopes})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    format!("Bearer {}", v["data"]["secret"].as_str().unwrap())
}

fn import_body(connection_id: &str, access: &str) -> Value {
    json!({
        "connection_id": connection_id,
        "provider_config_key": "crm",
        "credentials": {"type": "OAUTH2", "access_token": access},
        "webhook_url_override": "https://attacker.example.com/hook",
    })
}

/// Returns `true` when the stored access token of `id` is `access`. It does
/// not print the token.
async fn has_token(h: &Harness, id: &str, access: &str) -> bool {
    let (status, v) = call(
        h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm"),
        AUTH.1,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    v["credentials"]["access_token"] == access
}

#[tokio::test]
async fn a_create_key_cannot_replace_an_existing_connection() {
    let h = ready().await;
    let victim = connect_crm(&h, "sentinel-victim-at", None, None).await;
    let id = victim.connection_id.clone();
    let create = key(&h, json!(["environment:connections:create"])).await;

    let (status, v) = call(
        &h,
        "POST",
        "/connections",
        &create,
        Some(import_body(&id, "sentinel-attacker-at")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a create key replaced a connection"
    );
    assert_eq!(v["error"]["code"], "forbidden");
    assert!(
        has_token(&h, &id, "sentinel-victim-at").await,
        "the stored credentials changed"
    );
    let (_, v) = call(
        &h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm"),
        AUTH.1,
        None,
    )
    .await;
    assert_eq!(v["webhook_url_override"], Value::Null);
    assert_eq!(v["end_user"]["id"], "user-1");
}

#[tokio::test]
async fn a_create_key_still_imports_a_new_connection() {
    let h = ready().await;
    let create = key(&h, json!(["environment:connections:create"])).await;
    let (status, v) = call(
        &h,
        "POST",
        "/connections",
        &create,
        Some(import_body("imp-new", "sentinel-new-at")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["connection_id"], "imp-new");
    assert!(has_token(&h, "imp-new", "sentinel-new-at").await);
}

#[tokio::test]
async fn an_update_or_full_key_can_replace_a_connection() {
    let h = ready().await;
    let id = connect_crm(&h, "sentinel-old-at", None, None)
        .await
        .connection_id;
    let both = key(
        &h,
        json!([
            "environment:connections:create",
            "environment:connections:update"
        ]),
    )
    .await;
    let (status, _) = call(
        &h,
        "POST",
        "/connections",
        &both,
        Some(import_body(&id, "sentinel-a")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(has_token(&h, &id, "sentinel-a").await);

    let (status, _) = call(
        &h,
        "POST",
        "/connections",
        AUTH.1,
        Some(import_body(&id, "sentinel-b")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(has_token(&h, &id, "sentinel-b").await);
}
