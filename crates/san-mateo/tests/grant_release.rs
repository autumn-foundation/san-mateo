//! The grant release, `POST /grant/release`: the holder of a grant token
//! ends its own grant, or a grant that was narrowed from it, when the work
//! is done. A release never ends a grant above the holder or beside it
//! (ADR 0040).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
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
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

/// A root grant for `user-1` with read access to `crm`: (id, token).
async fn root(h: &Harness) -> (String, String) {
    let (status, r) = call(
        h,
        "POST",
        "/grants",
        &[AUTH],
        Some(json!({
            "display_name": "planner",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": DAY_MS,
            "max_uses": 10,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

fn ids(r: &Value) -> (String, String) {
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

/// Narrows the grant of `token` into a child named `name`: (id, token).
async fn narrow(h: &Harness, token: &str, name: &str) -> (String, String) {
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        h,
        "POST",
        "/grants/narrow",
        &[("authorization", auth.as_str())],
        Some(json!({"display_name": name, "max_uses": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

async fn release(h: &Harness, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        "POST",
        "/grant/release",
        &[("authorization", auth.as_str())],
        body,
    )
    .await
}

/// The refusal that the grant proxy would give to a read now, or `None`.
async fn refusal(h: &Harness, token: &str) -> Option<String> {
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        h,
        "POST",
        "/grant/check",
        &[("authorization", auth.as_str())],
        Some(json!({"integration": "crm"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["refusal"].as_str().map(str::to_owned)
}

#[tokio::test]
async fn a_holder_releases_its_own_grant_and_a_second_release_changes_nothing() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token) = root(&h).await;
    let (_, child) = narrow(&h, &token, "worker").await;
    assert_eq!(refusal(&h, &token).await, None);
    let sent_before = h.http.requests().len();

    let (status, r) = release(&h, &token, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["id"], id.as_str());
    assert_eq!(r["data"]["display_name"], "planner");
    assert_eq!(r["data"]["ended"], 2, "the grant and its child: {r}");
    let revoked_at = r["data"]["revoked_at"].clone();
    assert!(revoked_at.is_string(), "{r}");
    assert!(r["data"].get("token").is_none(), "a release shows no token");

    assert_eq!(refusal(&h, &token).await.as_deref(), Some("grant_revoked"));
    assert_eq!(refusal(&h, &child).await.as_deref(), Some("grant_revoked"));
    // The owner sees the same revocation.
    let (_, g) = call(&h, "GET", &format!("/grants/{id}"), &[AUTH], None).await;
    assert_eq!(g["data"]["revoked_at"], revoked_at);

    // A second release is not an error. It ends nothing and keeps the time
    // of the first.
    let (status, r) = release(&h, &token, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["ended"], 0);
    assert_eq!(r["data"]["revoked_at"], revoked_at);
    assert_eq!(h.http.requests().len(), sent_before, "nothing went out");
}

#[tokio::test]
async fn a_holder_ends_a_grant_below_it_and_only_that_branch() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (_, top) = root(&h).await;
    let (ann_id, ann) = narrow(&h, &top, "ann").await;
    let (kid_id, kid) = narrow(&h, &ann, "ann-kid").await;
    let (_, bob) = narrow(&h, &top, "bob").await;

    // The root holder ends the branch of `ann`.
    let (status, r) = release(&h, &top, Some(json!({"grant_id": ann_id}))).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["id"], ann_id.as_str());
    assert_eq!(r["data"]["ended"], 2, "ann and ann-kid: {r}");
    assert_eq!(refusal(&h, &ann).await.as_deref(), Some("grant_revoked"));
    assert_eq!(refusal(&h, &kid).await.as_deref(), Some("grant_revoked"));
    assert_eq!(refusal(&h, &bob).await, None, "a sibling branch stays");
    assert_eq!(refusal(&h, &top).await, None, "the holder stays");

    // The grant of `ann` was the parent of `ann-kid`: a holder of a
    // revoked grant can still end what is below it. It is already ended.
    let (status, r) = release(&h, &ann, Some(json!({"grant_id": kid_id}))).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["ended"], 0);
    assert!(r["data"]["revoked_at"].is_string());
}

#[tokio::test]
async fn a_release_never_reaches_above_or_beside_the_holder() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (top_id, top) = root(&h).await;
    let (_, ann) = narrow(&h, &top, "ann").await;
    let (bob_id, bob) = narrow(&h, &top, "bob").await;
    let (other_id, other) = root(&h).await;

    for target in [&top_id, &bob_id, &other_id] {
        let (status, r) = release(&h, &ann, Some(json!({"grant_id": target}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{target}: {r}");
        assert_eq!(r["error"]["code"], "unknown_grant", "{r}");
    }
    // An id that is no grant looks the same as a grant out of reach.
    let (status, r) = release(
        &h,
        &ann,
        Some(json!({"grant_id": "00000000-0000-4000-8000-000000000000"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    let (status, _) = release(&h, &ann, Some(json!({"grant_id": "not-a-uuid"}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    for token in [&top, &ann, &bob, &other] {
        assert_eq!(refusal(&h, token).await, None, "each grant stays live");
    }
}

#[tokio::test]
async fn a_release_needs_a_grant_token_and_a_valid_body() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (_, token) = root(&h).await;
    let (status, _) = release(&h, "smg_wrong", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&h, "POST", "/grant/release", &[AUTH], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a secret key is no grant");
    let (status, _) = call(&h, "POST", "/grant/release", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for bad in [json!({"extra": 1}), json!({"grant_id": 7}), json!([])] {
        let (status, r) = release(&h, &token, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {r}");
    }
    assert_eq!(
        refusal(&h, &token).await,
        None,
        "a bad request ends nothing"
    );
}

/// An agent that means "end this child" can send an id that is not set. A
/// release cannot be undone, so `null` is not the default (issue #118).
#[tokio::test]
async fn a_null_does_not_release_the_grant_of_the_caller() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (_, token) = root(&h).await;
    let (_, child) = narrow(&h, &token, "worker").await;
    for bad in [Value::Null, json!({"grant_id": null})] {
        let (status, r) = release(&h, &token, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {r}");
        assert_eq!(r["error"]["code"], "invalid_body", "{bad}: {r}");
        assert_eq!(refusal(&h, &token).await, None, "{bad}: the caller");
        assert_eq!(refusal(&h, &child).await, None, "{bad}: the child");
    }
}

#[tokio::test]
async fn the_service_release_gives_the_grant_and_the_count() {
    let h = ready().await;
    let (_, token) = root(&h).await;
    let (child_id, _) = narrow(&h, &token, "worker").await;
    let child_id = uuid::Uuid::parse_str(&child_id).unwrap();
    let released = h.san.release_grant(&token, Some(child_id)).await.unwrap();
    assert_eq!(released.grant.id, child_id);
    assert!(released.grant.revoked_at.is_some());
    assert_eq!(released.ended, 1);
    let err = h.san.release_grant("smg_wrong", None).await.unwrap_err();
    assert_eq!(err.code(), "unauthorized");
}
