//! The holder tree, `GET /grant/tree`: the holder of a grant token sees
//! the delegation tree below its own grant, with the calls that its
//! sub-agents share. It never sees a grant above it or beside it
//! (ADR 0041).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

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

fn ids(r: &Value) -> (String, String) {
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

/// A root grant for `user-1` with read access to `crm` and 10 calls.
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

/// Narrows the grant of `token` into a child with `max_uses` calls.
async fn narrow(h: &Harness, token: &str, name: &str, max_uses: u64) -> (String, String) {
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        h,
        "POST",
        "/grants/narrow",
        &[("authorization", auth.as_str())],
        Some(json!({"display_name": name, "max_uses": max_uses})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

async fn holder_tree(h: &Harness, token: &str, query: &str) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        "GET",
        &format!("/grant/tree{query}"),
        &[("authorization", auth.as_str())],
        None,
    )
    .await
}

/// The ids of a tree reply: the top first, then the others sorted. The
/// test clock does not move, so the order of siblings is not fixed.
fn node_ids(t: &Value) -> Vec<String> {
    let mut ids: Vec<String> = t["data"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_owned())
        .collect();
    if ids.len() > 1 {
        ids[1..].sort();
    }
    ids
}

fn sorted(top: &str, mut rest: Vec<String>) -> Vec<String> {
    rest.sort();
    std::iter::once(top.to_owned()).chain(rest).collect()
}

#[tokio::test]
async fn an_orchestrator_sees_its_tree_as_the_owner_sees_it() {
    let h = ready().await;
    let (root_id, token) = root(&h).await;
    // Two sub-agents were promised 8 calls each, but they share the 10
    // calls of the orchestrator.
    let (a_id, a) = narrow(&h, &token, "ann", 8).await;
    let (b_id, b) = narrow(&h, &token, "bob", 8).await;
    let (b1_id, _) = narrow(&h, &b, "bob-helper", 2).await;

    let (status, t) = holder_tree(&h, &token, "").await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(
        node_ids(&t),
        sorted(&root_id, vec![a_id.clone(), b_id.clone(), b1_id.clone()])
    );
    assert_eq!(t["data"]["root_id"], root_id.as_str());
    assert_eq!(t["data"]["live"], 4);
    assert_eq!(t["data"]["oversubscribed"], 1, "{t}");
    assert_eq!(t["data"]["nodes"][0]["promised"], 16);
    assert_eq!(t["data"]["nodes"][0]["oversubscribed"], true);
    assert!(
        !t.to_string().contains("smg_"),
        "the holder tree holds no token"
    );

    // The holder tree is the owner tree of the same grant.
    let (status, owner) = call(&h, "GET", &format!("/grants/{root_id}/tree"), &[AUTH], None).await;
    assert_eq!(status, StatusCode::OK, "{owner}");
    assert_eq!(t, owner);

    // A sub-agent sees only its own branch, but the calls left of its
    // parent still bound it.
    let (status, t) = holder_tree(&h, &a, "").await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(node_ids(&t), [a_id]);
    assert_eq!(t["data"]["nodes"][0]["calls_left"], 8);
    assert_eq!(t["data"]["nodes"][0]["effective_calls_left"], 8);

    // The orchestrator reads one branch with `grant_id`.
    let (status, t) = holder_tree(&h, &token, &format!("?grant_id={b_id}")).await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(node_ids(&t), [b_id.clone(), b1_id]);
    assert_eq!(t["data"]["root_id"], b_id.as_str());
}

#[tokio::test]
async fn a_holder_never_sees_a_grant_above_or_beside_it() {
    let h = ready().await;
    let (root_id, token) = root(&h).await;
    let (_, a) = narrow(&h, &token, "ann", 2).await;
    let (b_id, b) = narrow(&h, &token, "bob", 2).await;
    let (b1_id, _) = narrow(&h, &b, "bob-helper", 1).await;
    let (other_id, _) = root(&h).await;

    for target in [
        root_id.as_str(),
        b_id.as_str(),
        b1_id.as_str(),
        other_id.as_str(),
        "00000000-0000-0000-0000-000000000000",
        "not-a-uuid",
    ] {
        let (status, r) = holder_tree(&h, &a, &format!("?grant_id={target}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{target}: {r}");
        assert_eq!(r["error"]["code"], "unknown_grant", "{target}: {r}");
        assert!(r.get("data").is_none(), "{target}: {r}");
    }
}

#[tokio::test]
async fn the_holder_tree_needs_a_grant_token_and_a_known_query() {
    let h = ready().await;
    let (_, token) = root(&h).await;
    let (status, _) = call(&h, "GET", "/grant/tree", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = holder_tree(&h, "smg_wrong", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A secret key is not a grant token.
    let (status, _) = call(&h, "GET", "/grant/tree", &[AUTH], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, r) = holder_tree(&h, &token, "?grant=x").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
}

#[tokio::test]
async fn the_holder_tree_is_a_read_and_shows_a_released_grant() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (root_id, token) = root(&h).await;
    let (_, a) = narrow(&h, &token, "ann", 2).await;
    let sent_before = h.http.requests().len();
    let (_, before) = call(&h, "GET", &format!("/grants/{root_id}"), &[AUTH], None).await;

    let (status, _) = holder_tree(&h, &token, "").await;
    assert_eq!(status, StatusCode::OK);
    let (_, after) = call(&h, "GET", &format!("/grants/{root_id}"), &[AUTH], None).await;
    assert_eq!(before, after, "the read changes no grant");
    assert_eq!(h.http.requests().len(), sent_before, "nothing went out");

    // After a release, the holder still sees why its grants are dead.
    let auth = format!("Bearer {a}");
    let (status, r) = call(
        &h,
        "POST",
        "/grant/release",
        &[("authorization", auth.as_str())],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (status, t) = holder_tree(&h, &a, "").await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t["data"]["live"], 0);
    assert_eq!(t["data"]["nodes"][0]["standing"], "revoked");
}

#[tokio::test]
async fn the_service_holder_tree_follows_the_reach() {
    let h = ready().await;
    let (root_id, token) = root(&h).await;
    let (a_id, a) = narrow(&h, &token, "ann", 2).await;
    let root_id = uuid::Uuid::parse_str(&root_id).unwrap();
    let a_id = uuid::Uuid::parse_str(&a_id).unwrap();

    let t = h.san.holder_grant_tree(&token, None).await.unwrap();
    assert_eq!(t.root_id, root_id);
    assert_eq!(t.nodes.len(), 2);
    let t = h.san.holder_grant_tree(&token, Some(a_id)).await.unwrap();
    assert_eq!(t.root_id, a_id);
    let err = h
        .san
        .holder_grant_tree(&a, Some(root_id))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "unknown_grant");
    let err = h
        .san
        .holder_grant_tree("smg_wrong", None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "unauthorized");
}
