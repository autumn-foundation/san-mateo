//! The history of an approval request (ADR 0056): how a person decided the
//! earlier calls that are like the held call.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::{ApprovalState, GrantApprovalRow, Store as _};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

const AUTH: &str = "Bearer sk_test_dev_0123456789";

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
        .header("authorization", auth)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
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

/// A write grant of `end_user` on crm that holds each write. Returns the
/// bearer header of its token.
async fn grant(h: &Harness, end_user: &str) -> String {
    let (status, body) = call(
        h,
        "POST",
        "/grants",
        AUTH,
        Some(json!({
            "display_name": "agent",
            "end_user_id": end_user,
            "integrations": [{"key": "crm", "write": true}],
            "expires_in_ms": 86_400_000,
            "approval": "writes",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    format!("Bearer {}", body["data"]["token"].as_str().unwrap())
}

/// Sends a write that the grant holds. Returns the id of its request.
async fn hold(h: &Harness, bearer: &str, method: &str, path: &str, text: &str) -> String {
    let (status, body) = call(
        h,
        method,
        &format!("/grant/proxy/crm{path}"),
        bearer,
        Some(json!({ "text": text })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "approval_pending", "{body}");
    body["error"]["approval"]["id"].as_str().unwrap().to_owned()
}

async fn decide(h: &Harness, id: &str, decision: &str) {
    let uri = format!("/grant-approvals/{id}/{decision}");
    let (status, body) = call(h, "POST", &uri, AUTH, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn history(h: &Harness, id: &str) -> Value {
    let uri = format!("/grant-approvals/{id}/history");
    let (status, body) = call(h, "GET", &uri, AUTH, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"].clone()
}

/// The approved and the denied decisions of one part of the history.
fn counts(part: &Value) -> (u64, u64) {
    (
        part["approved"].as_u64().unwrap(),
        part["denied"].as_u64().unwrap(),
    )
}

#[tokio::test]
async fn a_first_call_is_new_and_a_later_one_shows_its_decisions() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let first = grant(&h, "user-1").await;

    // Nobody decided a like call.
    let one = hold(&h, &first, "PATCH", "/v3/notes/41", "a").await;
    let got = history(&h, &one).await;
    assert_eq!(got["approval_id"], one.as_str());
    assert_eq!(got["precedent"], "new");
    assert_eq!(got["complete"], true);
    assert_eq!(got["similar_path"], "/v3/notes/*");
    for part in ["same_call", "same_path", "similar"] {
        assert_eq!(counts(&got[part]), (0, 0), "{part}");
        assert_eq!(got[part]["last"], Value::Null, "{part}");
    }

    // A decision is not a part of its own history.
    decide(&h, &one, "approve").await;
    assert_eq!(history(&h, &one).await["precedent"], "new");

    // Another grant of the same end user: the same call, another body, and
    // another note.
    let second = grant(&h, "user-1").await;
    let same = hold(&h, &second, "PATCH", "/v3/notes/41", "a").await;
    let got = history(&h, &same).await;
    assert_eq!(got["precedent"], "approved");
    assert_eq!(counts(&got["same_call"]), (1, 0));
    assert_eq!(counts(&got["same_path"]), (1, 0));
    assert_eq!(counts(&got["similar"]), (1, 0));
    assert_eq!(got["same_call"]["last"]["id"], one.as_str());
    assert_eq!(got["same_call"]["last"]["decision"], "approved");
    assert!(got["same_call"]["last"]["decided_at"].is_string());

    let body = hold(&h, &second, "PATCH", "/v3/notes/41", "b").await;
    let got = history(&h, &body).await;
    assert_eq!(counts(&got["same_call"]), (0, 0));
    assert_eq!(counts(&got["same_path"]), (1, 0));

    let note = hold(&h, &second, "PATCH", "/v3/notes/42", "a").await;
    let got = history(&h, &note).await;
    assert_eq!(got["precedent"], "approved");
    assert_eq!(counts(&got["same_path"]), (0, 0));
    assert_eq!(counts(&got["similar"]), (1, 0));
    // The reply shows no body.
    assert!(!got.to_string().contains("text"));
}

#[tokio::test]
async fn a_denial_shows_beside_later_approvals() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let bearer = grant(&h, "user-1").await;
    let denied = hold(&h, &bearer, "PATCH", "/v3/notes/1", "x").await;
    decide(&h, &denied, "deny").await;
    let mut last = String::new();
    for n in 2..5 {
        h.clock.advance(chrono::Duration::seconds(1));
        last = hold(&h, &bearer, "PATCH", &format!("/v3/notes/{n}"), "x").await;
        decide(&h, &last, "approve").await;
    }
    let next = hold(&h, &bearer, "PATCH", "/v3/notes/9", "x").await;
    let got = history(&h, &next).await;
    assert_eq!(got["precedent"], "denied");
    assert_eq!(counts(&got["similar"]), (3, 1));
    // The newest decision is the last one.
    assert_eq!(got["similar"]["last"]["id"], last.as_str());
    assert_eq!(got["similar"]["last"]["decision"], "approved");
}

#[tokio::test]
async fn only_like_calls_of_the_same_end_user_count() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let bearer = grant(&h, "user-1").await;
    // Another method, another path, and a request that nobody decided.
    for (method, path) in [("PUT", "/v3/notes/1"), ("PATCH", "/v3/deals/1")] {
        let id = hold(&h, &bearer, method, path, "x").await;
        decide(&h, &id, "approve").await;
    }
    hold(&h, &bearer, "PATCH", "/v3/notes/2", "x").await;
    let target = hold(&h, &bearer, "PATCH", "/v3/notes/1", "x").await;
    assert_eq!(history(&h, &target).await["precedent"], "new");

    // A decision for another end user.
    let theirs = h
        .san
        .create_grant("dev", other_user_spec())
        .await
        .unwrap()
        .grant
        .id;
    let row = h
        .store
        .get_grant_approval("dev", Uuid::parse_str(&target).unwrap())
        .await
        .unwrap()
        .unwrap();
    h.store
        .park_grant_approval(GrantApprovalRow {
            id: Uuid::from_u128(77),
            grant_id: theirs,
            state: ApprovalState::Denied,
            decided_at: Some(now(&h)),
            ..row
        })
        .await
        .unwrap();
    assert_eq!(history(&h, &target).await["precedent"], "new");
}

fn other_user_spec() -> san_mateo::GrantSpec {
    san_mateo::GrantSpec {
        display_name: "other".to_owned(),
        end_user_id: "user-2".to_owned(),
        integrations: vec![san_mateo::store::GrantIntegration::new("crm", true)],
        expires_in_ms: 86_400_000,
        max_uses: None,
        require_purpose: false,
        approval: san_mateo::store::ApprovalMode::Writes,
        require_dpop: false,
        dpop_jkt: None,
    }
}

/// A list of decisions that is at its limit can miss an old denial, so the
/// history does not call the request approved.
#[tokio::test]
async fn a_history_that_is_cut_says_so() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let bearer = grant(&h, "user-1").await;
    let target = hold(&h, &bearer, "PATCH", "/v3/notes/1", "x").await;
    let row = h
        .store
        .get_grant_approval("dev", Uuid::parse_str(&target).unwrap())
        .await
        .unwrap()
        .unwrap();
    let add = async |n: u32, path: &str, state: ApprovalState| {
        h.store
            .park_grant_approval(GrantApprovalRow {
                id: Uuid::from_u128(1000 + u128::from(n)),
                path: path.to_owned(),
                call_hash: format!("hash-{n}"),
                state,
                decided_at: Some(now(&h)),
                ..row.clone()
            })
            .await
            .unwrap();
    };
    add(0, "/v3/notes/2", ApprovalState::Approved).await;
    assert_eq!(history(&h, &target).await["precedent"], "approved");
    for n in 1..=san_mateo::service::MAX_GRANT_APPROVALS {
        add(n, "/v3/deals/1", ApprovalState::Denied).await;
    }
    let got = history(&h, &target).await;
    assert_eq!(got["precedent"], "unknown");
    assert_eq!(got["complete"], false);
    assert_eq!(counts(&got["similar"]), (1, 0));
}

#[tokio::test]
async fn the_history_needs_the_read_scope_and_a_known_request() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let bearer = grant(&h, "user-1").await;
    let id = hold(&h, &bearer, "PATCH", "/v3/notes/1", "x").await;
    let uri = format!("/grant-approvals/{id}/history");
    let (status, _) = call(&h, "GET", &uri, &bearer, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for unknown in [Uuid::from_u128(5).to_string(), "nope".to_owned()] {
        let uri = format!("/grant-approvals/{unknown}/history");
        let (status, body) = call(&h, "GET", &uri, AUTH, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "unknown_approval");
    }
    // Another environment does not see the request.
    let e = h
        .san
        .grant_approval_history("prod", Uuid::parse_str(&id).unwrap())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "unknown_approval");
}

/// The path of a request comes from the agent. A path that is not plain has
/// no pattern, so only the same text is like it.
#[tokio::test]
async fn a_path_that_is_not_plain_is_like_itself_only() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let bearer = grant(&h, "user-1").await;
    let one = hold(&h, &bearer, "PATCH", "/v3/notes/a%2f1", "x").await;
    decide(&h, &one, "approve").await;
    let two = hold(&h, &bearer, "PATCH", "/v3/notes/a%2f1", "y").await;
    let got = history(&h, &two).await;
    assert_eq!(got["similar_path"], "/v3/notes/a%2f1");
    assert_eq!(counts(&got["similar"]), (1, 0));
    let three = hold(&h, &bearer, "PATCH", "/v3/notes/a%2f2", "y").await;
    assert_eq!(history(&h, &three).await["precedent"], "new");
}
