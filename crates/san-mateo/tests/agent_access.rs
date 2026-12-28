//! Agent access (ADR 0060): what the agents of one person can reach now
//! (`GET /grants/access`), and one call that stops all of them
//! (`POST /grants/revoke`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const PROD_AUTH: (&str, &str) = ("authorization", "Bearer sk_test_prod_0123456789");
const HOUR_MS: u64 = 60 * 60 * 1000;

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

/// A grant of `end_user` on `integrations`: (id, token). `more` goes over
/// the default fields.
async fn grant(h: &Harness, end_user: &str, integrations: Value, more: Value) -> (String, String) {
    let mut body = json!({
        "display_name": "agent",
        "end_user_id": end_user,
        "integrations": integrations,
        "expires_in_ms": HOUR_MS,
    });
    for (k, v) in more.as_object().unwrap() {
        body[k] = v.clone();
    }
    let (status, r) = call(h, "POST", "/grants", &[AUTH], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

fn ids(r: &Value) -> (String, String) {
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

fn crm(write: bool) -> Value {
    json!([{"key": "crm", "write": write}])
}

async fn narrow(h: &Harness, token: &str, body: Value) -> (String, String) {
    let auth = format!("Bearer {token}");
    let headers = [("authorization", auth.as_str())];
    let (status, r) = call(h, "POST", "/grants/narrow", &headers, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

async fn access(h: &Harness, end_user: &str) -> Value {
    let uri = format!("/grants/access?end_user_id={end_user}");
    let (status, r) = call(h, "GET", &uri, &[AUTH], None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"].clone()
}

async fn stop(h: &Harness, end_user: &str) -> Value {
    let body = json!({"end_user_id": end_user});
    let (status, r) = call(h, "POST", "/grants/revoke", &[AUTH], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"].clone()
}

/// The refusal that the grant proxy would give now, or `None`.
async fn refusal(h: &Harness, token: &str, method: &str) -> Option<String> {
    let auth = format!("Bearer {token}");
    let headers = [("authorization", auth.as_str())];
    let body = json!({"integration": "crm", "method": method});
    let (status, r) = call(h, "POST", "/grant/check", &headers, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["refusal"].as_str().map(str::to_owned)
}

/// The ids of a JSON list, sorted: the test clock stands still, so grants
/// of one test have the same creation time.
fn sorted(list: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = list.into_iter().collect();
    v.sort();
    v
}

fn grant_ids(access: &Value) -> Vec<String> {
    let grants = access["grants"].as_array().unwrap();
    sorted(grants.iter().map(|g| g["id"].as_str().unwrap().to_owned()))
}

fn integration<'a>(access: &'a Value, key: &str) -> &'a Value {
    let list = access["integrations"].as_array().unwrap();
    list.iter()
        .find(|i| i["integration"] == key)
        .unwrap_or(&Value::Null)
}

#[tokio::test]
async fn the_access_shows_what_the_live_grants_of_one_person_reach() {
    let h = ready().await;
    let (reader, _) = grant(&h, "user-1", crm(false), json!({})).await;
    let both = json!([{"key": "crm", "write": true}, {"key": "keyed", "write": false}]);
    let (writer, token) = grant(&h, "user-1", both, json!({"max_uses": 5})).await;
    let (child, _) = narrow(&h, &token, json!({"max_uses": 2})).await;
    let (other, _) = grant(&h, "user-2", crm(true), json!({})).await;

    let a = access(&h, "user-1").await;
    assert_eq!(a["end_user_id"], "user-1");
    assert_eq!(
        grant_ids(&a),
        sorted([reader.clone(), writer.clone(), child.clone()])
    );
    assert!(!a.to_string().contains(&other), "another person: {a}");
    assert!(!a.to_string().contains("smg_"), "no token: {a}");
    let node = a["grants"].as_array().unwrap();
    let node = node.iter().find(|g| g["id"] == child.as_str()).unwrap();
    assert_eq!(node["calls_left"], 2);
    assert_eq!(node["parent_id"], writer.as_str());

    assert_eq!(a["integrations"].as_array().unwrap().len(), 2);
    assert_eq!(a["integrations"][0]["integration"], "crm", "sorted by key");
    let on_crm = integration(&a, "crm");
    assert_eq!(on_crm["access"], "write");
    let listed = on_crm["grant_ids"].as_array().unwrap();
    assert_eq!(
        sorted(listed.iter().map(|v| v.as_str().unwrap().to_owned())),
        sorted([reader, writer, child])
    );
    let on_keyed = integration(&a, "keyed");
    assert_eq!(on_keyed["access"], "read");
    assert_eq!(on_keyed["grant_ids"].as_array().unwrap().len(), 2);
}

/// A grant that refuses each call is no access: revoked, expired, with no
/// call left, or below a grant that is revoked.
#[tokio::test]
async fn a_grant_that_refuses_each_call_is_not_in_the_access() {
    let h = ready().await;
    let (dead, _) = grant(&h, "user-1", crm(true), json!({})).await;
    grant(&h, "user-1", crm(true), json!({"max_uses": 0})).await;
    grant(&h, "user-1", crm(true), json!({"expires_in_ms": 1000})).await;
    let (root, token) = grant(&h, "user-1", crm(true), json!({})).await;
    narrow(&h, &token, json!({})).await;
    let (live, _) = grant(&h, "user-1", crm(false), json!({})).await;
    for id in [dead, root] {
        let uri = format!("/grants/{id}");
        let (status, _) = call(&h, "DELETE", &uri, &[AUTH], None).await;
        assert_eq!(status, StatusCode::OK);
    }
    h.clock.advance(chrono::Duration::seconds(2));

    let a = access(&h, "user-1").await;
    assert_eq!(grant_ids(&a), [live]);
    assert_eq!(integration(&a, "crm")["access"], "read", "{a}");
}

/// A method list with no write and no tool makes a write grant a reader. A
/// tool counts as a write. The answer agrees with the grant proxy.
#[tokio::test]
async fn the_access_class_follows_the_finer_rules() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let user = end_user().id;
    let rules = json!([{"key": "crm", "write": true, "methods": ["GET"]}]);
    let (_, token) = grant(&h, &user, rules, json!({})).await;
    assert_eq!(refusal(&h, &token, "GET").await, None);
    assert!(refusal(&h, &token, "POST").await.is_some());
    let a = access(&h, &user).await;
    assert_eq!(integration(&a, "crm")["access"], "read", "{a}");

    let rules = json!([{"key": "crm", "write": true, "methods": ["GET"], "tools": ["send"]}]);
    grant(&h, &user, rules, json!({})).await;
    let a = access(&h, &user).await;
    assert_eq!(integration(&a, "crm")["access"], "write", "{a}");
}

#[tokio::test]
async fn one_call_stops_each_agent_of_the_person_and_no_other() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let user = end_user().id;
    let (_, a) = grant(&h, &user, crm(true), json!({})).await;
    let (_, b) = grant(&h, &user, crm(false), json!({})).await;
    let (_, child) = narrow(&h, &a, json!({})).await;
    let (other, _) = grant(&h, "user-2", crm(false), json!({})).await;
    for token in [&a, &b, &child] {
        assert_eq!(refusal(&h, token, "GET").await, None);
    }

    let stopped = stop(&h, &user).await;
    assert_eq!(stopped, json!({"end_user_id": user, "ended": 3}));
    for token in [&a, &b, &child] {
        let refused = refusal(&h, token, "GET").await;
        assert_eq!(refused.as_deref(), Some("grant_revoked"));
    }
    let left = access(&h, &user).await;
    assert_eq!(left["grants"], json!([]));
    assert_eq!(left["integrations"], json!([]));
    assert_eq!(grant_ids(&access(&h, "user-2").await), [other]);
    // The connection of the person stays.
    let (_, list) = call(&h, "GET", "/connections", &[AUTH], None).await;
    assert_eq!(list["connections"].as_array().unwrap().len(), 1, "{list}");

    assert_eq!(stop(&h, &user).await["ended"], 0, "a second stop");
}

/// `ended` counts the grants that worked. A child of a revoked grant did
/// not work, so it does not count.
#[tokio::test]
async fn the_stop_counts_only_the_grants_that_worked() {
    let h = ready().await;
    let (root, token) = grant(&h, "user-1", crm(false), json!({})).await;
    narrow(&h, &token, json!({})).await;
    grant(&h, "user-1", crm(false), json!({})).await;
    let uri = format!("/grants/{root}");
    call(&h, "DELETE", &uri, &[AUTH], None).await;
    assert_eq!(stop(&h, "user-1").await["ended"], 1);
}

#[tokio::test]
async fn an_environment_reaches_only_its_own_grants() {
    let h = ready().await;
    let (id, _) = grant(&h, "user-1", crm(false), json!({})).await;
    let uri = "/grants/access?end_user_id=user-1";
    let (status, r) = call(&h, "GET", uri, &[PROD_AUTH], None).await;
    assert_eq!((status, &r["data"]["grants"]), (StatusCode::OK, &json!([])));
    let body = json!({"end_user_id": "user-1"});
    let (status, r) = call(&h, "POST", "/grants/revoke", &[PROD_AUTH], Some(body)).await;
    assert_eq!((status, &r["data"]["ended"]), (StatusCode::OK, &json!(0)));
    assert_eq!(grant_ids(&access(&h, "user-1").await), [id]);
}

/// The person must be named. A wrong name of a field never stops an agent.
#[tokio::test]
async fn a_request_that_names_no_person_is_refused() {
    let h = ready().await;
    let (id, _) = grant(&h, "user-1", crm(false), json!({})).await;
    for uri in [
        "/grants/access",
        "/grants/access?end_user_id=",
        "/grants/access?end_user=user-1",
        "/grants/access?end_user_id=user-1&limit=1",
        "/grants/access?end_user_id=user-1&end_user_id=user-2",
    ] {
        let (status, r) = call(&h, "GET", uri, &[AUTH], None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {r}");
    }
    for body in [
        None,
        Some(json!(null)),
        Some(json!({})),
        Some(json!(["user-1"])),
        Some(json!({"end_user_id": null})),
        Some(json!({"end_user_id": ""})),
        Some(json!({"end_user_id": "user-1", "integration": "crm"})),
    ] {
        let (status, r) = call(&h, "POST", "/grants/revoke", &[AUTH], body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}: {r}");
    }
    // `json!` can not hold a field two times.
    let repeated = r#"{"end_user_id": "user-2", "end_user_id": "user-1"}"#;
    let req = Request::post("/grants/revoke")
        .header(AUTH.0, AUTH.1)
        .header("content-type", "application/json")
        .body(Body::from(repeated))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{repeated}");
    assert_eq!(grant_ids(&access(&h, "user-1").await), [id]);
}

/// A key that lists grants reads the access. It does not stop an agent. The
/// agent does neither.
#[tokio::test]
async fn each_route_needs_its_scope() {
    let h = ready().await;
    let (_, token) = grant(&h, "user-1", crm(false), json!({})).await;
    let mut keys = Vec::new();
    for scope in ["environment:grants:list", "environment:grants:delete"] {
        let body = json!({"display_name": scope, "scopes": [scope]});
        let (status, r) = call(
            &h,
            "POST",
            "/environments/dev/api-keys",
            &[AUTH],
            Some(body),
        )
        .await;
        assert!(status.is_success(), "{r}");
        keys.push(format!("Bearer {}", r["data"]["secret"].as_str().unwrap()));
    }
    let agent = format!("Bearer {token}");
    let read = "/grants/access?end_user_id=user-1";
    for (auth, reads, stops) in [
        (&agent, StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        (&keys[0], StatusCode::OK, StatusCode::FORBIDDEN),
        (&keys[1], StatusCode::FORBIDDEN, StatusCode::OK),
    ] {
        let headers = [("authorization", auth.as_str())];
        let (status, r) = call(&h, "GET", read, &headers, None).await;
        assert_eq!(status, reads, "{r}");
        let body = json!({"end_user_id": "user-1"});
        let (status, r) = call(&h, "POST", "/grants/revoke", &headers, Some(body)).await;
        assert_eq!(status, stops, "{r}");
    }
}
