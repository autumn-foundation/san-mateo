//! Decoy grants (ADR 0069): a token that opens nothing and tells the owner
//! when somebody uses it (`POST /grants/decoy`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use common::*;
use san_mateo::{Error, ProxyRequest};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const HOUR_MS: u64 = 60 * 60 * 1000;
/// A grant token that San Mateo never made.
const UNKNOWN: &str = "smg_0000000000000000000000000000000000000000000000000000000000000000";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<&Value>,
) -> (StatusCode, HeaderMap, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, body)
}

async fn owner(h: &Harness, method: &str, uri: &str, body: Option<Value>) -> Value {
    let (status, _, r) = call(h, method, uri, AUTH, body.as_ref()).await;
    assert_eq!(status, StatusCode::OK, "{method} {uri}: {r}");
    r["data"].clone()
}

fn decoy_body() -> Value {
    json!({"display_name": "ci-env-file", "end_user_id": "user-1", "expires_in_ms": HOUR_MS})
}

/// A decoy of `user-1`: (id, token).
async fn decoy(h: &Harness) -> (String, String) {
    ids(&owner(h, "POST", "/grants/decoy", Some(decoy_body())).await)
}

/// A real grant of `user-1` on `crm`: (id, token).
async fn grant(h: &Harness) -> (String, String) {
    let body = json!({
        "display_name": "agent",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true}],
        "expires_in_ms": HOUR_MS,
    });
    ids(&owner(h, "POST", "/grants", Some(body)).await)
}

fn ids(grant: &Value) -> (String, String) {
    (
        grant["id"].as_str().unwrap().to_owned(),
        grant["token"].as_str().unwrap().to_owned(),
    )
}

/// Uses `token` on the grant proxy, and waits for the alert.
async fn use_token(h: &Harness, token: &str) -> StatusCode {
    let auth = format!("Bearer {token}");
    let (status, _, _) = call(h, "GET", "/grant/proxy/crm/v3/notes", &auth, None).await;
    h.san.flush().await;
    status
}

async fn calls(h: &Harness, id: &str) -> Vec<Value> {
    let list = owner(h, "GET", &format!("/grants/{id}/calls"), None).await;
    list.as_array().unwrap().clone()
}

async fn ready() -> Harness {
    let h = harness();
    add_integrations(&h).await;
    h
}

#[tokio::test]
async fn the_owner_gets_a_token_that_looks_like_each_grant_token() {
    let h = ready().await;
    let d = owner(&h, "POST", "/grants/decoy", Some(decoy_body())).await;
    let (_, real) = grant(&h).await;
    let token = d["token"].as_str().unwrap();
    assert!(token.starts_with("smg_"));
    assert_eq!(token.len(), real.len());
    assert_eq!(d["decoy"], true);
    assert_eq!(d["integrations"], json!([]));
    assert_eq!(d["display_name"], "ci-env-file");

    let id = d["id"].as_str().unwrap();
    let shown = owner(&h, "GET", &format!("/grants/{id}"), None).await;
    assert_eq!(shown["decoy"], true);
    assert_eq!(shown.get("token"), None);
}

#[tokio::test]
async fn a_bad_decoy_gives_400_and_a_grant_token_makes_none() {
    let h = ready().await;
    for (field, value) in [
        ("display_name", json!("")),
        ("end_user_id", json!("")),
        ("expires_in_ms", json!(0)),
        ("integrations", json!([{"key": "crm"}])),
    ] {
        let mut body = decoy_body();
        body[field] = value;
        let (status, _, r) = call(&h, "POST", "/grants/decoy", AUTH, Some(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {r}");
    }
    let (_, real) = grant(&h).await;
    let auth = format!("Bearer {real}");
    let (status, _, _) = call(&h, "POST", "/grants/decoy", &auth, Some(&decoy_body())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // `POST /grants` makes no decoy by accident.
    let mut empty = decoy_body();
    empty["integrations"] = json!([]);
    let (status, _, _) = call(&h, "POST", "/grants", AUTH, Some(&empty)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_decoy_answers_as_an_unknown_token_on_each_route_and_is_logged() {
    let h = ready().await;
    let (id, token) = decoy(&h).await;
    let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let check = json!({"integration": "crm", "method": "GET"});
    let none = json!({});
    let routes = [
        ("GET", "/grant/proxy/crm/v3/notes?q=private", None),
        ("POST", "/grant/tools/crm/note", Some(&none)),
        ("GET", "/grant", None),
        ("POST", "/grant/check", Some(&check)),
        ("POST", "/grant/release", None),
        ("GET", "/grant/tree", None),
        ("GET", "/grant/runway", None),
        ("POST", "/grants/narrow", Some(&none)),
        ("POST", "/grant/mcp", Some(&rpc)),
        // The routes of a secret key: a thief tries the token there too.
        ("GET", "/connections", None),
        ("POST", "/mcp", Some(&rpc)),
    ];
    for (method, uri, body) in routes {
        for scheme in ["Bearer", "DPoP"] {
            let real = call(&h, method, uri, &format!("{scheme} {token}"), body).await;
            let fake = call(&h, method, uri, &format!("{scheme} {UNKNOWN}"), body).await;
            assert_eq!(real.0, StatusCode::UNAUTHORIZED, "{method} {uri}");
            assert_eq!(real, fake, "{scheme} {method} {uri}");
        }
    }
    h.san.flush().await;

    let log = calls(&h, &id).await;
    let want: Vec<(&str, &str)> = routes
        .iter()
        .map(|(m, uri, _)| (*m, uri.split('?').next().unwrap()))
        .collect();
    assert_eq!(log.len(), 2 * want.len());
    for (method, path) in want {
        let n = log
            .iter()
            .filter(|c| c["method"] == method && c["path"] == path)
            .count();
        assert_eq!(n, 2, "{method} {path}");
    }
    assert!(log.iter().all(|c| c["verdict"] == "decoy"));
    let g = owner(&h, "GET", &format!("/grants/{id}"), None).await;
    assert_eq!(g["uses"], 2 * routes.len());
    assert!(g["last_used_at"].is_string());
    // Nothing went to the provider.
    assert_eq!(
        h.http
            .requests_to("https://api.crm.example.com/v3/notes")
            .len(),
        0
    );
}

#[tokio::test]
async fn the_first_use_alerts_the_owner_and_a_loop_sends_one_alert_for_each_window() {
    let h = ready().await;
    let (id, token) = decoy(&h).await;
    for _ in 0..3 {
        assert_eq!(use_token(&h, &token).await, StatusCode::UNAUTHORIZED);
    }
    let alert = json!({
        "from": "san-mateo",
        "type": "grant_decoy",
        "environment": "dev",
        "grantId": id,
        "displayName": "ci-env-file",
        "endUserId": "user-1",
        "method": "GET",
        "path": "/grant/proxy/crm/v3/notes",
        "usedAt": "2023-11-14T22:13:20Z",
    });
    assert_eq!(webhooks_sent(&h), [alert]);
    assert_eq!(calls(&h, &id).await.len(), 3);

    let window = i64::try_from(san_mateo::service::DECOY_ALERT_WINDOW_MS).unwrap();
    h.clock.advance(chrono::Duration::milliseconds(window - 1));
    use_token(&h, &token).await;
    assert_eq!(webhooks_sent(&h).len(), 1);
    h.clock.advance(chrono::Duration::milliseconds(1));
    use_token(&h, &token).await;
    assert_eq!(webhooks_sent(&h).len(), 2);

    // Another decoy has its own window.
    let (_, other) = decoy(&h).await;
    use_token(&h, &other).await;
    assert_eq!(webhooks_sent(&h).len(), 3);
}

#[tokio::test]
async fn a_revoked_or_expired_decoy_is_silent() {
    let h = ready().await;
    let (revoked, revoked_token) = decoy(&h).await;
    let (expired, expired_token) = decoy(&h).await;
    let uri = format!("/grants/{revoked}");
    let (status, _, _) = call(&h, "DELETE", &uri, AUTH, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        use_token(&h, &revoked_token).await,
        StatusCode::UNAUTHORIZED
    );
    h.clock
        .advance(chrono::Duration::milliseconds(HOUR_MS.try_into().unwrap()));
    assert_eq!(
        use_token(&h, &expired_token).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(webhooks_sent(&h), [] as [Value; 0]);
    for id in [revoked, expired] {
        assert_eq!(calls(&h, &id).await.len(), 0);
    }
}

#[tokio::test]
async fn a_stop_of_all_agents_leaves_the_decoy_armed() {
    let h = ready().await;
    let (_, decoy_token) = decoy(&h).await;
    let (real, real_token) = grant(&h).await;
    let access = owner(&h, "GET", "/grants/access?end_user_id=user-1", None).await;
    let listed: Vec<&Value> = access["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| &g["id"])
        .collect();
    assert_eq!(listed, [&json!(real)], "a decoy reaches nothing");

    let stop = json!({"end_user_id": "user-1"});
    let r = owner(&h, "POST", "/grants/revoke", Some(stop)).await;
    assert_eq!(r["ended"], 1);
    assert_eq!(use_token(&h, &real_token).await, StatusCode::UNAUTHORIZED);
    assert_eq!(webhooks_sent(&h).len(), 0);
    use_token(&h, &decoy_token).await;
    assert_eq!(webhooks_sent(&h).len(), 1);
}

#[tokio::test]
async fn a_real_grant_never_alerts_and_is_no_decoy() {
    let h = ready().await;
    let (id, token) = grant(&h).await;
    assert_ne!(use_token(&h, &token).await, StatusCode::UNAUTHORIZED);
    assert_eq!(webhooks_sent(&h).len(), 0);
    let read = owner(&h, "GET", &format!("/grants/{id}"), None).await;
    assert_eq!(read["decoy"], false);
    let (_, _, held) = call(&h, "GET", "/grant", &format!("Bearer {token}"), None).await;
    assert_eq!(held["data"]["id"], json!(id));
    assert_eq!(held["data"]["decoy"], false);
}

#[tokio::test]
async fn a_use_in_process_alerts_too() {
    let h = ready().await;
    let (id, token) = decoy(&h).await;
    let r = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::get("/v3/notes"))
        .await;
    assert!(matches!(r, Err(Error::Unauthorized(_))), "{r:?}");
    h.san.flush().await;
    assert_eq!(webhooks_sent(&h).len(), 1);
    let log = calls(&h, &id).await;
    assert_eq!(log.len(), 1);
    assert_eq!(log[0]["method"], "TOKEN");
    assert_eq!(log[0]["path"], "");
}

#[tokio::test]
async fn the_audit_export_and_the_fit_show_the_use() {
    let h = ready().await;
    let (id, token) = decoy(&h).await;
    use_token(&h, &token).await;
    let page = owner(&h, "GET", "/audit/ocsf", None).await;
    let e = &page[0];
    assert_eq!(e["status"], "Failure");
    assert_eq!(e["status_detail"], "decoy");
    assert_eq!(e["severity"], "Medium");
    assert_eq!(e["actor"]["app_name"], "ci-env-file");
    assert_eq!(
        e["http_request"]["url"]["path"],
        "/grant/proxy/crm/v3/notes"
    );

    let fit = owner(&h, "GET", &format!("/grants/{id}/fit"), None).await;
    assert_eq!(fit["refused"], json!({"decoy": 1}));
    assert_eq!(fit["not_granted"], json!([]));
}
