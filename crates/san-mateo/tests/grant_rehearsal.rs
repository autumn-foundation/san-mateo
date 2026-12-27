//! The rehearsal of a narrower grant (ADR 0057): the past calls of a grant
//! run again through a grant that nobody made yet, through the REST route.
//! The reply must say what the real narrowed grant does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::{GrantCallRow, Store as _};
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const API: &str = "https://api.crm.example.com";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    };
    let res = app.oneshot(req.unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A harness with a connected `crm` account.
async fn ready_crm() -> Harness {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h
}

/// A grant of `user-1`: its id and its token.
async fn new_grant(h: &Harness, integrations: Value) -> (String, String) {
    let body = json!({
        "display_name": "agent-1",
        "end_user_id": "user-1",
        "integrations": integrations,
        "expires_in_ms": DAY_MS,
    });
    let (status, r) = call(h, "POST", "/grants", AUTH, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let text = |k: &str| r["data"][k].as_str().unwrap().to_owned();
    (text("id"), text("token"))
}

/// Narrows the grant of `token` with `body`: the token of the child.
async fn narrow(h: &Harness, token: &str, body: Value) -> String {
    let auth = format!("Bearer {token}");
    let (status, r) = call(h, "POST", "/grants/narrow", &auth, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["token"].as_str().unwrap().to_owned()
}

/// Sends a call through the grant proxy: `None` when it went through, else
/// the error code.
async fn send(h: &Harness, token: &str, method: &str, path: &str) -> Option<String> {
    send_with(h, token, method, path, &[]).await
}

async fn send_with(
    h: &Harness,
    token: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Option<String> {
    let url = format!("{API}{path}");
    h.http
        .reply(method, &url, HttpResponse::json(200, &json!({})));
    let uri = format!("/grant/proxy/crm{path}");
    let auth = format!("Bearer {token}");
    let (status, r) = call(h, method, &uri, &auth, headers, None).await;
    (status != StatusCode::OK).then(|| r["error"]["code"].as_str().unwrap().to_owned())
}

async fn rehearse(h: &Harness, id: &str, body: Value) -> Value {
    let uri = format!("/grants/{id}/rehearse");
    let (status, r) = call(h, "POST", &uri, AUTH, &[], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"].clone()
}

fn crm(rules: &Value) -> Value {
    let mut i = json!({"key": "crm", "write": true});
    for (k, v) in rules.as_object().unwrap() {
        i[k] = v.clone();
    }
    json!({ "integrations": [i] })
}

#[tokio::test]
async fn a_rehearsal_shows_each_past_call_that_the_new_rules_refuse() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    for (method, path) in [
        ("GET", "/repos/acme/web/issues/12"),
        ("POST", "/repos/acme/web/issues"),
        ("DELETE", "/repos/acme/web/issues/12"),
        ("GET", "/user?x=1"),
        ("GET", "/user"),
    ] {
        assert_eq!(send(&h, &token, method, path).await, None, "{path}");
        h.clock.advance(chrono::Duration::seconds(1));
    }
    let spec = crm(&json!({"methods": ["GET", "POST"], "paths": ["/repos/acme/**"]}));
    let r = rehearse(&h, &id, spec).await;
    assert_eq!(r["grant_id"], json!(id));
    assert_eq!(r["calls"], 5);
    assert_eq!(r["allowed"], 2);
    assert_eq!(r["held"], 0);
    assert_eq!(r["refused"], json!({"method": 1, "path": 2}));
    assert_eq!(r["complete"], true);
    let groups = r["refused_calls"].as_array().unwrap();
    assert_eq!(r["refused_groups"], 2);
    assert_eq!(groups.len(), 2);
    // The group with the most calls is first. The log has no query string.
    assert_eq!(groups[0]["integration"], "crm");
    assert_eq!(groups[0]["method"], "GET");
    assert_eq!(groups[0]["path"], "/user");
    assert_eq!(groups[0]["reason"], "path");
    assert_eq!(groups[0]["calls"], 2);
    assert!(groups[0]["first_at"].as_str() < groups[0]["last_at"].as_str());
    assert_eq!(groups[1]["method"], "DELETE");
    assert_eq!(groups[1]["reason"], "method");
}

#[tokio::test]
async fn a_rehearsal_writes_nothing_and_charges_nothing() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    send(&h, &token, "GET", "/user").await;
    let state = async || {
        let (_, grants) = call(&h, "GET", "/grants", AUTH, &[], None).await;
        let (_, calls) = call(&h, "GET", &format!("/grants/{id}/calls"), AUTH, &[], None).await;
        (grants, calls)
    };
    let before = state().await;
    let sent = h.http.requests().len();
    rehearse(&h, &id, crm(&json!({"paths": ["/none"]}))).await;
    assert_eq!(state().await, before);
    assert_eq!(h.http.requests().len(), sent);
}

#[tokio::test]
async fn an_empty_rehearsal_allows_each_past_call() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": false}])).await;
    send(&h, &token, "GET", "/user").await;
    // The grant refused this call, so the rehearsal does not count it.
    let refused = send(&h, &token, "POST", "/user").await;
    assert_eq!(refused.as_deref(), Some("grant_read_only"));
    let r = rehearse(&h, &id, json!({})).await;
    assert_eq!((&r["calls"], &r["allowed"]), (&json!(1), &json!(1)));
    assert_eq!(r["calls_read"], 2);
    assert_eq!(r["refused"], json!({}));
    assert_eq!(r["refused_calls"], json!([]));
    assert_eq!(r["integrations"][0]["key"], "crm");
}

#[tokio::test]
async fn a_rehearsal_reads_the_calls_of_the_children_too() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let child = narrow(&h, &token, json!({})).await;
    send(&h, &child, "GET", "/b").await;
    h.clock.advance(chrono::Duration::seconds(1));
    send(&h, &token, "GET", "/a").await;
    let r = rehearse(&h, &id, crm(&json!({"paths": ["/a"]}))).await;
    assert_eq!((&r["grants"], &r["calls"]), (&json!(2), &json!(2)));
    assert_eq!(r["refused_calls"][0]["path"], "/b");
    // The logs of the two grants are one list in the order of the calls.
    let r = rehearse(&h, &id, json!({"max_uses": 1})).await;
    assert_eq!(r["refused_calls"][0]["path"], "/a");
}

#[tokio::test]
async fn a_rehearsal_shows_the_rules_that_the_child_really_gets() {
    let h = ready_crm().await;
    let rules = json!([{"key": "crm", "write": true, "paths": ["/repos/**"]}]);
    let (id, token) = new_grant(&h, rules).await;
    send(&h, &token, "GET", "/repos/a").await;
    // The grant does not cover `/user`, so the child does not get it.
    let r = rehearse(&h, &id, crm(&json!({"paths": ["/repos/*", "/user"]}))).await;
    assert_eq!(r["integrations"][0]["paths"], json!(["/repos/*"]));
    assert_eq!(r["allowed"], 1);
}

#[tokio::test]
async fn a_rehearsal_counts_the_calls_that_would_wait_for_a_person() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let goal = [("san-mateo-goal", "g"), ("san-mateo-intent", "i")];
    send_with(&h, &token, "POST", "/a", &goal).await;
    send_with(&h, &token, "GET", "/a", &goal).await;
    send(&h, &token, "POST", "/a").await;
    let r = rehearse(&h, &id, json!({"approval": "writes"})).await;
    assert_eq!((&r["held"], &r["allowed"]), (&json!(2), &json!(1)));
    let r = rehearse(&h, &id, json!({"approval": "all", "require_purpose": true})).await;
    assert_eq!((&r["held"], &r["allowed"]), (&json!(2), &json!(0)));
    assert_eq!(r["refused"], json!({"no_purpose": 1}));
}

#[tokio::test]
async fn a_rehearsal_replays_the_call_limit_from_the_oldest_call() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    for path in ["/1", "/2", "/3"] {
        send(&h, &token, "GET", path).await;
        h.clock.advance(chrono::Duration::seconds(1));
    }
    let r = rehearse(&h, &id, json!({"max_uses": 2})).await;
    assert_eq!(r["allowed"], 2);
    assert_eq!(r["refused"], json!({"exhausted": 1}));
    assert_eq!(r["refused_calls"][0]["path"], "/3");
}

/// The oracle of the rehearsal: the same calls at the same times through the
/// real child grant get the verdicts that the rehearsal gives.
#[tokio::test]
async fn the_real_child_does_what_the_rehearsal_says() {
    let calls = [
        (0, "GET", "/repos/a", true),
        (10, "GET", "/repos/b", false),
        (10, "POST", "/repos/a", true),
        (5, "GET", "/repos/c", true),
        (30, "GET", "/user", true),
        (20, "GET", "/repos/a", true),
        (1, "DELETE", "/repos/a", true),
        (40, "GET", "/repos/d", true),
        (2, "GET", "/repos/e", true),
        (1, "GET", "/repos/f", true),
        (90, "GET", "/repos/g", true),
        (1, "GET", "/repos/h", true),
    ];
    let rate = |calls: u64| json!({"calls": calls, "window_ms": 60_000});
    let specs = [
        json!({}),
        crm(&json!({"rate": rate(2)})),
        crm(&json!({"rate": rate(3), "paths": ["/repos/*"]})),
        crm(&json!({"methods": ["GET"], "rate": rate(1)})),
        json!({"integrations": [{"key": "crm", "write": false}], "max_uses": 4}),
        json!({"require_purpose": true, "max_uses": 5}),
        json!({"max_uses": 0}),
    ];
    for spec in specs {
        let h = ready_crm().await;
        let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
        let run = async |token: &str| {
            let mut refused = std::collections::BTreeMap::<String, u64>::new();
            for (wait, method, path, purpose) in calls {
                h.clock.advance(chrono::Duration::seconds(wait));
                let headers = [("san-mateo-goal", "g"), ("san-mateo-intent", "i")];
                let headers = if purpose { &headers[..] } else { &[] };
                if let Some(code) = send_with(&h, token, method, path, headers).await {
                    let reason = code.strip_prefix("grant_").unwrap_or(&code).to_owned();
                    *refused.entry(reason).or_default() += 1;
                }
            }
            refused
        };
        assert!(run(&token).await.is_empty());
        let says = rehearse(&h, &id, spec.clone()).await;
        let child = narrow(&h, &token, spec.clone()).await;
        let does = run(&child).await;
        assert_eq!(says["refused"], json!(does), "{spec}");
        let refused: u64 = does.values().sum();
        assert_eq!(says["allowed"], json!(12 - refused), "{spec}");
    }
}

#[tokio::test]
async fn a_rehearsal_takes_tools_and_authorization_details() {
    let h = ready_crm().await;
    let tools = json!([{"key": "crm", "write": true, "tools": ["a", "b"]}]);
    let (id, _) = new_grant(&h, tools).await;
    for tool in ["a", "b"] {
        log(&h, &id, "TOOL", tool).await;
    }
    let detail = json!({
        "type": "san_mateo_integration",
        "identifier": "crm",
        "privileges": ["read", "write"],
        "tools": ["a"],
    });
    let r = rehearse(&h, &id, json!({"authorization_details": [detail]})).await;
    assert_eq!(r["refused"], json!({"tool": 1}));
    assert_eq!(r["refused_calls"][0]["method"], "TOOL");
    assert_eq!(r["refused_calls"][0]["path"], "b");
}

/// Adds an allowed entry to the call log of the grant `id`.
async fn log(h: &Harness, id: &str, method: &str, path: &str) {
    h.store
        .insert_grant_call(GrantCallRow {
            id: uuid::Uuid::new_v4(),
            environment: "dev".to_owned(),
            grant_id: uuid::Uuid::parse_str(id).unwrap(),
            integration: "crm".to_owned(),
            connection_id: None,
            method: method.to_owned(),
            path: path.to_owned(),
            status: Some(200),
            verdict: 0,
            at: now(h),
            goal: None,
            intent: None,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_long_log_and_a_long_reply_say_that_they_are_cut() {
    let h = ready_crm().await;
    let (id, _) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    for n in 0..=1000 {
        log(&h, &id, "GET", &format!("/p/{n}")).await;
    }
    let r = rehearse(&h, &id, crm(&json!({"paths": ["/q"]}))).await;
    assert_eq!(
        (&r["calls_read"], &r["complete"]),
        (&json!(1000), &json!(false))
    );
    assert_eq!(r["refused"], json!({"path": 1000}));
    assert_eq!(r["refused_groups"], 1000);
    assert_eq!(r["refused_calls"].as_array().unwrap().len(), 50);
}

#[tokio::test]
async fn a_bad_rehearsal_gives_the_error_of_a_narrowing() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let uri = format!("/grants/{id}/rehearse");
    for bad in [
        json!({"integrations": []}),
        json!({"integrations": [{"key": "zen", "write": true}]}),
        crm(&json!({"paths": ["no-slash"]})),
        json!({"expires_in_ms": 1}),
    ] {
        let (status, r) = call(&h, "POST", &uri, AUTH, &[], Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {r}");
    }
    let none = "/grants/00000000-0000-0000-0000-000000000001/rehearse";
    let (status, r) = call(&h, "POST", none, AUTH, &[], Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    assert_eq!(r["error"]["code"], "unknown_grant");
    // The holder of the grant does not reach the route.
    let holder = format!("Bearer {token}");
    let (status, _) = call(&h, "POST", &uri, &holder, &[], Some(json!({}))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
