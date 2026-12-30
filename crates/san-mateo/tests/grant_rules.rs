//! The finer rules of a grant (ADR 0047): methods, path patterns, tools and
//! rate windows, through the REST routes. Each rule only takes calls away,
//! a child grant keeps no more than its parent, and the fit suggests the
//! methods and the tools that past calls used.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::functions::{ActionContext, ActionFunction, ActionSpec, Registry};
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const CONTACTS: &str = "https://api.crm.example.com/v3/contacts";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// A tool that gives back its input.
struct Echo;

#[async_trait]
impl ActionFunction for Echo {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: "echo".into(),
            integration: "crm".into(),
        }
    }

    async fn run(&self, _ctx: &ActionContext, input: Value) -> san_mateo::Result<Value> {
        Ok(json!({ "echo": input }))
    }
}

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

async fn new_grant(h: &Harness, integrations: Value) -> (String, String, Value) {
    let (status, r) = call(
        h,
        "POST",
        "/grants",
        &[AUTH],
        Some(json!({
            "display_name": "agent-1",
            "end_user_id": "user-1",
            "integrations": integrations,
            "expires_in_ms": DAY_MS,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
        r["data"].clone(),
    )
}

async fn proxy(h: &Harness, token: &str, method: &str, path: &str) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        method,
        &format!("/grant/proxy/crm{path}"),
        &[("authorization", auth.as_str())],
        None,
    )
    .await
}

async fn tool(h: &Harness, token: &str, name: &str, input: Value) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        "POST",
        &format!("/grant/tools/crm/{name}"),
        &[("authorization", auth.as_str())],
        Some(json!({ "input": input })),
    )
    .await
}

async fn check(h: &Harness, token: &str, body: Value) -> Value {
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        h,
        "POST",
        "/grant/check",
        &[("authorization", auth.as_str())],
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"].clone()
}

async fn verdicts(h: &Harness, id: &str) -> Vec<String> {
    let (_, r) = call(h, "GET", &format!("/grants/{id}/calls"), &[AUTH], None).await;
    let mut v: Vec<String> = r["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["verdict"].as_str().unwrap().to_owned())
        .collect();
    v.reverse();
    v
}

fn stub(h: &Harness) {
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    h.http
        .reply("GET", CONTACTS, HttpResponse::json(200, &json!([])));
}

#[tokio::test]
async fn methods_and_paths_take_calls_away() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    stub(&h);
    let (id, token, data) = new_grant(
        &h,
        json!([{"key": "crm", "write": true, "methods": ["post", "GET"], "paths": ["/v3/notes/**"]}]),
    )
    .await;
    // The rules are stored in their plain form.
    assert_eq!(data["integrations"][0]["methods"], json!(["GET", "POST"]));
    assert_eq!(
        data["authorization_details"][0],
        json!({
            "type": "san_mateo_integration",
            "identifier": "crm",
            "privileges": ["read", "write"],
            "actions": ["GET", "POST"],
            "paths": ["/v3/notes/**"],
        })
    );

    assert_eq!(
        proxy(&h, &token, "GET", "/v3/notes").await.0,
        StatusCode::OK
    );
    assert_eq!(
        proxy(&h, &token, "POST", "/v3/notes").await.0,
        StatusCode::CREATED
    );
    let (status, r) = proxy(&h, &token, "DELETE", "/v3/notes").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_method", "{r}");
    let (status, r) = proxy(&h, &token, "GET", "/v3/contacts").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_path", "{r}");
    // A path that a URL parser can turn into another path is refused.
    for sneaky in ["/v3/notes/%2e%2e/contacts", "/v3/notes/..%2Fcontacts"] {
        let (status, r) = proxy(&h, &token, "GET", sneaky).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{sneaky}");
        assert_eq!(r["error"]["code"], "grant_path", "{sneaky}");
    }
    assert!(h.http.requests_to(CONTACTS).is_empty(), "nothing went out");
    assert_eq!(
        verdicts(&h, &id).await,
        ["allow", "allow", "method", "path", "path", "path"]
    );

    // The preflight sees the same rules when it gets a path.
    let c = check(
        &h,
        &token,
        json!({"integration": "crm", "path": "/v3/contacts"}),
    )
    .await;
    assert_eq!(c["refusal"], "grant_path");
    let c = check(&h, &token, json!({"integration": "crm", "method": "PUT"})).await;
    assert_eq!(c["refusal"], "grant_method");
    let c = check(
        &h,
        &token,
        json!({"integration": "crm", "path": "/v3/notes/7"}),
    )
    .await;
    assert_eq!(c["allowed"], true);
    assert_eq!(c["window_calls_left"], Value::Null);
}

#[tokio::test]
async fn a_rate_window_holds_its_calls_and_then_opens_again() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    stub(&h);
    let (id, token, _) = new_grant(
        &h,
        json!([{"key": "crm", "write": false, "rate": {"calls": 2, "window_ms": 60_000}}]),
    )
    .await;
    let c = check(&h, &token, json!({"integration": "crm"})).await;
    assert_eq!(c["window_calls_left"], 2);
    assert_eq!(
        proxy(&h, &token, "GET", "/v3/notes").await.0,
        StatusCode::OK
    );
    h.clock.advance(chrono::Duration::seconds(30));
    assert_eq!(
        proxy(&h, &token, "GET", "/v3/notes").await.0,
        StatusCode::OK
    );
    let c = check(&h, &token, json!({"integration": "crm"})).await;
    assert_eq!(
        (c["allowed"].clone(), c["window_calls_left"].clone()),
        (json!(false), json!(0))
    );
    assert_eq!(c["refusal"], "grant_rate_limited");
    let (status, r) = proxy(&h, &token, "GET", "/v3/notes").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r["error"]["code"], "grant_rate_limited");

    // The window started at the first call. 60 s after it, a new one starts.
    h.clock.advance(chrono::Duration::seconds(30));
    assert_eq!(
        proxy(&h, &token, "GET", "/v3/notes").await.0,
        StatusCode::OK
    );
    let (_, g) = call(&h, "GET", &format!("/grants/{id}"), &[AUTH], None).await;
    assert_eq!(g["data"]["uses"], 3, "a refused call is not charged");
    assert_eq!(
        verdicts(&h, &id).await,
        ["allow", "allow", "rate_limited", "allow"]
    );
}

#[tokio::test]
async fn a_child_keeps_no_more_than_its_parent() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    stub(&h);
    let (_, token, _) = new_grant(
        &h,
        json!([{
            "key": "crm",
            "write": true,
            "methods": ["GET", "POST"],
            "paths": ["/v3/notes/**"],
            "rate": {"calls": 2, "window_ms": 60_000},
        }]),
    )
    .await;
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        &h,
        "POST",
        "/grants/narrow",
        &[("authorization", auth.as_str())],
        Some(json!({"integrations": [{
            "key": "crm",
            "write": true,
            "methods": ["POST", "DELETE"],
            "paths": ["/v3/notes", "/v3/contacts"],
            "rate": {"calls": 10, "window_ms": 1_000},
        }]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let child = &r["data"];
    assert_eq!(
        child["integrations"][0],
        json!({
            "key": "crm",
            "write": true,
            "methods": ["POST"],
            "paths": ["/v3/notes"],
            "rate": {"calls": 2, "window_ms": 60_000},
        })
    );
    let child_token = child["token"].as_str().unwrap();
    let (_, r) = proxy(&h, child_token, "GET", "/v3/notes").await;
    assert_eq!(r["error"]["code"], "grant_method");
    let (_, r) = proxy(&h, child_token, "POST", "/v3/contacts").await;
    assert_eq!(r["error"]["code"], "grant_path");
    // The window of the parent binds the child: the parent spends one call,
    // the child one, and then neither has a call left in the window.
    assert_eq!(
        proxy(&h, &token, "GET", "/v3/notes").await.0,
        StatusCode::OK
    );
    assert_eq!(
        proxy(&h, child_token, "POST", "/v3/notes").await.0,
        StatusCode::CREATED
    );
    let (status, r) = proxy(&h, child_token, "POST", "/v3/notes").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{r}");
    assert_eq!(r["error"]["code"], "grant_rate_limited");

    // A child of a grant with no tool list names no tool.
    let (_, r) = call(
        &h,
        "POST",
        "/grants/narrow",
        &[("authorization", auth.as_str())],
        Some(json!({"integrations": [{"key": "crm", "write": true, "tools": ["echo"]}]})),
    )
    .await;
    assert!(r["data"]["integrations"][0].get("tools").is_none(), "{r}");
}

/// A read child of a grant that can write names only the read methods. So
/// the rules of each reply are a valid request for the next grant.
#[tokio::test]
async fn a_read_child_drops_the_methods_that_write() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    stub(&h);
    let narrow = async |token: &str, body: Value| {
        let auth = format!("Bearer {token}");
        let headers = [("authorization", auth.as_str())];
        call(&h, "POST", "/grants/narrow", &headers, Some(body)).await
    };
    for (methods, read) in [
        (json!(["GET", "POST"]), json!(["GET"])),
        // No method is left. The child allows no proxy call.
        (json!(["POST"]), json!([])),
    ] {
        let (_, token, _) = new_grant(
            &h,
            json!([{"key": "crm", "write": true, "methods": methods}]),
        )
        .await;
        let (status, r) = narrow(
            &token,
            json!({"integrations": [{"key": "crm", "write": false}]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{r}");
        let child = &r["data"];
        assert_eq!(
            child["integrations"][0],
            json!({"key": "crm", "write": false, "methods": read})
        );
        let child_token = child["token"].as_str().unwrap();
        let (status, _) = proxy(&h, child_token, "POST", "/v3/notes").await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        for rules in ["authorization_details", "integrations"] {
            let (status, r) = narrow(child_token, json!({ rules: child[rules] })).await;
            assert_eq!(status, StatusCode::OK, "{rules}: {r}");
            assert_eq!(r["data"][rules], child[rules]);
        }
    }
}

#[tokio::test]
async fn a_tool_call_needs_a_named_tool_and_write_access() {
    let h = ready_with(Registry::new().action(Echo)).await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token, _) = new_grant(
        &h,
        json!([{"key": "crm", "write": true, "tools": ["echo"], "methods": ["GET"]}]),
    )
    .await;
    let (status, r) = tool(&h, &token, "echo", json!({"text": "hi"})).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r, json!({"echo": {"text": "hi"}}));
    let (status, r) = tool(&h, &token, "delete-all", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_tool");
    let c = check(&h, &token, json!({"integration": "crm", "tool": "echo"})).await;
    assert_eq!(c["allowed"], true);
    let c = check(&h, &token, json!({"integration": "crm", "tool": "nope"})).await;
    assert_eq!(c["refusal"], "grant_tool");
    let (_, calls) = call(&h, "GET", &format!("/grants/{id}/calls"), &[AUTH], None).await;
    let last = &calls["data"][1];
    assert_eq!(
        (last["method"].clone(), last["path"].clone()),
        (json!("TOOL"), json!("echo"))
    );
    assert_eq!(last["status"], 200);

    // A read grant calls no tool, even one that it names.
    let (_, read_token, _) = new_grant(
        &h,
        json!([{"key": "crm", "write": false, "tools": ["echo"]}]),
    )
    .await;
    let (status, r) = tool(&h, &read_token, "echo", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_read_only");
    // A grant with no tool list calls no tool.
    let (_, plain, _) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    assert_eq!(
        tool(&h, &plain, "echo", json!({})).await.1["error"]["code"],
        "grant_tool"
    );

    // The fit keeps the tool and drops the methods that no call used.
    let (_, fit) = call(&h, "GET", &format!("/grants/{id}/fit"), &[AUTH], None).await;
    let f = &fit["data"]["integrations"][0];
    assert_eq!(f["fit_tools"], json!(["echo"]));
    assert_eq!(f["fit_methods"], json!([]));
    assert_eq!(fit["data"]["change"], "narrow");
}

/// An agent can try keys and tool names with U+0000. The owner sees each
/// refused call in the log (issue 241).
#[tokio::test]
async fn a_refused_call_with_an_encoded_nul_is_in_the_log() {
    let h = ready_with(Registry::new().action(Echo)).await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token, _) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let (status, r) = tool(&h, &token, "zz%00", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_tool");
    let auth = format!("Bearer {token}");
    let headers = [("authorization", auth.as_str())];
    let (status, r) = call(&h, "GET", "/grant/proxy/zz%00/a", &headers, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(r["error"]["code"], "unknown_provider_config");

    let (_, calls) = call(&h, "GET", &format!("/grants/{id}/calls"), &[AUTH], None).await;
    let calls = calls["data"].as_array().unwrap();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let logged = |integration: &str, path: &str| {
        calls
            .iter()
            .any(|c| c["integration"] == integration && c["path"] == path)
    };
    assert!(logged("crm", "zz\u{fffd}"), "{calls:?}");
    assert!(logged("zz\u{fffd}", "/a"), "{calls:?}");
}

#[tokio::test]
async fn the_fit_keeps_the_methods_of_past_calls() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    stub(&h);
    let (id, token, _) = new_grant(
        &h,
        json!([{"key": "crm", "write": true, "methods": ["GET", "POST", "DELETE"]}]),
    )
    .await;
    assert_eq!(
        proxy(&h, &token, "GET", "/v3/notes").await.0,
        StatusCode::OK
    );
    assert_eq!(
        proxy(&h, &token, "POST", "/v3/notes").await.0,
        StatusCode::CREATED
    );
    let (_, fit) = call(&h, "GET", &format!("/grants/{id}/fit"), &[AUTH], None).await;
    let f = &fit["data"]["integrations"][0];
    assert_eq!(f["fit_methods"], json!(["GET", "POST"]));
    assert_eq!(fit["data"]["change"], "narrow");
    assert_eq!(
        fit["data"]["narrow"]["integrations"][0],
        json!({"key": "crm", "write": true, "methods": ["GET", "POST"]})
    );
}

#[tokio::test]
async fn authorization_details_make_a_grant() {
    let h = ready().await;
    let details = json!([{
        "type": "san_mateo_integration",
        "identifier": "crm",
        "privileges": ["read"],
        "actions": ["GET"],
        "paths": ["/v3/notes/*"],
        "rate": {"calls": 5, "window_ms": 1_000},
    }]);
    let body = |extra: Value| {
        let mut b = json!({
            "display_name": "agent-1",
            "end_user_id": "user-1",
            "expires_in_ms": DAY_MS,
        });
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let (status, r) = call(
        &h,
        "POST",
        "/grants",
        &[AUTH],
        Some(body(json!({"authorization_details": details}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["authorization_details"], details);
    assert_eq!(
        r["data"]["integrations"][0],
        json!({
            "key": "crm",
            "write": false,
            "methods": ["GET"],
            "paths": ["/v3/notes/*"],
            "rate": {"calls": 5, "window_ms": 1_000},
        })
    );
    for bad in [
        json!({}),
        json!({"authorization_details": details, "integrations": [{"key": "crm", "write": false}]}),
        json!({"authorization_details": [{"type": "payment_initiation", "identifier": "crm"}]}),
        json!({"authorization_details": [{"type": "san_mateo_integration", "identifier": "crm", "privileges": ["admin"]}]}),
        json!({"integrations": [{"key": "crm", "write": true, "method": ["GET"]}]}),
        json!({"integrations": [{"key": "crm", "write": false, "methods": ["DELETE"]}]}),
        json!({"integrations": [{"key": "crm", "write": true, "paths": ["/a/../b"]}]}),
        json!({"integrations": [{"key": "crm", "write": true, "rate": {"calls": 0, "window_ms": 1_000}}]}),
    ] {
        let (status, r) = call(&h, "POST", "/grants", &[AUTH], Some(body(bad.clone()))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {r}");
    }
}

/// The preflight gives the verdict of the proxy for a path with a query
/// string. The rules see the path only, and a query that asks for another
/// method is refused.
#[tokio::test]
async fn the_check_and_the_proxy_agree_on_a_path_with_a_query() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    stub(&h);
    let listed = json!([{"key": "crm", "write": true, "paths": ["/v3/notes", "/v3/*/7"]}]);
    let open = json!([{"key": "crm", "write": true}]);
    for query in [
        "",
        "?",
        "?state=open",
        "?x=/b",
        "?x=/../b",
        "?a=1?b=2",
        "?_method=GET",
    ] {
        h.http.reply(
            "GET",
            &format!("{NOTES}{query}"),
            HttpResponse::json(200, &json!([])),
        );
    }
    for (rules, path, refusal) in [
        (&listed, "/v3/notes", None),
        (&listed, "/v3/notes?", None),
        (&listed, "/v3/notes?state=open", None),
        (&listed, "/v3/notes?x=/b", None),
        (&listed, "/v3/notes?x=/../b", None),
        (&listed, "/v3/notes?a=1?b=2", None),
        (&listed, "/v3/notes?_method=GET", None),
        (&listed, "/v3/notes?_method=DELETE", Some("grant_method")),
        (&listed, "/v3/contacts?x=/v3/notes", Some("grant_path")),
        (&listed, "/v3/contacts?_method=DELETE", Some("grant_path")),
        (&listed, "/v3/deals/8?x=/7", Some("grant_path")),
        (&open, "/v3/notes?state=open", None),
        (&open, "/v3/notes?_method=DELETE", Some("grant_method")),
    ] {
        let (_, token, _) = new_grant(&h, rules.clone()).await;
        let c = check(&h, &token, json!({"integration": "crm", "path": path})).await;
        assert_eq!(c["refusal"], json!(refusal), "check {path}");
        assert_eq!(c["allowed"], refusal.is_none(), "check {path}");
        let (status, r) = proxy(&h, &token, "GET", path).await;
        match refusal {
            None => assert_eq!(status, StatusCode::OK, "proxy {path}: {r}"),
            Some(code) => assert_eq!(r["error"]["code"], code, "proxy {path}"),
        }
    }
}
