//! A path parameter cannot hide a dot segment or an empty segment from the
//! path rules of a grant.
//!
//! A servlet server cuts the path parameters (`;name=value`) from each
//! segment, and only then resolves the dot segments and joins the slashes.
//! Apache Tomcat 10.1.63 serves `/v3/notes/..;/..;/admin` as `/admin`, and
//! `/v3/notes/;/admin` as `/v3/notes/admin`. A URL parser does not change
//! these paths, so a path rule saw `..;` as the name of one segment.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::caller::{GrantCaller, ProviderCaller as _};
use san_mateo::transport::HttpResponse;
use san_mateo::{ProxyRequest, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const OWNER: &str = "Bearer sk_test_dev_0123456789";
const HOST: &str = "https://api.crm.example.com";

/// Paths that leave `/v3/notes/` at a servlet server.
const ESCAPES: [&str; 5] = [
    "/v3/notes/..;/admin/keys",
    "/v3/notes/..;/..;/admin/keys",
    "/v3/notes/..;a=1/admin/keys",
    "/v3/notes/.;/..;/admin/keys",
    "/v3/notes/7/..;",
];

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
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

/// A crm connection of `user-1` and a grant on it. The provider answers
/// each of `paths`. Returns the grant token.
async fn grant(h: &Harness, integration: Value, approval: &str, paths: &[&str]) -> String {
    connect_crm(h, "at-1", None, None).await;
    for path in paths {
        for method in ["GET", "POST"] {
            let reply = HttpResponse::json(200, &json!({"id": 7}));
            h.http.reply(method, &format!("{HOST}{path}"), reply);
        }
    }
    let (status, r) = call(
        h,
        "POST",
        "/grants",
        OWNER,
        Some(json!({
            "display_name": "agent",
            "end_user_id": "user-1",
            "integrations": [integration],
            "expires_in_ms": 86_400_000,
            "approval": approval,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["token"].as_str().unwrap().to_owned()
}

/// The URLs that reached the provider API.
fn sent(h: &Harness) -> Vec<String> {
    h.http
        .requests()
        .iter()
        .map(|r| r.url.clone())
        .filter(|url| url.starts_with(&format!("{HOST}/")))
        .collect()
}

fn notes_only() -> Value {
    json!({"key": "crm", "write": false, "paths": ["/v3/notes/**"]})
}

#[tokio::test]
async fn a_dot_segment_with_a_path_parameter_does_not_leave_the_path_list() {
    let h = ready().await;
    let token = grant(&h, notes_only(), "none", &ESCAPES).await;
    let auth = format!("Bearer {token}");
    // The control: the grant refuses the plain path.
    let (status, r) = call(&h, "GET", "/grant/proxy/crm/admin/keys", &auth, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{r}");
    assert_eq!(r["error"]["code"], "grant_path");

    for path in ESCAPES {
        call(&h, "GET", &format!("/grant/proxy/crm{path}"), &auth, None).await;
    }
    assert_eq!(sent(&h), Vec::<String>::new(), "these went to the provider");

    // The preflight gives the same answer as the call.
    for path in ESCAPES {
        let body = json!({"integration": "crm", "method": "GET", "path": path});
        let (_, r) = call(&h, "POST", "/grant/check", &auth, Some(body)).await;
        assert_eq!(r["data"]["allowed"], false, "{path}: {r}");
    }
}

#[tokio::test]
async fn an_empty_segment_with_a_path_parameter_does_not_match_a_wildcard() {
    let h = ready().await;
    // At a servlet server, each of these is `/v3/notes/export`.
    let paths = ["/v3/notes/;/export", "/v3/notes/;a=1/export"];
    let rule = json!({"key": "crm", "write": false, "paths": ["/v3/notes/*/export"]});
    let token = grant(&h, rule, "none", &paths).await;
    let auth = format!("Bearer {token}");
    let (status, _) = call(&h, "GET", "/grant/proxy/crm/v3/notes/export", &auth, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for path in paths {
        call(&h, "GET", &format!("/grant/proxy/crm{path}"), &auth, None).await;
    }
    assert_eq!(sent(&h), Vec::<String>::new(), "these went to the provider");
}

#[tokio::test]
async fn the_mcp_tool_and_the_caller_refuse_the_path_too() {
    let h = ready().await;
    let token = grant(&h, notes_only(), "none", &ESCAPES).await;
    let auth = format!("Bearer {token}");
    let caller = GrantCaller::new(h.san.clone(), Secret::new(token));
    for path in ESCAPES {
        let params = json!({
            "name": "proxy",
            "arguments": {"integration": "crm", "endpoint": path, "goal": "g", "intent": "i"},
        });
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params});
        call(&h, "POST", "/grant/mcp", &auth, Some(body)).await;
        let _ = caller.call("crm", ProxyRequest::new("GET", path)).await;
    }
    assert_eq!(sent(&h), Vec::<String>::new(), "these went to the provider");
}

#[tokio::test]
async fn a_person_is_not_asked_to_approve_a_path_that_the_provider_changes() {
    let h = ready().await;
    // No path list: the person is the control, and sees the path.
    let paths = ["/v3/notes/..;/admin", "/v3/notes/%2e%2e;/admin"];
    let token = grant(&h, json!({"key": "crm", "write": true}), "writes", &paths).await;
    let auth = format!("Bearer {token}");
    for path in paths {
        let uri = format!("/grant/proxy/crm{path}");
        let (status, r) = call(&h, "POST", &uri, &auth, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {r}");
        assert_eq!(r["error"]["code"], "grant_path", "{path}");
    }
    let (_, asked) = call(&h, "GET", "/grant-approvals", OWNER, None).await;
    assert_eq!(asked["data"], json!([]));
}

#[tokio::test]
async fn a_path_parameter_on_a_named_segment_still_goes_out() {
    let h = ready().await;
    let paths = ["/v3/notes/7;v=1", "/v3/notes/a..;v=1/x", "/v3/notes/7"];
    let token = grant(&h, notes_only(), "none", &paths).await;
    let auth = format!("Bearer {token}");
    for path in paths {
        let uri = format!("/grant/proxy/crm{path}");
        let (status, r) = call(&h, "GET", &uri, &auth, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {r}");
    }
    assert_eq!(sent(&h), paths.map(|p| format!("{HOST}{p}")));
}
