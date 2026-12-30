//! A method override cannot take a grant call past the method that the
//! grant checked.
//!
//! Some providers run a call as the method that a header or a query
//! parameter names, not as the method of the request:
//! `X-HTTP-Method-Override` (Google APIs), `X-HTTP-Method` (`OData`),
//! `_HttpMethod` (Salesforce) and `_method` (`WordPress`, also on a `GET`).
//! The grant rules, the approval request and the call log see the method of
//! the request. So a call where the two differ must not go upstream.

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
const HOST: &str = "https://api.crm.example.com/";
const NOTE: &str = "https://api.crm.example.com/v3/notes/7";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let req = req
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

/// A crm connection of `user-1` and a grant on it. Returns the grant id and
/// the token.
async fn grant(h: &Harness, integration: Value, approval: &str) -> (String, String) {
    connect_crm(h, "at-1", None, None).await;
    for method in ["GET", "POST"] {
        h.http
            .reply(method, NOTE, HttpResponse::json(200, &json!({"id": 7})));
    }
    let (status, r) = call(
        h,
        "POST",
        "/grants",
        &[("authorization", OWNER)],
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
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

/// The calls that reached the provider.
fn sent(h: &Harness) -> usize {
    h.http
        .requests()
        .iter()
        .filter(|r| r.url.starts_with(HOST))
        .count()
}

async fn proxy(
    h: &Harness,
    token: &str,
    method: &str,
    query: &str,
    header: Option<(&str, &str)>,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let mut headers = vec![("authorization", auth.as_str())];
    headers.extend(header);
    let uri = format!("/grant/proxy/crm/v3/notes/7{query}");
    call(h, method, &uri, &headers, None).await
}

#[tokio::test]
async fn a_post_only_grant_cannot_delete_with_an_override() {
    let h = ready().await;
    let (id, token) = grant(
        &h,
        json!({"key": "crm", "write": true, "methods": ["POST"]}),
        "none",
    )
    .await;
    // The control: the grant refuses the plain DELETE.
    let (status, r) = proxy(&h, &token, "DELETE", "", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{r}");
    assert_eq!(r["error"]["code"], "grant_method");

    let mut passed = Vec::new();
    for header in [
        "san-mateo-proxy-x-http-method-override",
        "nango-proxy-x-http-method-override",
        "san-mateo-proxy-x-http-method",
        "san-mateo-proxy-x-method-override",
        "san-mateo-proxy-x_http_method_override",
    ] {
        let (_, r) = proxy(&h, &token, "POST", "", Some((header, "DELETE"))).await;
        if r["error"]["code"] != "grant_method" {
            passed.push(header.to_owned());
        }
    }
    for query in [
        "?_method=DELETE",
        "?a=1&%5Fmethod=delete",
        "?_HttpMethod=DELETE",
        "?X-HTTP-Method-Override=DELETE",
        "?_method=POST&_method=DELETE",
    ] {
        let (_, r) = proxy(&h, &token, "POST", query, None).await;
        if r["error"]["code"] != "grant_method" {
            passed.push(query.to_owned());
        }
    }
    assert!(passed.is_empty(), "the proxy sent these: {passed:?}");
    assert_eq!(sent(&h), 0);

    let (_, log) = call(
        &h,
        "GET",
        &format!("/grants/{id}/calls"),
        &[("authorization", OWNER)],
        None,
    )
    .await;
    let log = log["data"].as_array().unwrap().clone();
    assert_eq!(log.len(), 11);
    assert!(log.iter().all(|c| c["verdict"] == "method"), "{log:?}");
}

#[tokio::test]
async fn a_read_grant_cannot_write_with_an_override() {
    let h = ready().await;
    let (_, token) = grant(&h, json!({"key": "crm", "write": false}), "none").await;
    let header = ("san-mateo-proxy-x-http-method-override", "DELETE");
    let (by_header, _) = proxy(&h, &token, "GET", "", Some(header)).await;
    let (by_query, _) = proxy(&h, &token, "GET", "?_method=DELETE", None).await;
    assert_eq!(
        (by_header, by_query, sent(&h)),
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN, 0)
    );
}

#[tokio::test]
async fn a_person_is_not_asked_to_approve_a_post_that_deletes() {
    let h = ready().await;
    let (_, token) = grant(&h, json!({"key": "crm", "write": true}), "writes").await;
    let header = ("san-mateo-proxy-x-http-method-override", "DELETE");
    let (status, r) = proxy(&h, &token, "POST", "", Some(header)).await;
    let (_, asked) = call(
        &h,
        "GET",
        "/grant-approvals",
        &[("authorization", OWNER)],
        None,
    )
    .await;
    // The request that the person sees has the method POST and no header.
    assert_eq!(asked["data"], json!([]));
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_method");
}

#[tokio::test]
async fn an_override_does_not_pass_through_the_mcp_tool_or_the_caller() {
    let h = ready().await;
    let (_, token) = grant(
        &h,
        json!({"key": "crm", "write": true, "methods": ["POST"]}),
        "none",
    )
    .await;
    let auth = format!("Bearer {token}");
    for extra in [
        json!({"headers": {"X-HTTP-Method-Override": "DELETE"}}),
        json!({"query": {"_method": "DELETE"}}),
    ] {
        let mut args = json!({"integration": "crm", "method": "POST", "endpoint": "/v3/notes/7"});
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        let (status, r) = call(
            &h,
            "POST",
            "/grant/mcp",
            &[("authorization", auth.as_str())],
            Some(json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "proxy", "arguments": args},
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{r}");
        assert_eq!(r["result"]["isError"], true, "{extra}");
    }
    let caller = GrantCaller::new(h.san.clone(), Secret::new(token));
    for request in [
        ProxyRequest::new("POST", "/v3/notes/7").header("X-HTTP-Method-Override", "DELETE"),
        ProxyRequest::new("POST", "/v3/notes/7").query("_method", "DELETE"),
        // The URL parser removes a tab, so the provider reads `_method`.
        ProxyRequest::new("POST", "/v3/notes/7?_me\tthod=DELETE"),
    ] {
        let endpoint = request.endpoint.clone();
        assert!(
            caller.call("crm", request).await.is_err(),
            "{endpoint:?} went out"
        );
    }
    assert_eq!(sent(&h), 0);
}

#[tokio::test]
async fn a_call_that_names_its_own_method_still_goes_out() {
    let h = ready().await;
    let (_, token) = grant(
        &h,
        json!({"key": "crm", "write": true, "methods": ["GET", "POST"]}),
        "none",
    )
    .await;
    let header = ("san-mateo-proxy-x-http-method-override", "post");
    let (status, r) = proxy(&h, &token, "POST", "", Some(header)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    for query in ["?_method=GET", "?method=DELETE", "?q=_method"] {
        let (status, r) = proxy(&h, &token, "GET", query, None).await;
        assert_eq!(status, StatusCode::OK, "{query}: {r}");
    }
    assert_eq!(sent(&h), 4);
}

#[tokio::test]
async fn a_copy_source_does_not_pass_a_path_rule() {
    let h = ready().await;
    let (_, token) = grant(
        &h,
        json!({"key": "crm", "write": true, "paths": ["/v3/notes/*"]}),
        "none",
    )
    .await;
    // The control: the rules allow the call with no such header.
    let (status, r) = proxy(&h, &token, "POST", "", None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let before = sent(&h);
    for name in [
        "san-mateo-proxy-x-amz-copy-source",
        "san-mateo-proxy-x-goog-copy-source",
        "nango-proxy-x-ms-copy-source",
        "san-mateo-proxy-x-ms-rename-source",
    ] {
        let (status, r) = proxy(&h, &token, "POST", "", Some((name, "/private/1"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {r}");
        assert_eq!(r["error"]["code"], "grant_path", "{name}");
    }
    assert_eq!(sent(&h), before);
}
