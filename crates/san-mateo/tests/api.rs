//! The REST API over HTTP (AC1, AC3, AC4, AC8, AC10, AC14, AC15, AC17, AC23).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ActionContext, ActionFunction, ActionSpec, Registry, Result, SyncContext, SyncFunction,
    SyncSpec,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Reply {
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
    let headers = res.headers().clone();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");

#[tokio::test]
async fn health_needs_no_auth_and_other_routes_do() {
    let h = harness();
    let r = call(&h, "GET", "/health", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["status"], "ok");
    for (m, p) in [
        ("GET", "/providers"),
        ("GET", "/integrations"),
        ("GET", "/connections"),
        ("GET", "/proxy/x"),
        ("POST", "/connect/sessions"),
        ("GET", "/records?model=M"),
    ] {
        let r = call(&h, m, p, &[], None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p}");
        assert_eq!(r.json()["error"]["code"], "unauthorized");
        let r = call(&h, m, p, &[("authorization", "Bearer wrong")], None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p}");
    }
}

#[tokio::test]
async fn providers() {
    let h = harness();
    let r = call(&h, "GET", "/providers", &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let list = r.json()["data"].as_array().unwrap().clone();
    assert_eq!(list.len(), 7);
    let crm = list.iter().find(|p| p["name"] == "crm").unwrap();
    assert_eq!(crm["auth_mode"], "OAUTH2");
    assert_eq!(crm["display_name"], "Test CRM");
    let r = call(&h, "GET", "/providers/crm", &[AUTH], None).await;
    assert_eq!(
        r.json()["data"]["proxy"]["base_url"],
        "https://api.crm.example.com"
    );
    let r = call(&h, "GET", "/providers/nope", &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["error"]["code"], "unknown_provider");
}

#[tokio::test]
async fn integrations_over_http() {
    let h = harness();
    let body = json!({"unique_key": "gh", "provider": "crm", "display_name": "CRM", "credentials": {"type": "OAUTH2", "client_id": "cid", "client_secret": "csecret", "scopes": "read,write"}});
    let r = call(&h, "POST", "/integrations", &[AUTH], Some(body.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let d = r.json()["data"].clone();
    assert_eq!(d["unique_key"], "gh");
    assert_eq!(d["provider"], "crm");
    assert_eq!(d["display_name"], "CRM");
    assert!(d["created_at"].is_string());
    assert!(!r.text().contains("csecret"));
    assert_eq!(
        call(&h, "POST", "/integrations", &[AUTH], Some(body))
            .await
            .status,
        StatusCode::CONFLICT
    );

    let r = call(
        &h,
        "GET",
        "/integrations/gh?include=credentials",
        &[AUTH],
        None,
    )
    .await;
    let d = r.json()["data"].clone();
    assert_eq!(d["credentials"]["client_id"], "cid");
    assert_eq!(d["credentials"]["scopes"], "read,write");
    assert!(d["credentials"].get("client_secret").is_none());
    let r = call(&h, "PATCH", "/integrations/gh", &[AUTH], Some(json!({"display_name": "New", "credentials": {"type": "OAUTH2", "client_id": "cid2", "client_secret": "s2", "scopes": "a"}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["data"]["display_name"], "New");
    let r = call(&h, "GET", "/integrations", &[AUTH], None).await;
    assert_eq!(r.json()["data"].as_array().unwrap().len(), 1);
    let r = call(&h, "DELETE", "/integrations/gh", &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["success"], true);
    assert_eq!(
        call(&h, "GET", "/integrations/gh", &[AUTH], None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let r = call(
        &h,
        "POST",
        "/integrations",
        &[AUTH],
        Some(json!({"unique_key": 5})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"]["code"], "invalid_body");

    // The Nango `APP` credential form.
    let r = call(&h, "POST", "/integrations", &[AUTH], Some(json!({"unique_key": "app", "provider": "crm", "custom": {"x": "1"}, "credentials": {"type": "APP", "app_id": "42", "private_key": "pem", "app_link": "https://github.com/apps/a"}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let i = h.san.get_integration("dev", "app").await.unwrap();
    assert_eq!(i.client_id.as_deref(), Some("42"));
    assert_eq!(i.custom["app_link"], "https://github.com/apps/a");
    assert_eq!(i.custom["x"], "1");
    let r = call(
        &h,
        "PATCH",
        "/integrations/app",
        &[AUTH],
        Some(json!({"credentials": {"type": "APP", "app_link": "https://github.com/apps/b"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let i = h.san.get_integration("dev", "app").await.unwrap();
    assert_eq!(i.custom["app_link"], "https://github.com/apps/b");
    assert_eq!(i.custom["x"], "1");
    let r = call(
        &h,
        "PATCH",
        "/integrations/app",
        &[AUTH],
        Some(json!({"custom": {}, "credentials": {"app_link": "https://github.com/apps/c"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let i = h.san.get_integration("dev", "app").await.unwrap();
    assert_eq!(i.custom.len(), 1);
}

async fn session_token(h: &Harness, body: Value) -> String {
    let r = call(h, "POST", "/connect/sessions", &[AUTH], Some(body)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let d = r.json()["data"].clone();
    assert!(
        d["connect_link"]
            .as_str()
            .unwrap()
            .starts_with("https://sm.example.com/connect?session_token=smcs_")
    );
    assert!(d["expires_at"].is_string());
    d["token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn connect_sessions_over_http() {
    let h = ready().await;
    let token = session_token(
        &h,
        json!({
            "end_user": {"id": "u1", "email": "u1@example.com", "display_name": "U One", "tags": {"a": "b"}},
            "organization": {"id": "o1", "display_name": "Org"},
            "allowed_integrations": ["crm", "keyed"],
            "integrations_config_defaults": {"crm": {"user_scopes": "read", "authorization_params": {"prompt": "none"}, "connection_config": {"x": "y"}}},
            "tags": {"plan": "pro"}
        }),
    )
    .await;
    let bearer = format!("Bearer {token}");
    let r = call(
        &h,
        "GET",
        "/connect/session",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let d = r.json()["data"].clone();
    assert_eq!(d["allowed_integrations"], json!(["crm", "keyed"]));
    assert_eq!(d["endUser"]["id"], "u1");
    assert_eq!(d["endUser"]["organization"]["id"], "o1");
    assert_eq!(
        d["integrations_config_defaults"]["crm"]["user_scopes"],
        "read"
    );
    assert_eq!(d["isReconnecting"], false);
    // The secret key is not a session token.
    assert_eq!(
        call(&h, "GET", "/connect/session", &[AUTH], None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &h,
            "DELETE",
            "/connect/session",
            &[("authorization", &bearer)],
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let r = call(
        &h,
        "GET",
        "/connect/session",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"]["code"], "invalid_connect_session");
}

#[tokio::test]
async fn oauth_over_http() {
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}})).await;
    let r = call(&h, "GET", &format!("/oauth/connect/crm?connect_session_token={token}&user_scope=read&authorization_params[prompt]=login"), &[], None).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text());
    let location = r.header("location").unwrap().to_owned();
    let q = query_of(&location);
    // The flow cookie binds the flow to this browser.
    let set_cookie = r.header("set-cookie").unwrap().to_owned();
    assert!(
        set_cookie.contains("HttpOnly")
            && set_cookie.contains("SameSite=Lax")
            && set_cookie.contains("Secure")
            && set_cookie.contains("Path=/oauth/callback"),
        "{set_cookie}"
    );
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    // As in Nango: with a connect session, the end user cannot change scopes.
    assert_eq!(q["scope"], "read,write");
    assert!(!q.contains_key("user_scope"));
    assert_eq!(q["prompt"], "login");
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply("at-1", Some("rt-1"), Some(3_600)),
    );
    let r = call(
        &h,
        "GET",
        &format!("/oauth/callback?code=c1&state={}", q["state"]),
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.header("content-type").unwrap().starts_with("text/html"));
    let html = r.text();
    assert!(
        html.contains("postMessage") && html.contains("connectionId"),
        "{html}"
    );
    assert!(r.header("content-security-policy").is_some());
    let r = call(
        &h,
        "GET",
        &format!("/oauth/callback?code=c1&state={}", q["state"]),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.text().contains("invalid_oauth_state"));
    let r = call(
        &h,
        "GET",
        "/oauth/connect/crm?connect_session_token=smcs_bad",
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Connection config from `params[...]`.
    let r = call(
        &h,
        "GET",
        &format!("/oauth/connect/zen?connect_session_token={token}&params[subdomain]=acme"),
        &[],
        None,
    )
    .await;
    assert!(
        r.header("location")
            .unwrap()
            .starts_with("https://acme.zen.example.com/")
    );
}

#[tokio::test]
async fn other_auth_modes_over_http() {
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}})).await;
    h.http.reply(
        "GET",
        "https://api.keyed.example.com/v1/me",
        HttpResponse::new(200, "{}"),
    );
    let r = call(
        &h,
        "POST",
        &format!("/api-auth/api-key/keyed?connect_session_token={token}"),
        &[],
        Some(json!({"apiKey": "k1"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["providerConfigKey"], "keyed");
    assert!(r.json()["connectionId"].is_string());
    let bearer = format!("Bearer {token}");
    let r = call(
        &h,
        "POST",
        "/api-auth/basic/basic",
        &[("authorization", &bearer)],
        Some(json!({"username": "u", "password": "p"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.http.reply(
        "POST",
        "https://auth.machine.example.com/token",
        HttpResponse::json(200, &json!({"access_token": "cc", "expires_in": 60})),
    );
    let r = call(
        &h,
        "POST",
        &format!("/oauth2/auth/machine?connect_session_token={token}"),
        &[],
        Some(json!({"client_id": "i", "client_secret": "s"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(
        &h,
        "POST",
        &format!("/auth/unauthenticated/open?connect_session_token={token}"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.http.reply(
        "POST",
        "https://auth.twostep.example.com/token",
        HttpResponse::json(200, &json!({"token": "t2", "expires_in": 60})),
    );
    let r = call(
        &h,
        "POST",
        &format!("/auth/two-step/twostep?connect_session_token={token}"),
        &[],
        Some(json!({"username": "u", "password": "p", "connection_config": {}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let sent = &h.http.requests_to("https://auth.twostep.example.com/token")[0];
    assert_eq!(sent.body, b"{}");
    // The fields can also come in a `credentials` object.
    let r = call(
        &h,
        "POST",
        &format!("/auth/two-step/twostep?connect_session_token={token}"),
        &[],
        Some(json!({"credentials": {"username": "u", "password": "p"}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(
        &h,
        "POST",
        &format!("/auth/two-step/twostep?connect_session_token={token}"),
        &[],
        Some(json!({"username": "u"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    let r = call(
        &h,
        "POST",
        &format!("/auth/jwt/twostep?connect_session_token={token}"),
        &[],
        Some(json!({"privateKey": "k"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(r.json()["error"]["code"], "unsupported_auth_mode");
    let r = call(
        &h,
        "POST",
        &format!("/api-auth/api-key/keyed?connect_session_token={token}"),
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = call(&h, "GET", "/connections", &[AUTH], None).await;
    assert_eq!(r.json()["connections"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn connections_over_http() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    let id = conn.connection_id.clone();
    let r = call(
        &h,
        "GET",
        "/connections?integrationId=crm&endUserId=user-1",
        &[AUTH],
        None,
    )
    .await;
    let list = r.json()["connections"].as_array().unwrap().clone();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["connection_id"], id);
    assert_eq!(list[0]["provider_config_key"], "crm");
    assert_eq!(list[0]["provider"], "crm");
    assert!(list[0]["created"].is_string());
    assert_eq!(list[0]["end_user"]["id"], "user-1");
    assert!(list[0].get("credentials").is_none());

    let r = call(
        &h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let full = r.json();
    assert_eq!(full["credentials"]["type"], "OAUTH2");
    assert_eq!(full["credentials"]["access_token"], "at-1");
    assert_eq!(full["connection_config"]["instance_id"], "inst-7");
    assert_eq!(full["errors"], json!([]));
    assert!(full["last_fetched_at"].is_string());
    let r = call(
        &h,
        "GET",
        &format!("/connection/{id}?provider_config_key=crm"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "the legacy path works");
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply("at-2", None, Some(3_600)),
    );
    let r = call(
        &h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm&force_refresh=true"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.json()["credentials"]["access_token"], "at-2");
    assert_eq!(
        call(&h, "GET", &format!("/connections/{id}"), &[AUTH], None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &h,
            "GET",
            "/connections/nope?provider_config_key=crm",
            &[AUTH],
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    let r = call(&h, "POST", "/connections/metadata", &[AUTH], Some(json!({"connection_id": id, "provider_config_key": "crm", "metadata": {"a": 1, "b": 2}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(&h, "PATCH", "/connections/metadata", &[AUTH], Some(json!({"connection_id": [id.clone()], "provider_config_key": "crm", "metadata": {"b": 3}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(
        &h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.json()["metadata"], json!({"a": 1, "b": 3}));
    let r = call(
        &h,
        "PATCH",
        &format!("/connections/{id}?provider_config_key=crm"),
        &[AUTH],
        Some(json!({"tags": {"x": "y"}})),
    )
    .await;
    assert_eq!(r.json()["success"], true);

    let r = call(&h, "POST", "/connections", &[AUTH], Some(json!({"connection_id": "imp", "provider_config_key": "keyed", "credentials": {"type": "API_KEY", "apiKey": "zz"}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["connection_id"], "imp");

    let r = call(
        &h,
        "DELETE",
        &format!("/connections/{id}?provider_config_key=crm"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"success": true}));
    assert_eq!(
        call(
            &h,
            "DELETE",
            &format!("/connections/{id}?provider_config_key=crm"),
            &[AUTH],
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn get_connection_hides_refresh_tokens() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    let id = conn.connection_id.clone();
    for path in ["connections", "connection"] {
        let r = call(
            &h,
            "GET",
            &format!("/{path}/{id}?provider_config_key=crm"),
            &[AUTH],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let v = r.json();
        assert_eq!(v["credentials"]["access_token"], "at-1");
        assert_eq!(v["credentials"]["raw"]["access_token"], "at-1");
        assert!(v["credentials"].get("refresh_token").is_none(), "{v}");
        assert!(
            v["credentials"]["raw"].get("refresh_token").is_none(),
            "{v}"
        );
        assert!(!r.text().contains("rt-1"), "{path}");
    }
    let r = call(
        &h,
        "GET",
        &format!("/connections/{id}?provider_config_key=crm&refresh_token=true"),
        &[AUTH],
        None,
    )
    .await;
    let v = r.json();
    assert_eq!(v["credentials"]["refresh_token"], "rt-1");
    assert_eq!(v["credentials"]["raw"]["refresh_token"], "rt-1");

    // Keys like `refreshToken` go too, at any depth, also in the config.
    let body = json!({
        "connection_id": "imp",
        "provider_config_key": "crm",
        "credentials": {
            "type": "OAUTH2",
            "access_token": "at-9",
            "refresh_token": "rt-9",
            "raw": {"data": [{"refreshToken": "rt-deep", "keep": 1}]}
        },
        "connection_config": {"Refresh-Token": "rt-cfg", "nested": {"refresh_token": "rt-n", "keep": 2}}
    });
    let r = call(&h, "POST", "/connections", &[AUTH], Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(
        &h,
        "GET",
        "/connections/imp?provider_config_key=crm",
        &[AUTH],
        None,
    )
    .await;
    let v = r.json();
    assert!(!r.text().contains("rt-"), "{v}");
    assert_eq!(v["credentials"]["raw"]["data"][0]["keep"], 1);
    assert_eq!(v["connection_config"]["nested"]["keep"], 2);
    let r = call(
        &h,
        "GET",
        "/connections/imp?provider_config_key=crm&refresh_token=true",
        &[AUTH],
        None,
    )
    .await;
    let v = r.json();
    assert_eq!(
        v["credentials"]["raw"]["data"][0]["refreshToken"],
        "rt-deep"
    );
    assert_eq!(v["connection_config"]["Refresh-Token"], "rt-cfg");
}

/// `http` 1.6 refuses text that is not ASCII in `HeaderValue::from_str`.
/// The caller still gets such a header of the provider.
#[tokio::test]
async fn the_proxy_keeps_a_reply_header_that_is_not_ascii() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", None, None).await;
    let disposition = "attachment; filename=\"résumé.pdf\"";
    h.http.reply(
        "GET",
        "https://api.crm.example.com/v3/file",
        HttpResponse::new(200, "x")
            .header("content-disposition", disposition)
            .header("x-bad", "a\nb"),
    );
    let r = call(
        &h,
        "GET",
        "/proxy/v3/file",
        &[
            AUTH,
            ("connection-id", conn.connection_id.as_str()),
            ("provider-config-key", "crm"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.headers
            .get("content-disposition")
            .map(axum::http::HeaderValue::as_bytes),
        Some(disposition.as_bytes())
    );
    assert!(!r.headers.contains_key("x-bad"));
}

#[tokio::test]
async fn proxy_over_http() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    h.http.reply(
        "POST",
        "https://api.crm.example.com/v3/notes",
        HttpResponse::new(201, r#"{"id":"n1"}"#)
            .header("content-type", "application/json")
            .header("x-upstream", "1"),
    );
    let headers = [
        AUTH,
        ("connection-id", conn.connection_id.as_str()),
        ("provider-config-key", "crm"),
        ("nango-proxy-x-trace", "t1"),
        ("retries", "1"),
    ];
    let r = call(
        &h,
        "POST",
        "/proxy/v3/notes?draft=true",
        &headers,
        Some(json!({"text": "hi"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json()["id"], "n1");
    assert_eq!(r.header("x-upstream"), Some("1"));
    let sent = &h.http.requests_to("https://api.crm.example.com/v3/notes")[0];
    assert_eq!(sent.url, "https://api.crm.example.com/v3/notes?draft=true");
    assert_eq!(sent.header_value("x-trace"), Some("t1"));
    assert_eq!(sent.header_value("authorization"), Some("Bearer at-1"));
    assert_eq!(sent.header_value("content-type"), Some("application/json"));
    assert_eq!(sent.body, br#"{"text":"hi"}"#);
    assert!(
        sent.header_value("connection-id").is_none(),
        "control headers stay here"
    );

    let r = call(
        &h,
        "GET",
        "/proxy/v3/x",
        &[AUTH, ("provider-config-key", "crm")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"]["code"], "missing_field");
    let r = call(
        &h,
        "GET",
        "/proxy/v3/x",
        &[
            AUTH,
            ("connection-id", &conn.connection_id),
            ("provider-config-key", "crm"),
            ("base-url-override", "https://evil.example.org"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["error"]["code"], "forbidden_host");
    let r = call(
        &h,
        "GET",
        "/proxy/v3/x",
        &[
            AUTH,
            ("connection-id", &conn.connection_id),
            ("provider-config-key", "crm"),
            ("retries", "lots"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn records_over_http() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", None, None).await;
    h.san
        .save_records(
            "dev",
            &conn.key(),
            "Contact",
            (0..3).map(|i| json!({"id": i.to_string()})).collect(),
        )
        .await
        .unwrap();
    let headers = [
        AUTH,
        ("connection-id", conn.connection_id.as_str()),
        ("provider-config-key", "crm"),
    ];
    let r = call(&h, "GET", "/records?model=Contact&limit=2", &headers, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let body = r.json();
    assert_eq!(body["records"].as_array().unwrap().len(), 2);
    let cursor = body["next_cursor"].as_str().unwrap().to_owned();
    let r = call(
        &h,
        "GET",
        &format!("/records?model=Contact&cursor={cursor}"),
        &headers,
        None,
    )
    .await;
    assert_eq!(r.json()["records"].as_array().unwrap().len(), 1);
    assert_eq!(r.json()["next_cursor"], Value::Null);
    let r = call(
        &h,
        "GET",
        "/records?model=Contact&filter=added&ids=0&ids=1",
        &headers,
        None,
    )
    .await;
    assert_eq!(r.json()["records"].as_array().unwrap().len(), 2);
    // Each `ids` value is one external id, commas and all.
    let r = call(
        &h,
        "GET",
        "/records?model=Contact&ids=0,1&ids[]=2",
        &headers,
        None,
    )
    .await;
    let records = r.json()["records"].as_array().unwrap().clone();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["id"], "2");
    assert_eq!(
        call(&h, "GET", "/records?model=Contact&limit=0", &headers, None)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&h, "GET", "/records", &headers, None).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_records_reply_is_the_json_of_the_record_page() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", None, None).await;
    let records = vec![
        json!({"id": "a", "Zeta": 1, "name": "Ada", "tags": ["x", {"k": null}]}),
        json!({"id": "b", "_nango_metadata": "stale", "n": -1.5e-7}),
        json!({"id": "c", "quote\"key": "é\u{1}", "addr": {"z": 1, "a": 2}}),
        json!({"id": "d"}),
        json!({"id": "e", "big": u64::MAX, "neg": i64::MIN}),
    ];
    h.san
        .save_records("dev", &conn.key(), "Contact", records)
        .await
        .unwrap();
    h.san
        .delete_records("dev", &conn.key(), "Contact", vec![json!({"id": "d"})])
        .await
        .unwrap();
    let first = h
        .san
        .list_records(
            "dev",
            &conn.key(),
            san_mateo::RecordsRequest {
                model: "Contact".to_owned(),
                ..san_mateo::RecordsRequest::default()
            },
        )
        .await
        .unwrap();
    let until = first.records[0]["_nango_metadata"]["cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    h.san
        .prune_records("dev", &conn.key(), "Contact", &until, None)
        .await
        .unwrap();
    let headers = [
        AUTH,
        ("connection-id", conn.connection_id.as_str()),
        ("provider-config-key", "crm"),
    ];
    for limit in [None, Some(2)] {
        let page = h
            .san
            .list_records(
                "dev",
                &conn.key(),
                san_mateo::RecordsRequest {
                    model: "Contact".to_owned(),
                    limit,
                    ..san_mateo::RecordsRequest::default()
                },
            )
            .await
            .unwrap();
        let want = json!({"records": page.records, "next_cursor": page.next_cursor}).to_string();
        let uri = limit.map_or_else(
            || "/records?model=Contact".to_owned(),
            |l| format!("/records?model=Contact&limit={l}"),
        );
        let r = call(&h, "GET", &uri, &headers, None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(r.text(), want);
    }
}

struct Tiny(Arc<AtomicUsize>);

#[async_trait]
impl SyncFunction for Tiny {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "tiny".into(),
            integration: "crm".into(),
            models: vec!["T".into()],
            frequency: Duration::from_secs(60),
            auto_start: false,
        }
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        ctx.batch_save("T", vec![json!({"id": "1"})]).await?;
        Ok(())
    }
}

struct Echo;

#[async_trait]
impl ActionFunction for Echo {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: "echo".into(),
            integration: "crm".into(),
        }
    }
    async fn run(&self, _ctx: &ActionContext, input: Value) -> Result<Value> {
        Ok(json!({"echo": input}))
    }
}

#[tokio::test]
async fn syncs_and_actions_over_http() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(Registry::new().sync(Tiny(runs.clone())).action(Echo)).await;
    let conn = connect_crm(&h, "at-1", None, None).await;
    let r = call(&h, "POST", "/sync/trigger", &[AUTH], Some(json!({"syncs": ["tiny"], "provider_config_key": "crm", "connection_id": conn.connection_id}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["success"], true);
    h.san.flush().await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    let r = call(
        &h,
        "POST",
        "/sync/trigger",
        &[AUTH],
        Some(json!({"syncs": [{"name": "tiny"}], "provider_config_key": "crm"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.san.flush().await;
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    let r = call(
        &h,
        "GET",
        &format!(
            "/sync/status?provider_config_key=crm&syncs=*&connection_id={}",
            conn.connection_id
        ),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let s = r.json()["syncs"][0].clone();
    assert_eq!(s["name"], "tiny");
    assert_eq!(s["status"], "SUCCESS");
    assert_eq!(s["connection_id"], conn.connection_id);
    assert_eq!(s["latestResult"]["added"], 0);
    assert!(s["finishedAt"].is_string());
    let r = call(
        &h,
        "POST",
        "/sync/pause",
        &[AUTH],
        Some(json!({"syncs": ["tiny"], "provider_config_key": "crm"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(
        &h,
        "POST",
        "/sync/start",
        &[AUTH],
        Some(json!({"syncs": ["tiny"], "provider_config_key": "crm"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let headers = [
        AUTH,
        ("connection-id", conn.connection_id.as_str()),
        ("provider-config-key", "crm"),
    ];
    let r = call(
        &h,
        "POST",
        "/action/trigger",
        &headers,
        Some(json!({"action_name": "echo", "input": {"a": 1}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"echo": {"a": 1}}));
    let r = call(
        &h,
        "POST",
        "/action/trigger",
        &headers,
        Some(json!({"action_name": "nope"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["error"]["code"], "unknown_function");
}

#[tokio::test]
async fn tools_are_called_over_http() {
    let h = ready_with(Registry::new().action(Echo)).await;
    let conn = connect_crm(&h, "at-1", None, None).await;
    let id = conn.connection_id.clone();
    let path = format!("/connections/{id}/tools/echo/calls");

    // With the integration header.
    let r = call(
        &h,
        "POST",
        &path,
        &[AUTH, ("provider-config-key", "crm")],
        Some(json!({"input": {"a": 1}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"echo": {"a": 1}}));

    // Without the header: the connection id is unique, so it resolves.
    let r = call(&h, "POST", &path, &[AUTH], Some(json!({"input": 2}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"echo": 2}));

    // No input: the tool gets null.
    let r = call(&h, "POST", &path, &[AUTH], Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"echo": null}));

    // The body allows no other properties.
    let r = call(
        &h,
        "POST",
        &path,
        &[AUTH],
        Some(json!({"input": 1, "x": 2})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());

    // An unknown tool gives 404.
    let r = call(
        &h,
        "POST",
        &format!("/connections/{id}/tools/nope/calls"),
        &[AUTH],
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["error"]["code"], "unknown_function");

    // An unknown connection gives 404.
    let r = call(
        &h,
        "POST",
        "/connections/missing/tools/echo/calls",
        &[AUTH],
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());

    // The same connection id on two integrations needs the header.
    let r = call(&h, "POST", "/connections", &[AUTH], Some(json!({"connection_id": id, "provider_config_key": "keyed", "credentials": {"type": "API_KEY", "apiKey": "zz"}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = call(&h, "POST", &path, &[AUTH], Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(r.json()["error"]["code"], "ambiguous_connection");
    let r = call(
        &h,
        "POST",
        &path,
        &[AUTH, ("provider-config-key", "crm")],
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // The route needs the secret key.
    let r = call(&h, "POST", &path, &[], Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sync_frequency_prune_and_reset_over_http() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(Registry::new().sync(Tiny(runs.clone()))).await;
    let conn = connect_crm(&h, "at-1", None, None).await;
    let id = conn.connection_id.clone();

    // Frequency for one connection.
    let body = |f: Value| json!({"provider_config_key": "crm", "connection_id": id, "sync_name": "tiny", "frequency": f});
    let r = call(
        &h,
        "PUT",
        "/sync/update-connection-frequency",
        &[AUTH],
        Some(body(json!("every 2 hours"))),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"frequency": "every 2h"}));
    let r = call(
        &h,
        "GET",
        &format!("/sync/status?provider_config_key=crm&syncs=tiny&connection_id={id}"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.json()["syncs"][0]["frequency"], "every 2h");
    let r = call(
        &h,
        "PUT",
        "/sync/update-connection-frequency",
        &[AUTH],
        Some(body(json!("10s"))),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    let r = call(
        &h,
        "PUT",
        "/sync/update-connection-frequency",
        &[AUTH],
        Some(body(json!("soon"))),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    let r = call(
        &h,
        "PUT",
        "/sync/update-connection-frequency",
        &[AUTH],
        Some(body(Value::Null)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"frequency": "every 1m"}));
    let r = call(
        &h,
        "PUT",
        "/sync/update-connection-frequency",
        &[AUTH],
        Some(json!({"provider_config_key": "crm", "connection_id": id, "sync_name": "tiny"})),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "frequency is required: {}",
        r.text()
    );

    // Prune.
    let headers = [
        AUTH,
        ("connection-id", id.as_str()),
        ("provider-config-key", "crm"),
    ];
    h.san
        .save_records(
            "dev",
            &conn.key(),
            "T",
            vec![json!({"id": "1", "x": 1}), json!({"id": "2", "x": 2})],
        )
        .await
        .unwrap();
    let r = call(&h, "GET", "/records?model=T", &headers, None).await;
    let cursor = r.json()["records"][1]["_nango_metadata"]["cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = call(
        &h,
        "PATCH",
        "/records/prune",
        &headers,
        Some(json!({"model": "T", "until_cursor": cursor, "limit": 1})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"count": 1, "has_more": true}));
    let r = call(
        &h,
        "PATCH",
        "/records/prune",
        &headers,
        Some(json!({"model": "T", "until_cursor": cursor})),
    )
    .await;
    assert_eq!(r.json(), json!({"count": 1, "has_more": false}));
    let r = call(&h, "GET", "/records?model=T", &headers, None).await;
    // Both records are at or before the cursor of the second.
    let first = r.json()["records"][0].clone();
    assert!(first["id"].is_string());
    assert!(first.get("x").is_none(), "{first}");
    assert!(first["_nango_metadata"]["pruned_at"].is_string());
    let r = call(
        &h,
        "PATCH",
        "/records/prune",
        &headers,
        Some(json!({"model": "T"})),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "until_cursor is required"
    );
    let r = call(
        &h,
        "PATCH",
        "/records/prune",
        &headers,
        Some(json!({"model": "T", "until_cursor": cursor, "variant": "other"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "only the base variant");
    let r = call(
        &h,
        "PATCH",
        "/records/prune",
        &[AUTH],
        Some(json!({"model": "T", "until_cursor": cursor})),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "the connection headers are required"
    );

    // Trigger with reset and emptyCache.
    let r = call(
        &h,
        "POST",
        "/sync/trigger",
        &[AUTH],
        Some(
            json!({"syncs": ["tiny"], "provider_config_key": "crm", "opts": {"emptyCache": true}}),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    let r = call(&h, "POST", "/sync/trigger", &[AUTH], Some(json!({"syncs": ["tiny"], "provider_config_key": "crm", "opts": {"reset": true, "emptyCache": true}}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.san.flush().await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    // The cache of model T is empty; the run saved one record again.
    let r = call(&h, "GET", "/records?model=T", &headers, None).await;
    assert_eq!(
        r.json()["records"].as_array().unwrap().len(),
        1,
        "{}",
        r.text()
    );
}

#[tokio::test]
async fn the_connect_page_lists_integrations_and_escapes_text() {
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}, "allowed_integrations": ["crm", "keyed", "basic", "open"]})).await;
    let r = call(
        &h,
        "GET",
        &format!("/connect?session_token={token}"),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.header("content-type").unwrap().starts_with("text/html"));
    assert!(r.header("content-security-policy").is_some());
    let html = r.text();
    assert!(html.contains("Test CRM"));
    assert!(html.contains(&format!("/oauth/connect/crm?connect_session_token={token}")));
    assert!(html.contains("/api-auth/api-key/keyed"));
    assert!(html.contains("/api-auth/basic/basic"));
    assert!(html.contains("&lt;b&gt;Open&lt;/b&gt; &amp; Free"));
    assert!(!html.contains("<b>Open</b>"));
    assert!(!html.contains("Zen Desk"), "only allowed integrations");
    let r = call(&h, "GET", "/connect?session_token=smcs_bad", &[], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_route_list_matches_the_router() {
    let h = ready().await;
    assert!(san_mateo::api::ROUTES.len() >= 30);
    for spec in san_mateo::api::ROUTES {
        let path = spec
            .path
            .replace("{key}", "crm")
            .replace("{env}", "dev")
            .replace("{id}", "c1")
            .replace("{name}", "crm")
            .replace("{*path}", "x");
        let method = if spec.method == "ANY" {
            "GET"
        } else {
            spec.method
        };
        let r = call(&h, method, &path, &[], None).await;
        // A route can answer 404 for a missing resource, with an error
        // body. The router answers 404 with no body when no route matches.
        let routed = !r.body.is_empty();
        assert!(
            r.status != StatusCode::NOT_FOUND || routed,
            "{} {}",
            spec.method,
            spec.path
        );
        assert_ne!(
            r.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{} {}",
            spec.method,
            spec.path
        );
        if spec.secret_key {
            assert_eq!(
                r.status,
                StatusCode::UNAUTHORIZED,
                "{} {}",
                spec.method,
                spec.path
            );
        }
    }
}

#[tokio::test]
async fn the_server_serves_the_document_without_a_key() {
    let h = ready().await;
    let r = call(&h, "GET", "/openapi.yaml", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.header("content-type")
            .is_some_and(|c| c.starts_with("application/yaml")),
        "{:?}",
        r.header("content-type")
    );
    assert_eq!(r.text(), include_str!("../openapi.yaml"));
}

#[tokio::test]
async fn a_json_body_above_the_limit_is_refused_before_the_parse() {
    let h = ready().await;
    let big = "x".repeat(san_mateo::api::MAX_JSON_BODY);
    let r = call(
        &h,
        "POST",
        "/integrations",
        &[AUTH],
        Some(json!({"unique_key": "k", "provider": "crm", "display_name": big})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("larger than")
    );
    // Just below the limit still parses (and fails on the content only).
    let ok = "x".repeat(1_000);
    let r = call(
        &h,
        "POST",
        "/integrations",
        &[AUTH],
        Some(json!({"unique_key": "k2", "provider": "crm", "display_name": ok})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn bad_json_bodies_give_400_and_an_empty_body_is_null() {
    let h = ready().await;
    let send = |body: &'static str| {
        let app = san_mateo::api::router(h.san.clone());
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/sync/trigger")
                .header(AUTH.0, AUTH.1)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };
    let (status, v) = send("{not json").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "invalid_body");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not valid JSON"),
        "{v}"
    );
    let (status, v) = send(r#"{"provider_config_key": 5}"#).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("the body is not valid: ") && msg.contains("invalid type"),
        "{v}"
    );
    // An empty body is `null`: the handler reports the missing field.
    let (status, v) = send("").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
}

const SIGNED_CATALOG: &str = r"
hub:
    display_name: Hub
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    inbound_webhook:
        signature:
            header: x-hub-signature-256
            prefix: sha256=
        challenge:
            pointer: /type
            equals: check
            reply: /challenge
";

#[tokio::test]
async fn provider_webhooks_come_in_with_no_secret_key() {
    let h = harness_with_catalog(Registry::new(), SIGNED_CATALOG);
    let whk = random_secret();
    let r = call(
        &h,
        "POST",
        "/integrations",
        &[AUTH],
        Some(json!({
            "unique_key": "hub",
            "provider": "hub",
            "credentials": {"type": "OAUTH2", "client_id": "i", "client_secret": "s", "webhook_secret": whk}
        })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        r.json()["data"]["webhook_url"],
        format!("{SERVER}/webhook/dev/hub")
    );
    assert_eq!(r.json()["data"]["allow_unverified_webhooks"], false);
    assert!(!r.text().contains(&whk), "the secret never comes back");
    let r = call(
        &h,
        "GET",
        "/integrations/hub?include=credentials",
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.json()["data"]["credentials"]["has_webhook_secret"], true);

    let body = json!({"action": "opened"});
    let sig = format!(
        "sha256={}",
        san_mateo::webhook::sign(&whk, body.to_string().as_bytes())
    );
    let r = call(
        &h,
        "POST",
        "/webhook/dev/hub",
        &[("x-hub-signature-256", &sig)],
        Some(body.clone()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json(), json!({"success": true}));
    h.san.flush().await;
    let sent = webhooks_sent(&h);
    assert_eq!(sent.last().unwrap()["type"], "forward");
    assert_eq!(sent.last().unwrap()["payload"], body);

    // No signature: 401 until the integration allows unverified webhooks.
    let r = call(&h, "POST", "/webhook/dev/hub", &[], Some(body.clone())).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert_eq!(r.json()["error"]["code"], "invalid_webhook_signature");
    let r = call(
        &h,
        "PATCH",
        "/integrations/hub",
        &[AUTH],
        Some(json!({"allow_unverified_webhooks": true})),
    )
    .await;
    assert_eq!(r.json()["data"]["allow_unverified_webhooks"], true);
    let r = call(&h, "POST", "/webhook/dev/hub", &[], Some(body.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // A URL check gets its value back as plain text.
    let check = json!({"type": "check", "challenge": "c-42"});
    let sig = format!(
        "sha256={}",
        san_mateo::webhook::sign(&whk, check.to_string().as_bytes())
    );
    let r = call(
        &h,
        "POST",
        "/webhook/dev/hub",
        &[("x-hub-signature-256", &sig)],
        Some(check),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text(), "c-42");
    assert!(r.header("content-type").unwrap().starts_with("text/plain"));

    // Unknown integration.
    let r = call(&h, "POST", "/webhook/dev/nope", &[], Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

async fn new_key(h: &Harness, name: &str, scopes: Value) -> (String, String) {
    let r = call(
        h,
        "POST",
        "/environments/dev/api-keys",
        &[AUTH],
        Some(json!({"display_name": name, "scopes": scopes})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let d = &r.json()["data"];
    (
        d["id"].as_str().unwrap().to_owned(),
        d["secret"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn each_secret_key_route_has_a_valid_scope() {
    for route in san_mateo::api::ROUTES {
        match route.scope {
            Some(s) => {
                assert!(route.secret_key, "{}", route.path);
                san_mateo::scopes::Scope::parse(s).unwrap();
            }
            None => assert!(!route.secret_key, "{} needs a scope", route.path),
        }
    }
}

#[tokio::test]
async fn scoped_api_keys_open_only_their_routes() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, secret) = new_key(
        &h,
        "Reader",
        json!([
            "environment:connections:list",
            "environment:integrations:read"
        ]),
    )
    .await;
    assert!(secret.starts_with("smk_"));
    let bearer = format!("Bearer {secret}");
    let key = [("authorization", bearer.as_str())];

    let ok = call(&h, "GET", "/connections", &key, None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let ok = call(&h, "GET", "/integrations/crm", &key, None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    for (m, p) in [
        ("GET", "/integrations"),
        ("GET", "/integrations/crm?include=credentials"),
        ("POST", "/connect/sessions"),
        ("GET", "/proxy/v1/me"),
        ("GET", "/environments/dev/api-keys"),
        ("POST", "/environment/webhook-signing-key/rotate"),
    ] {
        let r = call(&h, m, p, &key, Some(json!({}))).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {p}: {}", r.text());
        assert_eq!(r.json()["error"]["code"], "forbidden");
    }
    // The connection id route shows credentials: `list` is not enough.
    let list = call(&h, "GET", "/connections", &key, None).await;
    let cid = list.json()["connections"][0]["connection_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = call(
        &h,
        "GET",
        &format!("/connections/{cid}?provider_config_key=crm"),
        &key,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());

    // The list shows the key with no secret and the use time.
    let r = call(&h, "GET", "/environments/dev/api-keys", &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.text().contains(&secret));
    let listed = &r.json()["data"][0];
    assert_eq!(listed["id"], id.as_str());
    assert_eq!(listed["display_name"], "Reader");
    assert!(listed["last_used_at"].is_string());
    let r = call(
        &h,
        "GET",
        &format!("/environments/dev/api-keys/{id}"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(
        r.json()["data"]["scopes"][0],
        "environment:connections:list"
    );

    // A delete stops the key at once.
    let r = call(
        &h,
        "DELETE",
        &format!("/environments/dev/api-keys/{id}"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = call(&h, "GET", "/connections", &key, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(
        &h,
        "DELETE",
        &format!("/environments/dev/api-keys/{id}"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.json()["error"]["code"], "unknown_api_key");
}

#[tokio::test]
async fn credentials_scopes_and_full_access_keys() {
    let h = ready().await;
    let (_, creds) = new_key(
        &h,
        "Creds",
        json!(["environment:integrations:read_credentials"]),
    )
    .await;
    let bearer = format!("Bearer {creds}");
    let r = call(
        &h,
        "GET",
        "/integrations/crm?include=credentials",
        &[("authorization", bearer.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // No scopes: full access, also to the key routes of its environment.
    let r = call(
        &h,
        "POST",
        "/environments/dev/api-keys",
        &[AUTH],
        Some(json!({"display_name": "Admin"})),
    )
    .await;
    assert_eq!(r.json()["data"]["scopes"], json!(["environment:*"]));
    let admin = format!("Bearer {}", r.json()["data"]["secret"].as_str().unwrap());
    let admin = [("authorization", admin.as_str())];
    let r = call(&h, "GET", "/environments/dev/api-keys", &admin, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Not the keys of another environment.
    let r = call(&h, "GET", "/environments/prod/api-keys", &admin, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn bad_api_key_requests() {
    let h = ready().await;
    new_key(&h, "One", json!(["environment:proxy"])).await;
    for (body, status) in [
        (json!({"display_name": "One"}), StatusCode::CONFLICT),
        (json!({"display_name": ""}), StatusCode::BAD_REQUEST),
        (
            json!({"display_name": "x".repeat(256)}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"display_name": "Two", "scopes": []}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"display_name": "Two", "scopes": ["environment:fly"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"display_name": "Two", "extra": 1}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let r = call(
            &h,
            "POST",
            "/environments/dev/api-keys",
            &[AUTH],
            Some(body.clone()),
        )
        .await;
        assert_eq!(r.status, status, "{body}: {}", r.text());
    }
    let r = call(
        &h,
        "GET",
        "/environments/dev/api-keys/not-a-uuid",
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(
        &h,
        "GET",
        "/connections",
        &[("authorization", "Bearer smk_0000")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_use_time_is_written_once_a_minute() {
    let h = ready().await;
    let (id, secret) = new_key(&h, "Busy", json!(["environment:connections:list"])).await;
    let used = || async {
        h.san
            .list_api_keys("dev")
            .await
            .unwrap()
            .into_iter()
            .find(|k| k.id.to_string() == id)
            .unwrap()
            .last_used_at
    };
    assert_eq!(used().await, None);
    h.san.authorize(&secret).await.unwrap();
    let first = used().await.unwrap();
    h.clock.advance(chrono::Duration::seconds(59));
    h.san.authorize(&secret).await.unwrap();
    assert_eq!(used().await.unwrap(), first);
    h.clock.advance(chrono::Duration::seconds(1));
    let p = h.san.authorize(&secret).await.unwrap();
    assert_eq!(used().await.unwrap(), first + chrono::Duration::seconds(60));
    assert_eq!(p.environment, "dev");
    assert_eq!(p.api_key.unwrap().to_string(), id);
}

#[tokio::test]
async fn a_rotated_signing_key_signs_the_next_webhooks() {
    let h = ready().await;
    let r = call(
        &h,
        "POST",
        "/environment/webhook-signing-key/rotate",
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let key = r.json()["data"]["webhook_signing_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(uuid::Uuid::parse_str(&key).unwrap().get_version_num(), 4);
    connect_crm(&h, "at-1", None, None).await;
    h.san.flush().await;
    let sent = h.http.requests_to(HOOK);
    let last = sent.last().unwrap();
    assert_eq!(
        last.header_value("x-san-mateo-hmac-sha256"),
        Some(san_mateo::webhook::sign(&key, &last.body).as_str())
    );

    // An imported key: a UUID v4, in lower case.
    let mine = "5F1C0D2E-6A1B-4F3C-9D8E-7B6A5C4D3E2F";
    let r = call(
        &h,
        "POST",
        "/environment/webhook-signing-key/rotate",
        &[AUTH],
        Some(json!({"webhook_signing_key": mine})),
    )
    .await;
    assert_eq!(
        r.json()["data"]["webhook_signing_key"],
        mine.to_ascii_lowercase()
    );
    for bad in ["nope", "5f1c0d2e-6a1b-1f3c-9d8e-7b6a5c4d3e2f"] {
        let r = call(
            &h,
            "POST",
            "/environment/webhook-signing-key/rotate",
            &[AUTH],
            Some(json!({"webhook_signing_key": bad})),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // The other environment keeps its key.
    assert!(h.san.list_api_keys("prod").await.unwrap().is_empty());
}

fn reach_has(reach: &Value, method: &str, path: &str) -> bool {
    reach["routes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["method"] == method && r["path"] == path)
}

#[tokio::test]
#[allow(
    clippy::literal_string_with_formatting_args,
    reason = "the reach shows router paths with {name} parameters"
)]
async fn the_reach_of_a_key_matches_what_it_can_call() {
    let h = ready().await;
    let scopes = json!([
        "environment:connections:list",
        "environment:integrations:read",
        "environment:mcp"
    ]);
    let (id, secret) = new_key(&h, "Agent", scopes.clone()).await;

    // The reach of the stored key and the dry run of its scopes agree.
    let stored = call(
        &h,
        "GET",
        &format!("/environments/dev/api-keys/{id}/reach"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(stored.status, StatusCode::OK, "{}", stored.text());
    let dry = call(
        &h,
        "POST",
        "/environments/dev/api-keys/reach",
        &[AUTH],
        Some(json!({"scopes": scopes})),
    )
    .await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.text());
    assert_eq!(stored.json()["data"], dry.json()["data"]);
    assert!(!stored.text().contains(&secret));

    let reach = &stored.json()["data"];
    assert_eq!(reach["full_access"], false);
    assert!(reach_has(reach, "GET", "/connections"));
    assert!(reach_has(reach, "GET", "/integrations/{key}"));
    assert!(reach_has(reach, "POST", "/mcp"));
    assert!(!reach_has(reach, "GET", "/integrations"));
    assert!(!reach_has(reach, "GET", "/connections/{id}"));
    assert!(!reach_has(reach, "GET", "/environments/{env}/api-keys"));
    assert_eq!(reach["powers"], json!([]));
    let tools: Vec<&str> = reach["mcp_tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(tools.contains(&"connections_list"), "{tools:?}");
    assert!(!tools.contains(&"proxy_request"), "{tools:?}");

    // Each route in the reach opens with the key; each other route of a
    // secret key is refused with 403.
    let bearer = format!("Bearer {secret}");
    let key = [("authorization", bearer.as_str())];
    for (m, p, open) in [
        ("GET", "/connections", true),
        ("GET", "/integrations/crm", true),
        ("GET", "/integrations", false),
        ("GET", "/environments/dev/api-keys", false),
    ] {
        let r = call(&h, m, p, &key, None).await;
        assert_eq!(
            r.status == StatusCode::FORBIDDEN,
            !open,
            "{m} {p}: {}",
            r.text()
        );
    }
}

#[tokio::test]
async fn the_reach_names_the_strong_powers() {
    let h = ready().await;
    let dry = |scopes: Value| {
        let h = &h;
        async move {
            let r = call(
                h,
                "POST",
                "/environments/dev/api-keys/reach",
                &[AUTH],
                Some(json!({ "scopes": scopes })),
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
            r.json()["data"].clone()
        }
    };
    let full = dry(json!(["environment:*"])).await;
    assert_eq!(full["full_access"], true);
    assert_eq!(
        full["powers"],
        json!([
            "connection_credentials",
            "integration_credentials",
            "provider_calls",
            "api_keys"
        ])
    );
    let secret_routes = san_mateo::api::ROUTES
        .iter()
        .filter(|r| r.secret_key)
        .count();
    assert_eq!(full["routes"].as_array().unwrap().len(), secret_routes);
    assert_eq!(
        full["mcp_tools"].as_array().unwrap().len(),
        san_mateo::api::mcp::TOOLS.len()
    );

    // Tools without the MCP scope are out of reach: there is no server.
    let no_mcp = dry(json!(["environment:connections:*", "environment:proxy"])).await;
    assert_eq!(no_mcp["mcp_tools"], json!([]));
    assert_eq!(
        no_mcp["powers"],
        json!(["connection_credentials", "provider_calls"])
    );
    // The old action scope is reported as the tools scope it gives.
    let old = dry(json!(["environment:actions:execute"])).await;
    assert!(reach_has(&old, "POST", "/action/trigger"));
}

#[tokio::test]
async fn bad_reach_requests() {
    let h = ready().await;
    let (id, secret) = new_key(&h, "Narrow", json!(["environment:connections:list"])).await;
    for (body, status) in [
        (json!({"scopes": []}), StatusCode::BAD_REQUEST),
        (
            json!({"scopes": ["environment:fly"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"scopes": ["environment:*"], "x": 1}),
            StatusCode::BAD_REQUEST,
        ),
        (json!({}), StatusCode::BAD_REQUEST),
    ] {
        let r = call(
            &h,
            "POST",
            "/environments/dev/api-keys/reach",
            &[AUTH],
            Some(body.clone()),
        )
        .await;
        assert_eq!(r.status, status, "{body}: {}", r.text());
    }
    let r = call(
        &h,
        "GET",
        &format!("/environments/prod/api-keys/{id}/reach"),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(
        &h,
        "GET",
        "/environments/dev/api-keys/00000000-0000-4000-8000-000000000000/reach",
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // A narrow key cannot see the reach of keys: that is key management.
    let bearer = format!("Bearer {secret}");
    let r = call(
        &h,
        "GET",
        &format!("/environments/dev/api-keys/{id}/reach"),
        &[("authorization", bearer.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// The `Accept` header of a browser page load.
const BROWSER_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8";

#[tokio::test]
async fn a_browser_gets_the_html_error_page_when_an_oauth_start_fails() {
    // Issue #86, F3: the connect page sends the browser to the OAuth start.
    // A bad config value gave raw JSON and no event to the opener.
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}})).await;
    let uri = format!("/oauth/connect/zen?connect_session_token={token}&params[subdomain]=ACME!");
    let r = call(&h, "GET", &uri, &[("accept", BROWSER_ACCEPT)], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.header("content-type").unwrap().starts_with("text/html"));
    assert!(r.header("content-security-policy").is_some());
    let html = r.text();
    assert!(html.contains("The connection did not complete"), "{html}");
    assert!(html.contains("AUTHORIZATION_FAILED"), "{html}");
    assert!(html.contains("does not match its pattern"), "{html}");
    // A session that is not valid: the same page, with its own status.
    let r = call(
        &h,
        "GET",
        "/oauth/connect/zen?connect_session_token=smcs_bad",
        &[("accept", BROWSER_ACCEPT)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.header("content-type").unwrap().starts_with("text/html"));
    assert!(r.text().contains("invalid_connect_session"));
}

#[tokio::test]
async fn an_api_client_still_gets_json_when_an_oauth_start_fails() {
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}})).await;
    let uri = format!("/oauth/connect/zen?connect_session_token={token}&params[subdomain]=ACME!");
    for accept in [
        None,
        Some("*/*"),
        Some("application/json"),
        Some("application/json, text/html"),
    ] {
        let headers: Vec<(&str, &str)> = accept.map(|a| ("accept", a)).into_iter().collect();
        let r = call(&h, "GET", &uri, &headers, None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{accept:?}");
        assert!(
            r.header("content-type")
                .unwrap()
                .starts_with("application/json"),
            "{accept:?}"
        );
        assert_eq!(r.json()["error"]["code"], "invalid_body", "{accept:?}");
    }
}

#[tokio::test]
async fn the_connect_page_announces_each_form_result() {
    // Issue #86: a screen reader heard no result after "Connect".
    let h = ready().await;
    let token = session_token(
        &h,
        json!({"end_user": {"id": "u1"}, "allowed_integrations": ["keyed", "basic"]}),
    )
    .await;
    let r = call(
        &h,
        "GET",
        &format!("/connect?session_token={token}"),
        &[],
        None,
    )
    .await;
    let html = r.text();
    for key in ["keyed", "basic"] {
        let result = format!("<p class=\"result\" id=\"result-{key}\" role=\"status\"></p>");
        assert!(html.contains(&result), "{key}: {html}");
    }
    assert!(
        html.contains(
            "name=\"apiKey\" type=\"password\" required aria-describedby=\"result-keyed\""
        ),
        "{html}"
    );
    assert!(
        html.contains("name=\"username\" type=\"text\" required aria-describedby=\"result-basic\"")
    );
    assert!(html.contains(
        "name=\"password\" type=\"password\" required aria-describedby=\"result-basic\""
    ));
}

/// Sends `method uri` to `app` and returns the status, the headers and the
/// JSON body.
async fn send_to(app: axum::Router, method: &str, uri: &str) -> Reply {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(AUTH.0, AUTH.1)
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

/// A wrong method on a known path gives the API error shape, not an empty
/// 405. The `Allow` header stays.
#[tokio::test]
async fn a_wrong_method_gives_the_error_shape() {
    let h = ready().await;
    for (m, p) in [
        ("POST", "/connect/session"),
        ("DELETE", "/integrations"),
        ("PUT", "/connections/abc"),
    ] {
        let r = call(&h, m, p, &[AUTH], None).await;
        assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{m} {p}");
        assert_eq!(r.header("san-mateo-error"), Some("method_not_allowed"));
        assert!(r.header("allow").is_some(), "{m} {p}: the Allow header");
        let v = r.json();
        assert_eq!(v["error"]["code"], "method_not_allowed");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains(m) && msg.contains(p), "{msg}");
    }
}

/// With `unknown_route` as the fallback, a path that no route has gives the
/// API error shape. A path with a slash at the end gets a recovery hint. The
/// message names the path, but not the query.
#[tokio::test]
async fn an_unknown_path_gives_the_error_shape() {
    let h = ready().await;
    let app = san_mateo::api::router(h.san.clone()).fallback(san_mateo::api::unknown_route);
    let r = send_to(app.clone(), "GET", "/integration?token=hidden").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.header("san-mateo-error"), Some("unknown_route"));
    let v = r.json();
    assert_eq!(v["error"]["code"], "unknown_route");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains("GET /integration"), "{msg}");
    assert!(msg.contains("openapi.yaml"), "{msg}");
    assert!(!msg.contains("hidden"), "no query in the message: {msg}");

    let r = send_to(app.clone(), "GET", "/connections/").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let msg = r.json()["error"]["message"].as_str().unwrap().to_owned();
    assert!(msg.contains("slash at the end"), "{msg}");

    // Nested under a prefix (the embedded shape), the message names the
    // full path.
    let nested = axum::Router::new().nest(
        "/sm",
        san_mateo::api::router(h.san.clone()).fallback(san_mateo::api::unknown_route),
    );
    let r = send_to(nested, "GET", "/sm/v1/connections").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let msg = r.json()["error"]["message"].as_str().unwrap().to_owned();
    assert!(msg.contains("/sm/v1/connections"), "{msg}");
}

/// Runs a browser OAuth flow for `key` up to the callback. `query` goes to
/// the callback with the state.
async fn browser_callback(h: &Harness, key: &str, query: &str) -> Reply {
    let token = session_token(h, json!({"end_user": {"id": "u1"}})).await;
    let uri = format!("/oauth/connect/{key}?connect_session_token={token}");
    let r = call(h, "GET", &uri, &[("accept", BROWSER_ACCEPT)], None).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text());
    let state = query_of(r.header("location").unwrap())["state"].clone();
    let cookie = r.header("set-cookie").unwrap().split(';').next().unwrap();
    call(
        h,
        "GET",
        &format!("/oauth/callback?{query}&state={state}"),
        &[("cookie", cookie), ("accept", BROWSER_ACCEPT)],
        None,
    )
    .await
}

#[tokio::test]
async fn each_error_page_tells_how_to_recover() {
    // Issue #86, F3 and F6 to F9: the page named the error and no next step.
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}})).await;
    let page = async |uri: String| {
        call(&h, "GET", &uri, &[("accept", BROWSER_ACCEPT)], None)
            .await
            .text()
    };
    // F3: the value is wrong, and the page tells the form that is right.
    let html = page(format!(
        "/oauth/connect/zen?connect_session_token={token}&params[subdomain]=ACME!"
    ))
    .await;
    assert!(html.contains("correct the value"), "{html}");
    assert!(html.contains("does not match its pattern ^"), "{html}");
    // F6: the person denied the access.
    let html = browser_callback(&h, "crm", "error=access_denied")
        .await
        .text();
    assert!(html.contains("allow the access"), "{html}");
    assert!(html.contains("access_denied"), "{html}");
    assert!(html.contains("<code>authorization_denied</code>"), "{html}");
    assert!(!html.contains("provider error ("), "{html}");
    // F7: the token exchange failed.
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        HttpResponse::new(400, "{}"),
    );
    let html = browser_callback(&h, "crm", "code=c1").await.text();
    assert!(html.contains("contact the support of the app"), "{html}");
    assert!(html.contains("HTTP 400"), "{html}");
    assert!(!html.contains("provider error ("), "{html}");
    // A callback with a missing value: the person has no value to correct.
    let html = browser_callback(&h, "crm", "x=y").await.text();
    assert!(html.contains("<code>invalid_body</code>"), "{html}");
    assert!(!html.contains("correct the value"), "{html}");
    // F8: the connect session is not valid.
    let html = page("/connect?session_token=smcs_bad".to_owned()).await;
    assert!(html.contains("get a new link"), "{html}");
    // F9: the state is not valid.
    let html = page("/oauth/callback?code=c&state=bad".to_owned()).await;
    assert!(html.contains("start the connection again"), "{html}");
}

#[tokio::test]
async fn the_success_page_names_the_integration_as_the_person_knows_it() {
    // Issue #86: the page named the provider id.
    let h = ready().await;
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply("at-1", Some("rt-1"), Some(3_600)),
    );
    let r = browser_callback(&h, "crm", "code=c1").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let html = r.text();
    assert!(
        html.contains("The connection to Test CRM is ready"),
        "{html}"
    );
}

#[tokio::test]
async fn the_connect_page_has_a_recovery_step_for_each_form_error() {
    // Issue #86, F1, F4 and F5. The script picks the step by error code.
    let h = ready().await;
    let token = session_token(&h, json!({"end_user": {"id": "u1"}})).await;
    let uri = format!("/connect?session_token={token}");
    let html = call(&h, "GET", &uri, &[], None).await.text();
    assert!(html.contains("<main>") && html.contains("</main>"));
    for code in [
        "connection_test_failed",
        "invalid_body",
        "missing_field",
        "invalid_connect_session",
    ] {
        assert!(html.contains(&format!("\"{code}\":\"")), "{code}: {html}");
    }
    assert!(html.contains("Check your network connection"), "{html}");
    assert!(html.contains("aria-invalid"), "{html}");
}

/// Postgres cannot hold U+0000 in a text. Each store refuses it as a bad
/// request, and a lookup with it finds nothing (issue 222).
#[tokio::test]
async fn nul_text_is_a_bad_request_and_not_a_store_error() {
    let h = ready().await;
    let conn = connect_crm(&h, "at", None, None).await;
    let body = json!({
        "connection_id": conn.connection_id,
        "provider_config_key": "crm",
        "metadata": {"note": "\u{0}"},
    });
    let r = call(&h, "PATCH", "/connections/metadata", &[AUTH], Some(body)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    assert_eq!(r.json()["error"]["code"], "invalid_body");
    assert!(r.text().contains("metadata"), "{}", r.text());

    for uri in [
        "/connections/x%00?provider_config_key=crm",
        "/connections/x?provider_config_key=crm%00",
        "/integrations/x%00",
    ] {
        let r = call(&h, "GET", uri, &[AUTH], None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{uri}: {}", r.text());
    }

    let uri = format!("/records?model=a%00&connection_id={}", conn.connection_id);
    let headers = [AUTH, ("provider-config-key", "crm")];
    let r = call(&h, "GET", &uri, &headers, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
}
