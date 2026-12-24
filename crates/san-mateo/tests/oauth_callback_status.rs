//! The HTTP status of the OAuth callback page.
//!
//! An end user who says no is not an upstream failure, so the page is a
//! 400. A provider that fails is one, so the page is a 502. The `OpenAPI`
//! document lists each status.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use san_mateo::transport::HttpResponse;
use san_mateo::{NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = r"
hub:
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    proxy:
        base_url: https://api.hub.example.com
o1:
    auth_mode: OAUTH1
    request_url: https://o1.example.com/oauth/request_token
    authorization_url: https://o1.example.com/oauth/authorize
    token_url: https://o1.example.com/oauth/access_token
    proxy:
        base_url: https://api.o1.example.com
gh:
    auth_mode: APP
    authorization_url: ${connectionConfig.appPublicLink}/installations/new
    token_url: https://api.gh.example.com/app/installations/${connectionConfig.installation_id}/access_tokens
    proxy:
        base_url: https://api.gh.example.com
";

const HUB_TOKEN: &str = "https://hub.example.com/token";
const O1_REQUEST: &str = "https://o1.example.com/oauth/request_token";

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for key in ["hub", "o1", "gh"] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some("id".to_owned()),
                    client_secret: Some(Secret::new("secret")),
                    // Only the APP provider reads it.
                    custom: BTreeMap::from([(
                        "app_link".to_owned(),
                        "https://gh.example.com/apps/my-app".to_owned(),
                    )]),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h.http.reply(
        "POST",
        O1_REQUEST,
        HttpResponse::new(
            200,
            "oauth_token=temp-1&oauth_token_secret=ts&oauth_callback_confirmed=true",
        ),
    );
    h
}

async fn get(h: &Harness, uri: &str, cookie: &str) -> (StatusCode, header::HeaderMap, String) {
    let req = Request::get(uri)
        .header(header::COOKIE, cookie)
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&body).into_owned(),
    )
}

/// Starts a flow in a browser, then sends that browser to the callback with
/// `answer`, the query that the provider adds.
async fn callback(h: &Harness, key: &str, answer: &str) -> (StatusCode, String) {
    let token = session(h).await;
    let (status, headers, body) = get(
        h,
        &format!("/oauth/connect/{key}?connect_session_token={token}"),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let cookie = headers[header::SET_COOKIE].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let sent = query_of(headers[header::LOCATION].to_str().unwrap());
    let flow = sent.get("state").map_or_else(
        || format!("oauth_token={}", sent["oauth_token"]),
        |s| format!("state={s}"),
    );
    let (status, _, body) = get(h, &format!("/oauth/callback?{flow}&{answer}"), &cookie).await;
    assert!(
        documented("/oauth/callback").contains(&status.as_str().to_owned()),
        "openapi.yaml does not list {status}"
    );
    (status, body)
}

fn documented(path: &str) -> Vec<String> {
    let spec: Value = serde_norway::from_str(include_str!("../openapi.yaml")).unwrap();
    spec["paths"][path]["get"]["responses"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

#[tokio::test]
async fn a_denied_consent_is_a_400_in_each_flow() {
    let h = harness().await;
    for (key, answer) in [
        ("hub", "error=access_denied&error_description=No+thanks"),
        ("hub", "error=invalid_scope"),
        ("gh", "error=access_denied"),
        ("o1", "denied=temp-1"),
        ("o1", "error=access_denied"),
    ] {
        let (status, body) = callback(&h, key, answer).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key} {answer}: {body}");
        assert!(body.contains("authorization_denied"), "{key}: {body}");
        assert!(body.contains("AUTHORIZATION_FAILED"), "{key}: {body}");
    }
    h.san.flush().await;
    let hooks = webhooks_sent(&h);
    assert_eq!(hooks.len(), 5);
    assert!(
        hooks
            .iter()
            .all(|w| w["success"] == false && w["error"]["type"] == "authorization_denied"),
        "{hooks:?}"
    );
}

/// RFC 6749, section 4.1.2.1: the provider uses the redirect for its own
/// failure too, because a browser cannot show a 5xx from a redirect.
#[tokio::test]
async fn a_provider_failure_in_the_redirect_is_a_502() {
    let h = harness().await;
    for key in ["hub", "gh", "o1"] {
        for error in ["server_error", "temporarily_unavailable"] {
            let (status, body) = callback(&h, key, &format!("error={error}")).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{key} {error}: {body}");
            assert!(body.contains("authorization_failed"), "{key}: {body}");
        }
    }
}

#[tokio::test]
async fn a_failed_code_exchange_is_a_502() {
    let h = harness().await;
    h.http.reply(
        "POST",
        HUB_TOKEN,
        HttpResponse::json(400, &json!({"error": "invalid_grant"})),
    );
    let (status, body) = callback(&h, "hub", "code=c1").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(body.contains("token_exchange_failed"), "{body}");
}

/// The start of an `OAUTH1` flow calls the provider, so it can fail there.
#[tokio::test]
async fn a_failed_request_token_is_a_documented_502() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "o1".to_owned(),
                provider: "o1".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h.http
        .reply("POST", O1_REQUEST, HttpResponse::new(503, "down"));
    let token = session(&h).await;
    let uri = format!("/oauth/connect/o1?connect_session_token={token}");
    let (status, _, body) = get(&h, &uri, "").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(documented("/oauth/connect/{key}").contains(&"502".to_owned()));
}
