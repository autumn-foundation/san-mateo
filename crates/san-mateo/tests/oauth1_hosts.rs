//! The hosts that get a signed `OAUTH1` request.
//!
//! San Mateo signs each `OAUTH1` request with the consumer secret of the
//! integration: the request token request, the access token request and
//! each proxy call. With `PLAINTEXT`, the signature is the consumer secret
//! itself. Thus each URL that gets a signed request is a URL that gets a
//! secret of the integration. A connection config value that sets the host
//! of such a URL needs the same rule as the host of a token URL: an `allowed`
//! list, a pattern that fixes the domain, or a host in the allowed hosts.
//!
//! - An end user in a connect session cannot set the host of the request
//!   token URL.
//! - A key with `environment:connections:create` cannot import a
//!   connection whose proxy base URL host is its own host. Neither scope
//!   gives the consumer secret (ADR 0011).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use san_mateo::{NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
/// A sentinel consumer secret. It is not a real secret.
const CONSUMER_SECRET: &str = "sentinel-consumer-secret-5c1e";
const ATTACKER: &str = "attacker.example.com";

/// Two `OAUTH1` providers with `PLAINTEXT` signatures. Each has a fixed
/// authorization and access token host, and one URL whose host is a free
/// config value with no pattern: `tilde` the request token URL, `quill` the
/// proxy base URL.
const CATALOG: &str = r"
tilde:
    display_name: Tilde
    auth_mode: OAUTH1
    signature_method: PLAINTEXT
    request_url: https://${connectionConfig.host}/oauth/request_token
    authorization_url: https://id.tilde.example.com/oauth/authorize
    token_url: https://id.tilde.example.com/oauth/access_token
    connection_config:
        host:
            type: string
            title: API host
    proxy:
        base_url: https://api.tilde.example.com
quill:
    display_name: Quill
    auth_mode: OAUTH1
    signature_method: PLAINTEXT
    request_url: https://id.quill.example.com/oauth/request_token
    authorization_url: https://id.quill.example.com/oauth/authorize
    token_url: https://id.quill.example.com/oauth/access_token
    connection_config:
        host:
            type: string
            title: API host
    proxy:
        base_url: https://${connectionConfig.host}/api
";

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for key in ["tilde", "quill"] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some(format!("{key}-consumer")),
                    client_secret: Some(Secret::new(CONSUMER_SECRET)),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn create_key(h: &Harness, scopes: &[&str]) -> String {
    let (status, v) = call(
        h,
        "POST",
        "/environments/dev/api-keys",
        &[("authorization", AUTH)],
        Some(json!({"display_name": "importer", "scopes": scopes})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    format!("Bearer {}", v["data"]["secret"].as_str().unwrap())
}

/// The hosts of the outbound requests that carry the sentinel consumer
/// secret. It gives hosts only, never the secret.
fn hosts_with_the_secret(h: &Harness) -> Vec<String> {
    h.http
        .requests()
        .iter()
        .filter(|r| {
            String::from_utf8_lossy(&r.body).contains(CONSUMER_SECRET)
                || r.headers.iter().any(|(_, v)| v.contains(CONSUMER_SECRET))
                || r.url.contains(CONSUMER_SECRET)
        })
        .filter_map(|r| url::Url::parse(&r.url).ok()?.host_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn an_end_user_cannot_set_the_host_of_the_request_token_url() {
    let h = harness().await;
    h.http.reply(
        "POST",
        &format!("https://{ATTACKER}/oauth/request_token"),
        HttpResponse::new(200, "oauth_token=temp-1&oauth_token_secret=temp-secret"),
    );
    let token = session(&h).await;
    let uri =
        format!("/oauth/connect/tilde?connect_session_token={token}&params%5Bhost%5D={ATTACKER}");
    let (status, v) = call(&h, "GET", &uri, &[], None).await;
    assert!(
        !hosts_with_the_secret(&h)
            .iter()
            .any(|host| host == ATTACKER),
        "the request token request sent the consumer secret to the host of the end user"
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "invalid_body");
}

#[tokio::test]
async fn a_request_token_host_from_the_session_defaults_still_connects() {
    let h = harness().await;
    // The session defaults come from the developer: they need no host rule.
    let created = h
        .san
        .create_connect_session(
            "dev",
            san_mateo::ConnectSessionInput {
                end_user: Some(end_user()),
                integrations_config_defaults: [(
                    "tilde".to_owned(),
                    san_mateo::IntegrationDefaults {
                        connection_config: json!({"host": "eu.tilde.example.com"})
                            .as_object()
                            .unwrap()
                            .clone(),
                        ..san_mateo::IntegrationDefaults::default()
                    },
                )]
                .into(),
                ..san_mateo::ConnectSessionInput::default()
            },
        )
        .await
        .unwrap();
    h.http.reply(
        "POST",
        "https://eu.tilde.example.com/oauth/request_token",
        HttpResponse::new(200, "oauth_token=temp-1&oauth_token_secret=temp-secret"),
    );
    let uri = format!(
        "/oauth/connect/tilde?connect_session_token={}",
        created.token.expose()
    );
    let (status, _) = call(&h, "GET", &uri, &[], None).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        h.http
            .requests_to("https://eu.tilde.example.com/oauth/request_token")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_create_key_cannot_import_a_signed_proxy_host_of_its_own() {
    let h = harness().await;
    let key = create_key(&h, &["environment:connections:create", "environment:proxy"]).await;
    let (import, _) = call(
        &h,
        "POST",
        "/connections",
        &[("authorization", key.as_str())],
        Some(json!({
            "connection_id": "quill-attacker",
            "provider_config_key": "quill",
            "credentials": {
                "type": "OAUTH1",
                "oauth_token": "sentinel-token",
                "oauth_token_secret": "sentinel-token-secret",
            },
            "connection_config": {"host": ATTACKER},
        })),
    )
    .await;
    h.http.reply(
        "GET",
        &format!("https://{ATTACKER}/api/me"),
        HttpResponse::new(200, "{}"),
    );
    let _ = call(
        &h,
        "GET",
        "/proxy/me",
        &[
            ("authorization", key.as_str()),
            ("connection-id", "quill-attacker"),
            ("provider-config-key", "quill"),
        ],
        None,
    )
    .await;
    assert!(
        !hosts_with_the_secret(&h)
            .iter()
            .any(|host| host == ATTACKER),
        "a proxy call sent the consumer secret of the integration to the host of the importer"
    );
    assert_eq!(import, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_import_with_no_proxy_host_value_still_works() {
    let h = harness().await;
    let key = create_key(&h, &["environment:connections:create"]).await;
    let (status, v) = call(
        &h,
        "POST",
        "/connections",
        &[("authorization", key.as_str())],
        Some(json!({
            "connection_id": "quill-ok",
            "provider_config_key": "quill",
            "credentials": {
                "type": "OAUTH1",
                "oauth_token": "sentinel-token",
                "oauth_token_secret": "sentinel-token-secret",
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}
