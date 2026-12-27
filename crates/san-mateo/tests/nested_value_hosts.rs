//! The host check must find a connection config value where the URL
//! template finds it.
//!
//! A template path can have dots: `${connectionConfig.tenant.host}`. The
//! template reads the key `tenant.host` first, and then the object `tenant`
//! (`template::lookup`). Token reply values have such keys, for example
//! `installation.apiEndPoint`. The host check (ADR 0004) put its probe
//! values at `tenant` -> `host` only. Thus:
//!
//! - With the key `tenant.host`, the template did not read the probe. The
//!   host did not change, and the check let each host through.
//! - With the object `tenant` and a template with `||`, the probe removed
//!   the object. The template used the other part, and the host did not
//!   change.
//!
//! An end user, or a key with only `environment:connections:create`, then
//! got the client secret of the integration.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, Request, StatusCode, header};
use common::*;
use san_mateo::{ConnectSessionInput, IntegrationDefaults, NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
/// A sentinel client secret. It is not a real secret.
const CLIENT_SECRET: &str = "sentinel-client-secret-51c7";
const ATTACKER: &str = "attacker.example.com";

/// The built-in catalog and two providers whose token host is a nested
/// value.
fn catalog() -> String {
    format!(
        "{}\n{}",
        include_str!("../providers/providers.yaml"),
        r"
orbit:
    display_name: Orbit
    auth_mode: OAUTH2
    authorization_url: https://login.orbit.example/oauth/authorize
    token_url: https://${connectionConfig.tenant.host}/oauth/token
    proxy:
        base_url: https://api.orbit.example
comet:
    display_name: Comet
    auth_mode: OAUTH2
    authorization_url: https://login.comet.example/oauth/authorize
    token_url: https://${connectionConfig.tenant.host}/oauth/token || https://login.comet.example/oauth/token
    token_response_metadata: [tenant.host]
    proxy:
        base_url: https://api.comet.example
"
    )
}

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), &catalog());
    for key in ["orbit", "comet"] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some(format!("{key}-client")),
                    client_secret: Some(Secret::new(CLIENT_SECRET)),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
}

struct Reply {
    status: StatusCode,
    location: Option<String>,
    cookies: Vec<String>,
    body: Value,
}

/// The text values of the header `name`.
fn texts(headers: &HeaderMap, name: HeaderName) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect()
}

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Reply {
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
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let location = texts(res.headers(), header::LOCATION).pop();
    let cookies = texts(res.headers(), header::SET_COOKIE)
        .iter()
        .filter_map(|c| c.split(';').next())
        .map(str::to_owned)
        .collect();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        location,
        cookies,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// The hosts of the outbound requests that carry the sentinel client
/// secret. It gives hosts only, never the secret.
fn hosts_with_the_secret(h: &Harness) -> Vec<String> {
    h.http
        .requests()
        .iter()
        .filter(|r| String::from_utf8_lossy(&r.body).contains(CLIENT_SECRET))
        .filter_map(|r| url::Url::parse(&r.url).ok()?.host_str().map(str::to_owned))
        .collect()
}

/// Starts a flow of `integration` with `query`, and ends it in the same
/// browser: the end user goes to the callback itself.
async fn connect(h: &Harness, token: &str, integration: &str, query: &str) -> Reply {
    let start = send(
        h,
        "GET",
        &format!("/oauth/connect/{integration}?connect_session_token={token}{query}"),
        &[],
        None,
    )
    .await;
    if let Some(location) = &start.location {
        let state = query_of(location).get("state").cloned().unwrap_or_default();
        let cookie = start.cookies.join("; ");
        let _ = send(
            h,
            "GET",
            &format!("/oauth/callback?code=c1&state={state}"),
            &[("cookie", cookie.as_str())],
            None,
        )
        .await;
    }
    start
}

/// Imports an expired connection with `config` as a key that can only
/// create connections, and runs the refresh sweep.
async fn import_and_refresh(h: &Harness, integration: &str, config: Value) -> Reply {
    let created = send(
        h,
        "POST",
        "/environments/dev/api-keys",
        &[("authorization", AUTH)],
        Some(json!({"display_name": "importer", "scopes": ["environment:connections:create"]})),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK);
    let key = format!(
        "Bearer {}",
        created.body["data"]["secret"].as_str().unwrap()
    );
    let import = send(
        h,
        "POST",
        "/connections",
        &[("authorization", key.as_str())],
        Some(json!({
            "connection_id": "imported",
            "provider_config_key": integration,
            "credentials": {
                "type": "OAUTH2",
                "access_token": "sentinel-at",
                "refresh_token": "sentinel-rt",
                "expires_at": "2023-11-14T21:13:20Z",
            },
            "connection_config": config,
        })),
    )
    .await;
    h.san
        .refresh_due(Duration::from_secs(3600), 10)
        .await
        .unwrap();
    import
}

fn assert_refused(h: &Harness, r: &Reply) {
    assert!(
        !hosts_with_the_secret(h).iter().any(|host| host == ATTACKER),
        "the client secret of the integration went to the host of the caller"
    );
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(r.body["error"]["code"], "invalid_body");
}

#[tokio::test]
async fn an_end_user_cannot_set_the_token_host_with_a_dotted_key() {
    for integration in ["orbit", "comet"] {
        let h = harness().await;
        h.http.reply(
            "POST",
            &format!("https://{ATTACKER}/oauth/token"),
            token_reply("at-attacker", None, None),
        );
        let token = session(&h).await;
        let query = format!("&params%5Btenant.host%5D={ATTACKER}");
        let start = connect(&h, &token, integration, &query).await;
        assert_refused(&h, &start);
    }
}

#[tokio::test]
async fn a_create_key_cannot_import_a_token_host_with_a_dotted_key() {
    for integration in ["orbit", "comet"] {
        let h = harness().await;
        let config = json!({"tenant.host": ATTACKER});
        let import = import_and_refresh(&h, integration, config).await;
        assert_refused(&h, &import);
    }
}

#[tokio::test]
async fn a_create_key_cannot_import_a_token_host_in_an_object() {
    for integration in ["orbit", "comet"] {
        let h = harness().await;
        let config = json!({"tenant": {"host": ATTACKER}});
        let import = import_and_refresh(&h, integration, config).await;
        assert_refused(&h, &import);
    }
}

/// The control: a nested host from the developer still works, and so does
/// a nested value that sets no host.
#[tokio::test]
async fn a_nested_host_of_the_developer_still_works() {
    let h = harness().await;
    h.http.reply(
        "POST",
        "https://eu.orbit.example/oauth/token",
        token_reply("at-1", None, None),
    );
    let mut defaults = IntegrationDefaults::default();
    defaults
        .connection_config
        .insert("tenant.host".to_owned(), json!("eu.orbit.example"));
    let created = h
        .san
        .create_connect_session(
            "dev",
            ConnectSessionInput {
                integrations_config_defaults: BTreeMap::from([("orbit".to_owned(), defaults)]),
                ..ConnectSessionInput::default()
            },
        )
        .await
        .unwrap();
    let query = "&params%5Btenant.name%5D=acme";
    let start = connect(&h, created.token.expose(), "orbit", query).await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    assert_eq!(hosts_with_the_secret(&h), ["eu.orbit.example"]);

    let h = harness().await;
    let config = json!({"tenant": {"name": "acme"}});
    let import = import_and_refresh(&h, "comet", config).await;
    assert_eq!(import.status, StatusCode::OK, "{}", import.body);
    assert_eq!(hosts_with_the_secret(&h), ["login.comet.example"]);
}
