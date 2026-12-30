//! `POST /connections` and the connection config of an import.
//!
//! The connection config of a connection goes into the token URL. A refresh
//! sends the client secret of the integration to that URL. A key with only
//! the scope `environment:connections:create` cannot read the client secret
//! (that needs `environment:integrations:read_credentials`). Thus an import
//! must not set a token URL host that the catalog or the allowed hosts do
//! not permit: the connect flow checks the same values (ADR 0011).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::{NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
/// A sentinel client secret. It is not a real secret.
const CLIENT_SECRET: &str = "sentinel-client-secret-7f3a";
const ATTACKER: &str = "attacker.example.com";

/// The built-in catalog and one provider in the shape of a Nango entry
/// whose host is a free config value with no pattern.
fn catalog() -> String {
    format!(
        "{}\n{}",
        include_str!("../providers/providers.yaml"),
        r"
edge:
    display_name: Edge CRM
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.domain}/oauth/authorize
    token_url: https://${connectionConfig.domain}/oauth/token
    connection_config:
        domain:
            type: string
            title: Domain
    proxy:
        base_url: https://${connectionConfig.domain}/api
zone:
    display_name: Zone Desk
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.subdomain}.zone.example.com/oauth/authorize
    token_url: https://${connectionConfig.subdomain}.zone.example.com/oauth/token
    connection_config:
        subdomain:
            type: string
            title: Subdomain
            pattern: '^[a-z0-9-]+$'
    proxy:
        base_url: https://${connectionConfig.subdomain}.zone.example.com/api
"
    )
}

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), &catalog());
    for (key, provider) in [("sf", "salesforce"), ("edge", "edge"), ("zone", "zone")] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: provider.to_owned(),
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

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    body: Value,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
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

async fn create_key(h: &Harness) -> String {
    let (status, v) = call(
        h,
        "POST",
        "/environments/dev/api-keys",
        AUTH,
        json!({"display_name": "importer", "scopes": ["environment:connections:create"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    format!("Bearer {}", v["data"]["secret"].as_str().unwrap())
}

/// An import body with a token that expired one hour before the test start.
fn import(key: &str, id: &str, config: &Value) -> Value {
    json!({
        "connection_id": id,
        "provider_config_key": key,
        "credentials": {
            "type": "OAUTH2",
            "access_token": "sentinel-at",
            "refresh_token": "sentinel-rt",
            "expires_at": "2023-11-14T21:13:20Z",
        },
        "connection_config": config,
    })
}

/// The hosts of the outbound requests that carry the sentinel client
/// secret. It gives hosts only, never the secret.
fn hosts_with_the_secret(h: &Harness) -> Vec<String> {
    let basic = base64_basic(CLIENT_SECRET);
    h.http
        .requests()
        .iter()
        .filter(|r| {
            String::from_utf8_lossy(&r.body).contains(CLIENT_SECRET)
                || r.headers
                    .iter()
                    .any(|(_, v)| v.contains(CLIENT_SECRET) || basic.iter().any(|b| v.contains(b)))
        })
        .filter_map(|r| url::Url::parse(&r.url).ok()?.host_str().map(str::to_owned))
        .collect()
}

/// The Basic auth values with the sentinel secret, for each client id.
fn base64_basic(secret: &str) -> Vec<String> {
    use base64::Engine as _;
    ["sf", "edge", "zone"]
        .iter()
        .map(|k| base64::engine::general_purpose::STANDARD.encode(format!("{k}-client:{secret}")))
        .collect()
}

async fn sweep(h: &Harness) {
    h.san
        .refresh_due(Duration::from_secs(3600), 10)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_create_key_cannot_send_the_client_secret_to_its_own_host() {
    let h = harness().await;
    let key = create_key(&h).await;
    let (status, _) = call(
        &h,
        "POST",
        "/connections",
        &key,
        import("sf", "sf-attacker", &json!({"hostname": ATTACKER})),
    )
    .await;
    sweep(&h).await;
    let leaked = hosts_with_the_secret(&h);
    assert!(
        !leaked.iter().any(|host| host == ATTACKER),
        "a refresh sent the client secret of the integration to the host of the importer"
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_import_value_with_no_domain_rule_cannot_set_a_token_host() {
    let h = harness().await;
    let key = create_key(&h).await;
    let (status, v) = call(
        &h,
        "POST",
        "/connections",
        &key,
        import("edge", "edge-attacker", &json!({"domain": ATTACKER})),
    )
    .await;
    sweep(&h).await;
    assert!(
        !hosts_with_the_secret(&h)
            .iter()
            .any(|host| host == ATTACKER),
        "a refresh sent the client secret of the integration to the host of the importer"
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "invalid_body");
}

#[tokio::test]
async fn an_import_value_must_match_its_catalog_pattern() {
    let h = harness().await;
    let key = create_key(&h).await;
    let (status, _) = call(
        &h,
        "POST",
        "/connections",
        &key,
        import("zone", "zone-bad", &json!({"subdomain": "Not.A.Subdomain"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_valid_import_still_refreshes_at_the_provider() {
    let h = harness().await;
    let key = create_key(&h).await;
    let token_url = "https://acme.my.salesforce.com/services/oauth2/token";
    h.http.reply(
        "POST",
        token_url,
        token_reply("sentinel-at-2", Some("sentinel-rt-2"), Some(3600)),
    );
    let (status, _) = call(
        &h,
        "POST",
        "/connections",
        &key,
        import(
            "sf",
            "sf-acme",
            &json!({
                "hostname": "acme.my.salesforce.com",
                // A value from the token reply, for the proxy. An import
                // from another platform has it.
                "instance_url": "https://acme.my.salesforce.com",
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sweep(&h).await;
    assert_eq!(h.http.requests_to(token_url).len(), 1);
    assert_eq!(hosts_with_the_secret(&h), ["acme.my.salesforce.com"]);
}

#[tokio::test]
async fn a_free_host_value_is_still_good_for_a_subdomain_template() {
    let h = harness().await;
    let key = create_key(&h).await;
    let (status, _) = call(
        &h,
        "POST",
        "/connections",
        &key,
        import("zone", "zone-acme", &json!({"subdomain": "acme"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// Issue #244: an empty value sets no host, so the import is as good as one
/// with no value.
#[tokio::test]
async fn an_import_with_an_empty_host_uses_the_default_host() {
    let h = harness().await;
    let key = create_key(&h).await;
    let token_url = "https://login.salesforce.com/services/oauth2/token";
    h.http.reply(
        "POST",
        token_url,
        token_reply("sentinel-at-2", Some("sentinel-rt-2"), Some(3600)),
    );
    for (id, hostname) in [("sf-empty", json!("")), ("sf-null", json!(null))] {
        let body = import("sf", id, &json!({"hostname": hostname}));
        let (status, _) = call(&h, "POST", "/connections", &key, body).await;
        assert_eq!(status, StatusCode::OK, "{id}");
    }
    sweep(&h).await;
    assert_eq!(h.http.requests_to(token_url).len(), 2);
    assert!(
        hosts_with_the_secret(&h)
            .iter()
            .all(|host| host == "login.salesforce.com")
    );
}
