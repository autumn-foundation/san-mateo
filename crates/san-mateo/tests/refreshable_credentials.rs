//! One rule tells whether credentials can get a new token. The refresh
//! sweep reads it from the `refreshable` column (ADR 0059), and the proxy
//! and the proxy explain use it after a 401 (ADR 0034).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use san_mateo::store::Store as _;
use san_mateo::{
    ConnectionKey, Credentials, ImportConnection, NewIntegration, ProxyRequest, Registry, Secret,
};
use serde_json::{Map, Value, json};

/// The auth modes, each with one provider and one integration of the same
/// name in lower case.
const MODES: [&str; 9] = [
    "OAUTH2",
    "OAUTH2_CC",
    "TWO_STEP",
    "JWT",
    "APP",
    "OAUTH1",
    "API_KEY",
    "BASIC",
    "NONE",
];

async fn harness_of_modes() -> Harness {
    let catalog: Map<String, Value> = MODES
        .iter()
        .map(|mode| {
            let name = mode.to_lowercase();
            let provider = json!({
                "auth_mode": mode,
                "authorization_url": format!("https://auth.{name}.example.com/authorize"),
                "token_url": format!("https://auth.{name}.example.com/token"),
                "proxy": {"base_url": format!("https://api.{name}.example.com")},
            });
            (name, provider)
        })
        .collect();
    // JSON is YAML too.
    let h = harness_with_catalog(Registry::new(), &Value::Object(catalog).to_string());
    for mode in MODES {
        let name = mode.to_lowercase();
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: name.clone(),
                    provider: name,
                    client_id: Some("client".to_owned()),
                    client_secret: Some(Secret::new("client-secret")),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
}

/// Imports a connection with `credentials`, the JSON of the API.
async fn import(h: &Harness, credentials: Value) -> ConnectionKey {
    let integration = credentials["type"].as_str().unwrap().to_lowercase();
    let credentials: Credentials = serde_json::from_value(credentials).unwrap();
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some("c-1".to_owned()),
                provider_config_key: integration.clone(),
                credentials,
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: std::collections::BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    ConnectionKey::new(integration, "c-1")
}

/// The answer of the store column and the answer of the proxy.
async fn answers(credentials: Value) -> (bool, bool) {
    let h = harness_of_modes().await;
    let key = import(&h, credentials).await;
    let row = h
        .store
        .get_connection("dev", &key.provider_config_key, &key.connection_id)
        .await
        .unwrap()
        .unwrap();
    let explain = h
        .san
        .explain_proxy("dev", &key, &ProxyRequest::get("/v1/me"))
        .await
        .unwrap();
    (row.refreshable, explain.refresh_on_401)
}

#[tokio::test]
async fn the_sweep_and_the_proxy_agree_on_each_auth_mode() {
    for (credentials, want) in [
        (
            json!({"type": "OAUTH2", "access_token": "t", "refresh_token": "r"}),
            true,
        ),
        (json!({"type": "OAUTH2", "access_token": "t"}), false),
        (
            json!({"type": "OAUTH2_CC", "token": "t", "client_id": "i", "client_secret": "s"}),
            true,
        ),
        (json!({"type": "TWO_STEP", "token": "t"}), true),
        (json!({"type": "JWT", "token": "t"}), true),
        (json!({"type": "APP", "access_token": "t"}), true),
        (
            json!({"type": "OAUTH1", "oauth_token": "t", "oauth_token_secret": "s"}),
            false,
        ),
        (json!({"type": "API_KEY", "apiKey": "k"}), false),
        (
            json!({"type": "BASIC", "username": "u", "password": "p"}),
            false,
        ),
        (json!({"type": "NONE"}), false),
    ] {
        let mode = credentials["type"].as_str().unwrap().to_owned();
        assert_eq!(answers(credentials).await, (want, want), "{mode}");
    }
}

#[tokio::test]
async fn the_answers_for_an_empty_refresh_token() {
    let credentials = json!({"type": "OAUTH2", "access_token": "t", "refresh_token": ""});
    // The two copies of the rule do not agree here.
    assert_eq!(answers(credentials).await, (false, true));
}
