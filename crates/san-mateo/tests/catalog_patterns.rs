//! A catalog pattern can have a look-around, as in the Nango catalog
//! (issue #245).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::{Harness, builder_with_catalog, harness_with_catalog};
use san_mateo::credentials::Credentials;
use san_mateo::store::MemoryStore;
use san_mateo::transport::MemoryTransport;
use san_mateo::{
    ConnectOptions, ConnectSessionInput, Error, ImportConnection, NewIntegration, ProxySettings,
    Registry, Secret,
};
use serde_json::{Map, Value, json};

/// `keyed` sends no secret to the host. `crm` sends the client secret to it.
/// The proxy URL of `crm` comes from the token reply, as for Salesforce, so
/// it does not render at the connect.
const CATALOG: &str = r"
keyed:
    display_name: Keyed
    auth_mode: API_KEY
    proxy: {base_url: https://api.example.com}
    connection_config:
        hostname: {type: string, title: Hostname, pattern: '^(?!bad)[a-z.]+$'}
crm:
    display_name: Crm
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.hostname}/authorize
    token_url: https://${connectionConfig.hostname}/token
    proxy: {base_url: '${connectionConfig.instance_url}'}
    token_response_metadata: [instance_url]
    connection_config:
        instance_url: {type: string, title: '', automated: true}
        hostname: {type: string, title: Hostname, pattern: '^(?!admin\.)[a-z0-9.-]+$'}
fixed:
    display_name: Fixed
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.hostname}/authorize
    token_url: https://${connectionConfig.hostname}/token
    proxy: {base_url: https://api.example.com}
    connection_config:
        hostname: {type: string, title: Hostname, pattern: '^(?!admin\.)[a-z0-9-]+\.crm\.example$'}
";

async fn integrations(h: &Harness) {
    for key in ["keyed", "crm", "fixed"] {
        let oauth = key != "keyed";
        let new = NewIntegration {
            unique_key: key.to_owned(),
            provider: key.to_owned(),
            client_id: oauth.then(|| "client".to_owned()),
            client_secret: oauth.then(|| Secret::new(common::random_secret())),
            ..NewIntegration::default()
        };
        h.san.create_integration("dev", new).await.unwrap();
    }
}

async fn ready() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    integrations(&h).await;
    h
}

fn hostname(value: &str) -> Map<String, Value> {
    Map::from_iter([("hostname".to_owned(), json!(value))])
}

/// Starts the OAuth flow of `key` with a hostname of the end user.
async fn start(h: &Harness, key: &str, host: &str) -> Result<String, Error> {
    let token = common::session_with(h, ConnectSessionInput::default()).await;
    let options = ConnectOptions {
        connection_config: hostname(host),
        ..ConnectOptions::default()
    };
    h.san.oauth_start(&token, key, options).await
}

#[tokio::test]
async fn a_look_ahead_checks_the_form_and_the_import() {
    let h = ready().await;
    for (value, ok) in [("good.example", true), ("bad.example", false)] {
        let token = common::session_with(&h, ConnectSessionInput::default()).await;
        let options = ConnectOptions {
            connection_config: hostname(value),
            ..ConnectOptions::default()
        };
        let form = h
            .san
            .connect_api_key(&token, "keyed", Secret::new("k"), options)
            .await;
        let import = ImportConnection {
            connection_id: Some("c".to_owned()),
            provider_config_key: "keyed".to_owned(),
            credentials: Credentials::ApiKey {
                api_key: Secret::new("k"),
            },
            connection_config: hostname(value),
            metadata: Map::new(),
            tags: BTreeMap::new(),
            end_user: None,
            webhook_url_override: None,
        };
        let import = h.san.import_connection("dev", import).await;
        for result in [form, import] {
            match result {
                Ok(_) => assert!(ok, "{value} passes"),
                Err(e) => {
                    assert!(!ok, "{value}: {e}");
                    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_look_ahead_that_permits_each_domain_needs_an_allowed_host() {
    // The client secret goes to this host. The pattern permits each domain,
    // so the end user cannot choose it (ADR 0004).
    let h = ready().await;
    let refused = start(&h, "crm", "attacker.example").await.unwrap_err();
    assert!(matches!(refused, Error::Invalid(_)), "{refused:?}");
    assert!(refused.to_string().contains("allowed hosts"), "{refused}");

    let mut h = h;
    h.san = builder_with_catalog(
        Arc::new(MemoryStore::new()),
        Arc::new(MemoryTransport::new()),
        h.clock.clone(),
        Registry::new(),
        CATALOG,
    )
    .proxy_settings(ProxySettings {
        allowed_hosts: vec!["*.crm.example".to_owned()],
        ..ProxySettings::default()
    })
    .build()
    .unwrap();
    integrations(&h).await;
    let url = start(&h, "crm", "acme.crm.example").await.unwrap();
    // No URL in the message: it holds the OAuth state.
    assert!(url.starts_with("https://acme.crm.example/authorize?"));
    assert!(start(&h, "crm", "attacker.example").await.is_err());
}

#[tokio::test]
async fn a_look_ahead_with_a_fixed_domain_needs_no_allowed_host() {
    let h = ready().await;
    let url = start(&h, "fixed", "acme.crm.example").await.unwrap();
    // No URL in the message: it holds the OAuth state.
    assert!(url.starts_with("https://acme.crm.example/authorize?"));
    for host in ["admin.crm.example", "acme.attacker.example"] {
        let e = start(&h, "fixed", host).await.unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    }
}
