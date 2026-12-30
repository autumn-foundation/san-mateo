//! One rule tells whether credentials can get a new token. The refresh
//! sweep reads it from the `refreshable` column (ADR 0059), and the proxy
//! and the proxy explain use it after a 401 (ADR 0034).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use san_mateo::store::Store as _;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectionKey, Credentials, ImportConnection, NewIntegration, ProxyRequest, Registry, Secret,
};
use serde_json::{Map, Value, json};

/// The auth modes, each with one provider and one integration of the same
/// name in lower case.
const MODES: [&str; 12] = [
    "OAUTH2",
    "OAUTH2_CC",
    "TWO_STEP",
    "JWT",
    "APP",
    "OAUTH1",
    "AWS_SIGV4",
    "MCP_OAUTH2",
    "ATPROTO_OAUTH2",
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

fn aws(role_arn: Option<&str>) -> Value {
    json!({
        "type": "AWS_SIGV4", "access_key_id": "i", "secret_access_key": "s",
        "role_arn": role_arn, "external_id": role_arn.map(|_| "e"),
    })
}

fn mcp(refresh_token: Option<&str>, client: bool) -> Value {
    let client = client.then(|| {
        json!({
            "registration": "document",
            "issuer": "https://auth.mcp_oauth2.example.com",
            "resource": "https://api.mcp_oauth2.example.com",
            "client_id": "i",
        })
    });
    json!({
        "type": "MCP_OAUTH2", "access_token": "t", "refresh_token": refresh_token,
        "client": client,
    })
}

fn atproto(refresh_token: Option<&str>) -> Value {
    json!({
        "type": "ATPROTO_OAUTH2", "access_token": "t", "refresh_token": refresh_token,
        "did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        "pds_url": "https://pds.example.com", "issuer": "https://auth.example.com",
        "client_id": "i", "dpop_key": "k",
    })
}

/// The answer of the store column and the answer of the proxy.
async fn answers(credentials: Value) -> (bool, bool) {
    let h = harness_of_modes().await;
    // An import with a role assumes it at AWS STS. Then the role must refuse
    // a request with no external id.
    let sts = "https://sts.us-east-1.amazonaws.com/";
    let end = (now(&h) + chrono::Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ");
    let keys = format!(
        "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>i</AccessKeyId>\
         <SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken>\
         <Expiration>{end}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>"
    );
    h.http.reply("POST", sts, HttpResponse::new(200, keys));
    let denied = "<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>";
    h.http.reply("POST", sts, HttpResponse::new(403, denied));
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
        (aws(None), false),
        (aws(Some("arn:aws:iam::123456789012:role/r")), true),
        (mcp(Some("r"), true), true),
        (mcp(Some("r"), false), false),
        (mcp(None, true), false),
        (atproto(Some("r")), true),
        (atproto(None), false),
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

/// `OAUTH2` credentials with a refresh token that is the empty text, as an
/// import can give them.
fn empty_refresh_token() -> Value {
    json!({"type": "OAUTH2", "access_token": "t", "refresh_token": ""})
}

#[tokio::test]
async fn an_empty_refresh_token_is_no_refresh_token() {
    for credentials in [
        empty_refresh_token(),
        mcp(Some(""), true),
        atproto(Some("")),
    ] {
        let mode = credentials["type"].as_str().unwrap().to_owned();
        assert_eq!(answers(credentials).await, (false, false), "{mode}");
    }
}

#[tokio::test]
async fn a_401_starts_no_refresh_with_an_empty_refresh_token() {
    let h = harness_of_modes().await;
    let key = import(&h, empty_refresh_token()).await;
    h.san.flush().await;
    let hooks = webhooks_sent(&h).len();
    h.http.reply(
        "GET",
        "https://api.oauth2.example.com/v1/me",
        HttpResponse::new(401, "expired"),
    );
    h.http.reply(
        "POST",
        "https://auth.oauth2.example.com/token",
        HttpResponse::json(400, &json!({"error": "invalid_request"})),
    );
    let reply = h
        .san
        .proxy("dev", &key, ProxyRequest::get("/v1/me"))
        .await
        .unwrap();
    h.san.flush().await;

    assert_eq!(reply.status, 401, "the caller gets the 401 of the provider");
    assert!(
        h.http
            .requests_to("https://auth.oauth2.example.com/token")
            .is_empty(),
        "no token call"
    );
    let row = h
        .store
        .get_connection("dev", &key.provider_config_key, &key.connection_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.last_refresh_failure, None, "no failure is stored");
    assert_eq!(
        webhooks_sent(&h).len(),
        hooks,
        "no failure webhook goes out"
    );
}
