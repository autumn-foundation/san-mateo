//! Test harness: a service with fakes for the network, the clock and the
//! random source.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use chrono::{TimeZone, Utc};
use san_mateo::clock::{Clock, ManualClock, SeqEntropy};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::transport::HttpResponse;
use san_mateo::webhook::WebhookSettings;
use san_mateo::{
    Catalog, ConnectOptions, ConnectSessionInput, Connection, ConnectionKey, Credentials, EndUser,
    EnvironmentConfig, HttpTransport, ImportConnection, KeyRing, MemoryStore, MemoryTransport,
    NewIntegration, ProxySettings, Registry, SanMateo, SanMateoBuilder, Secret, Store,
};
use serde_json::{Map, Value, json};

pub const SECRET: &str = "sk_test_dev_0123456789";
pub const PROD_SECRET: &str = "sk_test_prod_0123456789";
pub const SERVER: &str = "https://sm.example.com";
pub const HOOK: &str = "https://hooks.example.com/sm";
/// The page of the app where an end user connects an account for a grant.
pub const GRANT_CONNECT: &str = "https://app.example.com/grant-connect";
/// The grant approval page of the `dev` environment (ADR 0050).
pub const GRANT_APPROVAL: &str = "https://app.example.com/grant-approve";
/// The login page of the app for MCP sign-in.
pub const LOGIN: &str = "https://app.example.com/mcp-login";

pub const CATALOG: &str = r"
crm:
    display_name: Test CRM
    auth_mode: OAUTH2
    categories: [crm]
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    authorization_params:
        prompt: consent
    scope_separator: ','
    token_response_metadata: [instance_id]
    proxy:
        base_url: https://api.crm.example.com
        headers:
            x-crm-version: '2024-01'
        retry:
            at: [x-reset]
            remaining: x-remaining
            error_code: ['403']
        paginate:
            type: cursor
            cursor_path_in_response: next
            cursor_name_in_request: cursor
            limit_name_in_request: limit
            response_path: results
    docs: https://crm.example.com/docs
zen:
    display_name: Zen Desk
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.subdomain}.zen.example.com/oauth/authorize
    token_url: https://${connectionConfig.subdomain}.zen.example.com/oauth/token
    disable_pkce: true
    token_request_auth_method: basic
    body_format: json
    token_params:
        expires_in: '1800'
    connection_config:
        subdomain:
            type: string
            title: Subdomain
            pattern: '^[a-z0-9-]+$'
    proxy:
        base_url: https://${connectionConfig.subdomain}.zen.example.com/api
    docs: https://zen.example.com/docs
keyed:
    display_name: Keyed API
    auth_mode: API_KEY
    proxy:
        base_url: https://api.keyed.example.com
        headers:
            x-api-key: ${apiKey}
        verification:
            method: GET
            endpoints: [/v1/me]
    docs: https://keyed.example.com/docs
basic:
    display_name: Basic API
    auth_mode: BASIC
    proxy:
        base_url: https://api.basic.example.com
    docs: https://basic.example.com/docs
machine:
    display_name: Machine API
    auth_mode: OAUTH2_CC
    token_url: https://auth.machine.example.com/token
    proxy:
        base_url: https://api.machine.example.com
    docs: https://machine.example.com/docs
open:
    display_name: <b>Open</b> & Free
    auth_mode: NONE
    proxy:
        base_url: https://api.open.example.com
    docs: https://open.example.com/docs
twostep:
    display_name: Two Step
    auth_mode: TWO_STEP
    token_url: https://auth.twostep.example.com/token
    credentials:
        username: {type: string}
        password: {type: string, secret: true}
";

pub struct Harness {
    pub san: SanMateo,
    pub http: MemoryTransport,
    pub clock: Arc<ManualClock>,
    pub store: Arc<MemoryStore>,
    pub keys: KeyRing,
}

/// Returns a new random key.
///
/// The tests take each key and secret at run time. `CodeQL`
/// (`rust/hard-coded-cryptographic-value`) reports a key or a secret in
/// the source, also in a test.
pub fn random_key() -> [u8; 32] {
    rand::random()
}

/// Returns a new random secret text.
pub fn random_secret() -> String {
    rand::random::<u128>().to_string()
}

/// The key of [`keys`]. It is the same for each call in one test process.
static KEY: LazyLock<[u8; 32]> = LazyLock::new(random_key);

/// The webhook signing secret of [`webhooks`].
static WHSEC: LazyLock<String> = LazyLock::new(random_secret);

/// Returns the key bytes of [`keys`].
pub fn key_bytes() -> [u8; 32] {
    *KEY
}

/// Returns the webhook signing secret of [`webhooks`].
pub fn whsec() -> &'static str {
    &WHSEC
}

pub fn keys() -> KeyRing {
    KeyRing::new("k1", key_bytes()).unwrap()
}

pub fn webhooks() -> WebhookSettings {
    WebhookSettings {
        primary_url: Some(HOOK.to_owned()),
        secondary_url: None,
        signing_secret: Some(Secret::new(whsec())),
        retries: 0,
        initial_backoff_ms: 0,
        ..WebhookSettings::default()
    }
}

pub fn start() -> chrono::DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000, 0).unwrap()
}

/// Returns a builder with the test settings, on these parts. Use it to make
/// a second process that shares the store.
pub fn builder(
    store: Arc<dyn Store>,
    transport: Arc<dyn HttpTransport>,
    clock: Arc<ManualClock>,
    registry: Registry,
) -> SanMateoBuilder {
    builder_with_catalog(store, transport, clock, registry, CATALOG)
}

/// Same as [`builder`], with the catalog `yaml`.
pub fn builder_with_catalog(
    store: Arc<dyn Store>,
    transport: Arc<dyn HttpTransport>,
    clock: Arc<ManualClock>,
    registry: Registry,
    yaml: &str,
) -> SanMateoBuilder {
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = webhooks();
    dev.grant_connect_url = Some(GRANT_CONNECT.to_owned());
    dev.grant_approval_url = Some(GRANT_APPROVAL.to_owned());
    dev.oauth_login_url = Some(LOGIN.to_owned());
    SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .environment(EnvironmentConfig::new("prod", PROD_SECRET))
        .catalog(Catalog::from_yaml_str(yaml).unwrap())
        .store(store)
        .key_ring(keys())
        .transport(transport)
        .clock(clock)
        .entropy(Arc::new(SeqEntropy::default()))
        .proxy_settings(ProxySettings {
            initial_backoff_ms: 0,
            max_wait_ms: 5_000,
            ..ProxySettings::default()
        })
        .registry(registry)
}

/// A harness that sends through `transport(http)` and stores through
/// `store(memory)`.
pub fn harness_on(
    registry: Registry,
    transport: impl FnOnce(MemoryTransport) -> Arc<dyn HttpTransport>,
    store: impl FnOnce(Arc<MemoryStore>) -> Arc<dyn Store>,
) -> Harness {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = builder(
        store(memory.clone()),
        transport(http.clone()),
        clock.clone(),
        registry,
    )
    .build()
    .unwrap();
    Harness {
        san,
        http,
        clock,
        store: memory,
        keys: keys(),
    }
}

pub fn harness_with(registry: Registry) -> Harness {
    harness_on(
        registry,
        |http| Arc::new(http) as Arc<dyn HttpTransport>,
        |memory| memory as Arc<dyn Store>,
    )
}

/// A harness with the catalog `yaml`.
pub fn harness_with_catalog(registry: Registry, yaml: &str) -> Harness {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = builder_with_catalog(
        memory.clone(),
        Arc::new(http.clone()),
        clock.clone(),
        registry,
        yaml,
    )
    .build()
    .unwrap();
    Harness {
        san,
        http,
        clock,
        store: memory,
        keys: keys(),
    }
}

pub fn harness() -> Harness {
    harness_with(Registry::new())
}

/// A harness with one integration for each test provider.
pub async fn ready_with(registry: Registry) -> Harness {
    let h = harness_with(registry);
    add_integrations(&h).await;
    h
}

/// Adds one integration for each test provider.
pub async fn add_integrations(h: &Harness) {
    for (key, provider, id, secret, scopes) in [
        (
            "crm",
            "crm",
            Some("crm-client"),
            Some("crm-secret"),
            vec!["read", "write"],
        ),
        ("zen", "zen", Some("zen-client"), Some("zen-secret"), vec![]),
        ("keyed", "keyed", None, None, vec![]),
        ("basic", "basic", None, None, vec![]),
        ("machine", "machine", None, None, vec!["jobs"]),
        ("open", "open", None, None, vec![]),
        ("twostep", "twostep", None, None, vec![]),
    ] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: provider.to_owned(),
                    client_id: id.map(str::to_owned),
                    client_secret: secret.map(Secret::new),
                    scopes: scopes.into_iter().map(str::to_owned).collect(),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
}

pub async fn ready() -> Harness {
    ready_with(Registry::new()).await
}

pub fn end_user() -> EndUser {
    EndUser {
        id: "user-1".to_owned(),
        email: Some("user-1@example.com".to_owned()),
        ..EndUser::default()
    }
}

pub async fn session(h: &Harness) -> String {
    session_with(
        h,
        ConnectSessionInput {
            end_user: Some(end_user()),
            tags: BTreeMap::from([("plan".to_owned(), "pro".to_owned())]),
            ..ConnectSessionInput::default()
        },
    )
    .await
}

pub async fn session_with(h: &Harness, input: ConnectSessionInput) -> String {
    h.san
        .create_connect_session("dev", input)
        .await
        .unwrap()
        .token
        .expose()
        .to_owned()
}

pub fn query_of(url: &str) -> BTreeMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

pub fn token_reply(access: &str, refresh: Option<&str>, expires_in: Option<i64>) -> HttpResponse {
    let mut v = json!({"access_token": access, "token_type": "bearer", "instance_id": "inst-7"});
    if let Some(r) = refresh {
        v["refresh_token"] = json!(r);
    }
    if let Some(e) = expires_in {
        v["expires_in"] = json!(e);
    }
    HttpResponse::json(200, &v)
}

/// Runs the OAuth flow for `crm` and returns the connection.
pub async fn connect_crm(
    h: &Harness,
    access: &str,
    refresh: Option<&str>,
    expires_in: Option<i64>,
) -> Connection {
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply(access, refresh, expires_in),
    );
    let token = session(h).await;
    let url = h
        .san
        .oauth_start(&token, "crm", ConnectOptions::default())
        .await
        .unwrap();
    let q = query_of(&url);
    let mut cb = BTreeMap::new();
    cb.insert("code".to_owned(), "code-1".to_owned());
    cb.insert("state".to_owned(), q["state"].clone());
    h.san.oauth_callback(&cb).await.unwrap()
}

/// Returns the webhook bodies sent so far, as JSON.
pub fn webhooks_sent(h: &Harness) -> Vec<Value> {
    h.http
        .requests_to(HOOK)
        .into_iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

pub fn now(h: &Harness) -> chrono::DateTime<Utc> {
    h.clock.now()
}

/// A provider with `authorization_method: header` and optional template values.
pub const SHOP: &str = r"
shop:
    display_name: Shop
    auth_mode: OAUTH2
    authorization_url: https://auth.shop.example.com/authorize
    token_url: https://auth.shop.example.com/token
    authorization_method: header
    proxy:
        base_url: https://api.shop.example.com
        headers:
            x-api-key: ${clientId}:${clientSecret}
            x-login-customer-id: ${connectionConfig.login_customer_id}
        query:
            account: ${connectionConfig.account}
    docs: https://shop.example.com/docs
";

/// A harness with the `shop` catalog and a `shop` integration.
pub async fn shop_harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), SHOP);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "shop".to_owned(),
                provider: "shop".to_owned(),
                client_id: Some("shop-client".to_owned()),
                client_secret: Some(Secret::new("shop-secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h
}

/// Imports a `shop` connection with the access token `at-1`.
pub async fn shop_connection(
    h: &Harness,
    id: &str,
    connection_config: Value,
    refresh: Option<&str>,
) -> ConnectionKey {
    let Value::Object(connection_config) = connection_config else {
        panic!("the connection config must be an object");
    };
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.to_owned()),
                provider_config_key: "shop".to_owned(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at-1".into(),
                    refresh_token: refresh.map(Into::into),
                    expires_at: None,
                    raw: json!({}),
                }),
                connection_config,
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap()
        .key()
}

/// Fails when `value` is not a sealed value `sm1.<key>.<nonce>.<ciphertext>`.
///
/// The key, the nonce and the ciphertext are base64url, so a sealed value
/// cannot hold plaintext JSON (it has quotes). Do not look for a short
/// token such as `tk-1` in a sealed value: the ciphertext is random, and a
/// short token can occur in it by chance.
pub fn assert_sealed(value: &str) {
    let parts: Vec<&str> = value.split('.').collect();
    assert_eq!(parts.len(), 4, "a sealed value has 4 parts");
    assert_eq!(parts[0], "sm1", "a sealed value starts with sm1");
    assert!(
        parts[1..].iter().all(|part| !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')),
        "a sealed value is base64url after its prefix"
    );
}
