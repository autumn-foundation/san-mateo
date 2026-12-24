//! `operation=webhook`: a camel event goes into the inbound webhook path
//! (ADR 0024).

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::result_large_err
)]

use std::sync::LazyLock;

mod common;

use std::sync::Arc;

use camel_api::{Body, CamelError, Message, Value as CamelValue};
use common::{send, start_with, stop};
use san_mateo::clock::{ManualClock, SeqEntropy, from_ms};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, ImportConnection, IntegrationPatch, KeyRing,
    MemoryStore, MemoryTransport, NewIntegration, SanMateo, Secret, WebhookSettings,
};
use san_mateo_camel::{HEADER_RESPONSE_CODE, HEADER_WEBHOOK_PREFIX, SanMateoComponent};
use serde_json::{Value, json};

const HOOK: &str = "https://hooks.example.com/sm";
static SECRET: LazyLock<String> = LazyLock::new(random_secret);
const CATALOG: &str = r"
hub:
    display_name: Hub
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    inbound_webhook:
        signature:
            header: x-hub-signature-256
            prefix: sha256=
        routing:
            - pointer: /installation/id
              connection_config: installation_id
        event_type:
            header: x-hub-event
check:
    display_name: Check
    auth_mode: OAUTH2
    authorization_url: https://check.example.com/authorize
    token_url: https://check.example.com/token
    inbound_webhook:
        challenge:
            pointer: /type
            equals: url_verification
            reply: /challenge
plain:
    display_name: Plain
    auth_mode: OAUTH2
    authorization_url: https://plain.example.com/authorize
    token_url: https://plain.example.com/token
";

struct Hooked {
    san: SanMateo,
    http: MemoryTransport,
}

async fn hooked() -> Hooked {
    let http = MemoryTransport::new();
    let mut dev = EnvironmentConfig::new("dev", "sk_test_dev_0123456789");
    dev.webhooks = WebhookSettings {
        primary_url: Some(HOOK.to_owned()),
        signing_secret: Some(Secret::new("whsec_test")),
        retries: 0,
        initial_backoff_ms: 0,
        ..WebhookSettings::default()
    };
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(dev)
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(Arc::new(http.clone()))
        .clock(Arc::new(ManualClock::new(from_ms(1_700_000_000_000))))
        .entropy(Arc::new(SeqEntropy::default()))
        .build()
        .unwrap();
    for (key, secret) in [
        ("hub", Some(SECRET.as_str())),
        ("check", None),
        ("plain", None),
    ] {
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: key.to_owned(),
                provider: key.to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                webhook_secret: secret.map(Secret::new),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    for (key, id, install) in [("hub", "c1", 77), ("hub", "c2", 78), ("plain", "p1", 0)] {
        let Value::Object(connection_config) = json!({"installation_id": install}) else {
            unreachable!()
        };
        san.import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.to_owned()),
                provider_config_key: key.to_owned(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at".into(),
                    refresh_token: None,
                    expires_at: None,
                    raw: json!({}),
                }),
                connection_config,
                metadata: serde_json::Map::new(),
                tags: std::collections::BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    }
    Hooked { san, http }
}

fn component(h: &Hooked) -> SanMateoComponent {
    SanMateoComponent::new(h.san.clone()).environment("dev")
}

async fn forwards(h: &Hooked) -> Vec<Value> {
    h.san.flush().await;
    h.http
        .requests_to(HOOK)
        .into_iter()
        .map(|r| serde_json::from_slice::<Value>(&r.body).unwrap())
        .filter(|w| w["type"] == "forward")
        .collect()
}

fn signed_event(body: &str) -> Message {
    let mut m = Message::new(Body::Bytes(body.as_bytes().to_vec().into()));
    let sig = format!(
        "sha256={}",
        san_mateo::webhook::sign(SECRET.as_str(), body.as_bytes())
    );
    m.set_header(
        format!("{HEADER_WEBHOOK_PREFIX}X-Hub-Signature-256"),
        CamelValue::String(sig),
    );
    m.set_header(
        format!("{HEADER_WEBHOOK_PREFIX}X-Hub-Event"),
        CamelValue::String("issues".to_owned()),
    );
    // A camel header without the prefix never acts as a provider header.
    m.set_header("x-hub-event", CamelValue::String("push".to_owned()));
    m
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_event_is_routed_and_forwarded() {
    let h = hooked().await;
    let camel = start_with(component(&h), "san-mateo:hub?operation=webhook")
        .await
        .unwrap();
    let body = r#"{"action":"opened","installation":{"id":77}}"#;
    let ex = send(&camel, signed_event(body)).await.unwrap();
    stop(camel).await;

    let reply = ex.output.as_ref().unwrap_or(&ex.input);
    assert_eq!(
        reply.body,
        Body::Json(json!({"connections": ["c1"], "unverified": false, "event_type": "issues"}))
    );
    assert_eq!(reply.header(HEADER_RESPONSE_CODE), Some(&json!(200)));
    let sent = forwards(&h).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["connectionId"], "c1");
    assert_eq!(
        sent[0]["payload"],
        json!({"action": "opened", "installation": {"id": 77}})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_signature_fails_the_exchange_and_sends_nothing() {
    let h = hooked().await;
    let camel = start_with(component(&h), "san-mateo:hub?operation=webhook")
        .await
        .unwrap();
    let mut m = signed_event(r#"{"installation":{"id":77}}"#);
    // The body changes after the signature.
    m.body = Body::Text(r#"{"installation":{"id":78}}"#.to_owned());
    let err = send(&camel, m).await.unwrap_err();
    stop(camel).await;
    assert!(matches!(err, CamelError::Config(_)), "{err:?}");
    assert!(forwards(&h).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsigned_event_needs_the_integration_to_allow_it() {
    let h = hooked().await;
    let uri = "san-mateo:plain?operation=webhook&connectionId=p1";
    let camel = start_with(component(&h), uri).await.unwrap();
    let event = || Message::new(Body::Json(json!({"kind": "file-drop"})));
    assert!(send(&camel, event()).await.is_err());
    assert!(forwards(&h).await.is_empty());

    h.san
        .update_integration(
            "dev",
            "plain",
            IntegrationPatch {
                allow_unverified_webhooks: Some(true),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let ex = send(&camel, event()).await.unwrap();
    stop(camel).await;
    let reply = ex.output.as_ref().unwrap_or(&ex.input);
    let Body::Json(report) = &reply.body else {
        panic!("{:?}", reply.body);
    };
    assert_eq!(report["connections"], json!(["p1"]));
    assert_eq!(report["unverified"], true);
    let sent = forwards(&h).await;
    assert_eq!(sent[0]["connectionId"], "p1");
    assert_eq!(sent[0]["payload"], json!({"kind": "file-drop"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_the_limit_fails_before_the_check() {
    let h = hooked().await;
    let camel = start_with(
        component(&h),
        "san-mateo:hub?operation=webhook&maxBodySize=8",
    )
    .await
    .unwrap();
    let err = send(&camel, signed_event(r#"{"installation":{"id":77}}"#))
        .await
        .unwrap_err();
    stop(camel).await;
    assert!(matches!(err, CamelError::StreamLimitExceeded(_)), "{err:?}");
    assert!(forwards(&h).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_options_and_bad_operations_fail_at_route_start() {
    let h = hooked().await;
    for uri in [
        "san-mateo:hub?operation=webhook&path=/x",
        "san-mateo:hub?operation=webhook&method=POST",
        "san-mateo:hub?operation=webhook&retries=1",
        "san-mateo:hub?operation=webhook&retryOn=500",
        "san-mateo:hub?operation=webhook&baseUrlOverride=https://x.example.com",
        "san-mateo:hub?operation=webhook&allowHeaderOverrides=true",
        "san-mateo:hub?operation=webhook&retryNonIdempotent=true",
        "san-mateo:hub?operation=webhook&throwExceptionOnFailure=false",
        "san-mateo:hub?operation=delete",
    ] {
        let err = component(&h).endpoint_options(uri).unwrap_err();
        assert!(matches!(err, CamelError::InvalidUri(_)), "{uri}: {err:?}");
        // camel-core wraps the error when it adds the route.
        let Err(err) = start_with(component(&h), uri).await else {
            panic!("{uri} started");
        };
        assert!(err.to_string().contains("operation"), "{uri}: {err}");
    }
    // The default operation is the proxy.
    let options = component(&h).endpoint_options("san-mateo:hub").unwrap();
    assert_eq!(options.operation, san_mateo_camel::Operation::Proxy);
    let options = component(&h)
        .endpoint_options("san-mateo:hub?operation=webhook")
        .unwrap();
    assert_eq!(options.operation, san_mateo_camel::Operation::Webhook);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_webhook_header_fails_validation() {
    let h = hooked().await;
    let camel = start_with(component(&h), "san-mateo:hub?operation=webhook")
        .await
        .unwrap();
    let mut m = signed_event("{}");
    m.set_header(
        format!("{HEADER_WEBHOOK_PREFIX}X-Bad"),
        CamelValue::String("a\nb".to_owned()),
    );
    let err = send(&camel, m).await.unwrap_err();
    stop(camel).await;
    assert!(matches!(err, CamelError::ValidationError(_)), "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_url_check_gets_the_challenge_text() {
    let h = hooked().await;
    let camel = start_with(component(&h), "san-mateo:check?operation=webhook")
        .await
        .unwrap();
    let ex = send(
        &camel,
        Message::new(Body::Text(
            r#"{"type":"url_verification","challenge":"abc123"}"#.to_owned(),
        )),
    )
    .await
    .unwrap();
    stop(camel).await;
    let reply = ex.output.as_ref().unwrap_or(&ex.input);
    assert_eq!(reply.body, Body::Text("abc123".to_owned()));
    assert!(forwards(&h).await.is_empty());
}

/// Returns a new random secret text. `CodeQL`
/// (`rust/hard-coded-cryptographic-value`) reports a secret in the source.
fn random_secret() -> String {
    rand::random::<u128>().to_string()
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
