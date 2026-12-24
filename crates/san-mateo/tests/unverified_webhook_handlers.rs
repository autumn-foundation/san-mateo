//! An unverified inbound webhook and the sync webhook handlers (ADR 0010).
//!
//! `allow_unverified_webhooks` lets a webhook with no signature, or with no
//! secret to check it, go through. San Mateo sends the forward event with
//! `unverified: true`, so the product can decide. A sync `on_webhook`
//! handler gets no such flag: it gets only the body. Its records go to the
//! product as provider data. So a handler must not start for a webhook that
//! San Mateo did not check. Else an anonymous caller writes records into
//! any connection that it can name.
//!
//! Each test drives `POST /webhook/{env}/{key}` through the router with no
//! API key, as the attacker does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::LazyLock;

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Harness, SECRET, harness_with_catalog, webhooks_sent};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{
    ConnectionKey, Credentials, ImportConnection, IntegrationPatch, NewIntegration, RecordsRequest,
    Registry, Result, Secret, SyncContext, SyncFunction, SyncSpec,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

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
plain:
    display_name: Plain
    auth_mode: OAUTH2
    authorization_url: https://plain.example.com/authorize
    token_url: https://plain.example.com/token
";

static HUB_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);

/// A sentinel that the attacker puts in the body. It is not a real value.
const FORGED: &str = "sentinel-forged-event";

/// A sync that saves each webhook body as a record.
struct Saver {
    integration: &'static str,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
}

#[async_trait]
impl SyncFunction for Saver {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: format!("save-{}", self.integration),
            integration: self.integration.to_owned(),
            models: vec!["Event".to_owned()],
            frequency: Duration::from_secs(3600),
            auto_start: false,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        Ok(())
    }

    fn webhook_subscriptions(&self) -> Vec<String> {
        vec!["*".to_owned()]
    }

    async fn on_webhook(&self, ctx: &SyncContext, payload: Value) -> Result<()> {
        self.seen
            .lock()
            .unwrap()
            .push((ctx.connection().connection_id.clone(), payload.clone()));
        ctx.batch_save("Event", vec![json!({"id": "e1", "payload": payload})])
            .await?;
        Ok(())
    }
}

type Seen = Arc<Mutex<Vec<(String, Value)>>>;

/// Two integrations that allow unverified webhooks, and one victim
/// connection in each. `hub` has a provider signature and an integration
/// secret. `plain` has no provider signature, and the victim connection has
/// no `webhookSecret`.
async fn setup() -> (Harness, Seen) {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let registry = Registry::new()
        .sync(Saver {
            integration: "hub",
            seen: seen.clone(),
        })
        .sync(Saver {
            integration: "plain",
            seen: seen.clone(),
        });
    let h = harness_with_catalog(registry, CATALOG);
    for (key, secret) in [("hub", Some(HUB_SECRET.as_str())), ("plain", None)] {
        h.san
            .create_integration(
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
        h.san
            .update_integration(
                "dev",
                key,
                IntegrationPatch {
                    allow_unverified_webhooks: Some(true),
                    ..IntegrationPatch::default()
                },
            )
            .await
            .unwrap();
        let Value::Object(connection_config) = json!({"installation_id": 77}) else {
            unreachable!()
        };
        h.san
            .import_connection(
                "dev",
                ImportConnection {
                    connection_id: Some("victim".to_owned()),
                    provider_config_key: key.to_owned(),
                    credentials: Credentials::OAuth2(OAuth2Credentials {
                        access_token: "sentinel-victim-at".into(),
                        refresh_token: None,
                        expires_at: None,
                        raw: json!({}),
                    }),
                    connection_config,
                    metadata: serde_json::Map::new(),
                    tags: BTreeMap::new(),
                    end_user: None,
                    webhook_url_override: None,
                },
            )
            .await
            .unwrap();
    }
    (h, seen)
}

async fn post(
    h: &Harness,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, String) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method("POST").uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = app
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The records of the victim connection of `key`.
async fn victim_records(h: &Harness, key: &str) -> Vec<Value> {
    h.san
        .list_records(
            "dev",
            &ConnectionKey::new(key, "victim"),
            RecordsRequest {
                model: "Event".to_owned(),
                ..RecordsRequest::default()
            },
        )
        .await
        .unwrap()
        .records
}

/// The forward events, with their `unverified` flag.
async fn forwards(h: &Harness) -> Vec<Value> {
    h.san.flush().await;
    webhooks_sent(h)
        .into_iter()
        .filter(|w| w["type"] == "forward")
        .collect()
}

/// Checks that the webhook went through, flagged, and that no handler ran
/// and no record changed.
async fn assert_flagged_and_no_handler(h: &Harness, seen: &Seen, key: &str, what: &str) {
    let sent = forwards(h).await;
    let last = sent.last().expect("a forward event");
    assert_eq!(last["unverified"], true, "{what}: the forward is flagged");
    assert!(
        seen.lock().unwrap().is_empty(),
        "{what}: a webhook handler ran on an unverified webhook"
    );
    assert!(
        victim_records(h, key).await.is_empty(),
        "{what}: the unverified webhook wrote records into the victim connection"
    );
}

#[tokio::test]
async fn an_unsigned_webhook_by_connection_id_starts_no_handler() {
    let (h, seen) = setup().await;
    let body = json!({"forged": FORGED}).to_string();
    let (status, _) = post(
        &h,
        "/webhook/dev/hub?connectionId=victim",
        &[("x-hub-event", "issues")],
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_flagged_and_no_handler(&h, &seen, "hub", "hub, by connectionId").await;
}

#[tokio::test]
async fn an_unsigned_webhook_by_routing_value_starts_no_handler() {
    let (h, seen) = setup().await;
    let body = json!({"installation": {"id": 77}, "forged": FORGED}).to_string();
    let (status, _) = post(&h, "/webhook/dev/hub", &[], &body).await;
    assert_eq!(status, StatusCode::OK);
    assert_flagged_and_no_handler(&h, &seen, "hub", "hub, by routing value").await;
}

#[tokio::test]
async fn a_signature_with_no_integration_secret_starts_no_handler() {
    let (h, seen) = setup().await;
    // The integrator clears the secret: San Mateo cannot check any signature.
    h.san
        .update_integration(
            "dev",
            "hub",
            IntegrationPatch {
                webhook_secret: Some(Secret::new("")),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let body = json!({"forged": FORGED}).to_string();
    let sig = format!(
        "sha256={}",
        san_mateo::webhook::sign(&common::random_secret(), body.as_bytes())
    );
    let (status, _) = post(
        &h,
        "/webhook/dev/hub?connectionId=victim",
        &[("x-hub-signature-256", &sig)],
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_flagged_and_no_handler(&h, &seen, "hub", "hub, no integration secret").await;
}

#[tokio::test]
async fn a_shared_secret_webhook_with_no_connection_secret_starts_no_handler() {
    let (h, seen) = setup().await;
    let body = json!({"forged": FORGED}).to_string();
    let (status, _) = post(
        &h,
        "/webhook/dev/plain?connectionId=victim",
        &[("x-san-mateo-webhook-secret", "anything")],
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_flagged_and_no_handler(&h, &seen, "plain", "plain, no connection secret").await;
}

#[tokio::test]
async fn the_explain_shows_no_handler_for_an_unverified_webhook() {
    let (h, _) = setup().await;
    let body = json!({"forged": FORGED}).to_string();
    let app = san_mateo::api::router(h.san.clone());
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/explain/webhook/hub?connectionId=victim")
                .header("authorization", format!("Bearer {SECRET}"))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    let target = &reply["data"]["connections"][0];
    assert_eq!(target["connection_id"], "victim");
    assert_eq!(target["unverified"], true);
    assert_eq!(target["handlers"], json!([]), "{reply}");
}

/// The control: a signed webhook still starts the handler. So the tests
/// above do not pass only because no handler can run.
#[tokio::test]
async fn a_signed_webhook_still_starts_the_handler() {
    let (h, seen) = setup().await;
    let body = json!({"real": "event"}).to_string();
    let sig = format!(
        "sha256={}",
        san_mateo::webhook::sign(HUB_SECRET.as_str(), body.as_bytes())
    );
    let (status, _) = post(
        &h,
        "/webhook/dev/hub?connectionId=victim",
        &[("x-hub-signature-256", &sig)],
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sent = forwards(&h).await;
    assert!(sent.last().unwrap().get("unverified").is_none());
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(victim_records(&h, "hub").await.len(), 1);
}
