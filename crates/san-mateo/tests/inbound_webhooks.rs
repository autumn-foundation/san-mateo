//! Inbound provider webhooks: signature checks, routing, URL checks,
//! forward events and webhook handlers.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::LazyLock;

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{Harness, harness_with_catalog, webhooks_sent};
use san_mateo::Store as _;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{
    Credentials, Error, ImportConnection, InboundReply, InboundRequest, IntegrationPatch,
    NewIntegration, Registry, Result, Secret, SyncContext, SyncFunction, SyncSpec,
};
use serde_json::{Value, json};

const HOOKED: &str = r"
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
chat:
    display_name: Chat
    auth_mode: OAUTH2
    authorization_url: https://chat.example.com/authorize
    token_url: https://chat.example.com/token
    inbound_webhook:
        signature:
            header: x-chat-signature
            prefix: v0=
            signed: v0:${header.x-chat-time}:${body}
            timestamp_header: x-chat-time
            tolerance_secs: 300
        routing:
            - pointer: /team_id
              connection_config: team.id
        challenge:
            pointer: /type
            equals: url_verification
            reply: /challenge
        event_type:
            pointer: /event/type
plain:
    display_name: Plain
    auth_mode: OAUTH2
    authorization_url: https://plain.example.com/authorize
    token_url: https://plain.example.com/token
";

static HUB_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);
static CHAT_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);

/// A sync that records the payloads of its webhooks.
struct Listener {
    integration: &'static str,
    subscriptions: Vec<String>,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    fail: bool,
}

#[async_trait]
impl SyncFunction for Listener {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: format!("listen-{}", self.subscriptions.join("-")),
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
        self.subscriptions.clone()
    }

    async fn on_webhook(&self, ctx: &SyncContext, payload: Value) -> Result<()> {
        assert!(!self.fail, "the handler panics");
        self.seen
            .lock()
            .unwrap()
            .push((ctx.connection().connection_id.clone(), payload.clone()));
        ctx.batch_save("Event", vec![json!({"id": "e1", "payload": payload})])
            .await?;
        Ok(())
    }
}

async fn hooked(registry: Registry) -> Harness {
    let h = harness_with_catalog(registry, HOOKED);
    for (key, secret) in [
        ("hub", Some(HUB_SECRET.as_str())),
        ("chat", Some(CHAT_SECRET.as_str())),
        ("plain", None),
    ] {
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
    }
    h
}

async fn add_connection(h: &Harness, key: &str, id: &str, config: Value, metadata: Value) {
    let (Value::Object(connection_config), Value::Object(metadata)) = (config, metadata) else {
        panic!("objects only");
    };
    h.san
        .import_connection(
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
                metadata,
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

fn request(headers: &[(&str, &str)], query: &[(&str, &str)], body: &str) -> InboundRequest {
    InboundRequest {
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_owned()))
            .collect(),
        query: query
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

fn hub_sig(body: &str) -> String {
    format!(
        "sha256={}",
        san_mateo::webhook::sign(HUB_SECRET.as_str(), body.as_bytes())
    )
}

fn chat_sig(time: &str, body: &str) -> String {
    let base = format!("v0:{time}:{body}");
    format!(
        "v0={}",
        san_mateo::webhook::sign(CHAT_SECRET.as_str(), base.as_bytes())
    )
}

async fn forwards(h: &Harness) -> Vec<Value> {
    h.san.flush().await;
    webhooks_sent(h)
        .into_iter()
        .filter(|w| w["type"] == "forward")
        .collect()
}

fn accepted(reply: InboundReply) -> san_mateo::InboundReport {
    match reply {
        InboundReply::Accepted(r) => r,
        InboundReply::Challenge(c) => panic!("a challenge: {c}"),
    }
}

#[tokio::test]
async fn a_signed_webhook_is_routed_and_forwarded() {
    let h = hooked(Registry::new()).await;
    add_connection(&h, "hub", "c1", json!({"installation_id": 77}), json!({})).await;
    add_connection(&h, "hub", "c2", json!({"installation_id": 78}), json!({})).await;
    let body = r#"{"action":"opened","installation":{"id":77}}"#;
    let r = h
        .san
        .receive_webhook(
            "dev",
            "hub",
            request(
                &[
                    ("X-Hub-Signature-256", &hub_sig(body)),
                    ("x-hub-event", "issues"),
                ],
                &[],
                body,
            ),
        )
        .await
        .unwrap();
    let report = accepted(r);
    assert_eq!(report.connections, vec!["c1"]);
    assert!(!report.unverified);
    assert_eq!(report.event_type.as_deref(), Some("issues"));
    let sent = forwards(&h).await;
    assert_eq!(
        sent,
        vec![json!({
            "from": "hub",
            "type": "forward",
            "providerConfigKey": "hub",
            "connectionId": "c1",
            "payload": {"action": "opened", "installation": {"id": 77}}
        })]
    );
    let raw = h.http.requests_to(common::HOOK);
    let last = raw.last().unwrap();
    assert_eq!(last.header_value("x-nango-webhook-unverified"), None);
    assert!(last.header_value("x-nango-hmac-sha256").is_some());
}

#[tokio::test]
async fn a_bad_signature_is_refused_even_when_unverified_is_allowed() {
    let h = hooked(Registry::new()).await;
    add_connection(&h, "hub", "c1", json!({"installation_id": 77}), json!({})).await;
    h.san
        .update_integration(
            "dev",
            "hub",
            IntegrationPatch {
                allow_unverified_webhooks: Some(true),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let body = r#"{"installation":{"id":77}}"#;
    let wrong = format!(
        "sha256={}",
        san_mateo::webhook::sign(&common::random_secret(), body.as_bytes())
    );
    let err = h
        .san
        .receive_webhook(
            "dev",
            "hub",
            request(&[("x-hub-signature-256", &wrong)], &[], body),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookRejected), "{err:?}");
    assert_eq!(err.status(), 401);
    // A signature of another body fails too.
    let err = h
        .san
        .receive_webhook(
            "dev",
            "hub",
            request(&[("x-hub-signature-256", &hub_sig("{}"))], &[], body),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookRejected));
    assert!(forwards(&h).await.is_empty());
}

#[tokio::test]
async fn an_unsigned_webhook_needs_the_integration_opt_in() {
    let h = hooked(Registry::new()).await;
    add_connection(&h, "hub", "c1", json!({"installation_id": 77}), json!({})).await;
    let body = r#"{"installation":{"id":77}}"#;
    let err = h
        .san
        .receive_webhook("dev", "hub", request(&[], &[], body))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookRejected));
    h.san
        .update_integration(
            "dev",
            "hub",
            IntegrationPatch {
                allow_unverified_webhooks: Some(true),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let report = accepted(
        h.san
            .receive_webhook("dev", "hub", request(&[], &[], body))
            .await
            .unwrap(),
    );
    assert!(report.unverified);
    let sent = forwards(&h).await;
    assert_eq!(sent[0]["unverified"], true);
    let raw = h.http.requests_to(common::HOOK);
    assert_eq!(
        raw.last()
            .unwrap()
            .header_value("x-nango-webhook-unverified"),
        Some("true")
    );
    // With no secret on the integration, a signature cannot be checked.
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
    let i = h.san.get_integration("dev", "hub").await.unwrap();
    assert!(!i.has_webhook_secret && i.allow_unverified_webhooks);
    let report = accepted(
        h.san
            .receive_webhook(
                "dev",
                "hub",
                request(&[("x-hub-signature-256", &hub_sig(body))], &[], body),
            )
            .await
            .unwrap(),
    );
    assert!(report.unverified);
}

#[tokio::test]
async fn the_connection_id_query_picks_the_connection() {
    let h = hooked(Registry::new()).await;
    add_connection(&h, "hub", "c1", json!({}), json!({})).await;
    let body = r#"{"zen":"x"}"#;
    let sig = hub_sig(body);
    for name in ["connectionId", "nangoConnectionId"] {
        let report = accepted(
            h.san
                .receive_webhook(
                    "dev",
                    "hub",
                    request(&[("x-hub-signature-256", &sig)], &[(name, "c1")], body),
                )
                .await
                .unwrap(),
        );
        assert_eq!(report.connections, vec!["c1"]);
    }
    let err = h
        .san
        .receive_webhook(
            "dev",
            "hub",
            request(
                &[("x-hub-signature-256", &sig)],
                &[("connectionId", "nope")],
                body,
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UnknownConnection(_)), "{err:?}");
    // No route matches: one event with no connection id.
    let report = accepted(
        h.san
            .receive_webhook(
                "dev",
                "hub",
                request(&[("x-hub-signature-256", &sig)], &[], body),
            )
            .await
            .unwrap(),
    );
    assert!(report.connections.is_empty());
    let sent = forwards(&h).await;
    assert_eq!(sent.len(), 3);
    assert!(sent[2].get("connectionId").is_none());
}

#[tokio::test]
async fn a_timed_signature_checks_the_age_and_answers_the_url_check() {
    let h = hooked(Registry::new()).await;
    add_connection(&h, "chat", "c1", json!({"team.id": "T1"}), json!({})).await;
    add_connection(&h, "chat", "c2", json!({"team.id": "T1"}), json!({})).await;
    add_connection(&h, "chat", "c3", json!({"team.id": "T2"}), json!({})).await;
    let now = common::start().timestamp().to_string();

    let check = r#"{"type":"url_verification","challenge":"abc123"}"#;
    let reply = h
        .san
        .receive_webhook(
            "dev",
            "chat",
            request(
                &[
                    ("x-chat-signature", &chat_sig(&now, check)),
                    ("x-chat-time", &now),
                ],
                &[],
                check,
            ),
        )
        .await
        .unwrap();
    assert_eq!(reply, InboundReply::Challenge("abc123".to_owned()));
    // A URL check with a bad signature gets no reply.
    let err = h
        .san
        .receive_webhook(
            "dev",
            "chat",
            request(
                &[("x-chat-signature", "v0=00"), ("x-chat-time", &now)],
                &[],
                check,
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookRejected));

    let body = r#"{"type":"event_callback","team_id":"T1","event":{"type":"message"}}"#;
    let report = accepted(
        h.san
            .receive_webhook(
                "dev",
                "chat",
                request(
                    &[
                        ("x-chat-signature", &chat_sig(&now, body)),
                        ("x-chat-time", &now),
                    ],
                    &[],
                    body,
                ),
            )
            .await
            .unwrap(),
    );
    assert_eq!(report.connections, vec!["c1", "c2"]);
    assert_eq!(report.event_type.as_deref(), Some("message"));

    // Six minutes later the same request is stale.
    h.clock.advance(chrono::Duration::seconds(301));
    let err = h
        .san
        .receive_webhook(
            "dev",
            "chat",
            request(
                &[
                    ("x-chat-signature", &chat_sig(&now, body)),
                    ("x-chat-time", &now),
                ],
                &[],
                body,
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::WebhookRejected));
    assert_eq!(forwards(&h).await.len(), 2);
}

#[tokio::test]
async fn a_provider_with_no_signature_uses_the_connection_secret() {
    let h = hooked(Registry::new()).await;
    add_connection(
        &h,
        "plain",
        "c1",
        json!({}),
        json!({"webhookSecret": "per-conn"}),
    )
    .await;
    add_connection(&h, "plain", "c2", json!({}), json!({})).await;
    let body = r#"{"x":1}"#;
    let ok = accepted(
        h.san
            .receive_webhook(
                "dev",
                "plain",
                request(
                    &[("x-nango-webhook-secret", "per-conn")],
                    &[("connectionId", "c1")],
                    body,
                ),
            )
            .await
            .unwrap(),
    );
    assert!(!ok.unverified);
    let ok = accepted(
        h.san
            .receive_webhook(
                "dev",
                "plain",
                request(
                    &[],
                    &[("connectionId", "c1"), ("nangoWebhookSecret", "per-conn")],
                    body,
                ),
            )
            .await
            .unwrap(),
    );
    assert!(!ok.unverified);
    for (headers, query) in [
        (
            vec![("x-nango-webhook-secret", "wrong")],
            vec![("connectionId", "c1")],
        ),
        (vec![], vec![("connectionId", "c1")]),
        (vec![], vec![("connectionId", "c2")]),
        (
            vec![("x-nango-webhook-secret", "per-conn")],
            vec![("connectionId", "nope")],
        ),
        (vec![], vec![]),
    ] {
        let err = h
            .san
            .receive_webhook("dev", "plain", request(&headers, &query, body))
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::WebhookRejected),
            "{headers:?} {query:?}"
        );
    }
    assert_eq!(forwards(&h).await.len(), 2);
}

#[tokio::test]
async fn a_body_that_is_not_json_is_a_string_payload() {
    let h = hooked(Registry::new()).await;
    let body = "token=x&team_id=T9";
    let now = common::start().timestamp().to_string();
    accepted(
        h.san
            .receive_webhook(
                "dev",
                "chat",
                request(
                    &[
                        ("x-chat-signature", &chat_sig(&now, body)),
                        ("x-chat-time", &now),
                    ],
                    &[],
                    body,
                ),
            )
            .await
            .unwrap(),
    );
    assert_eq!(forwards(&h).await[0]["payload"], json!(body));
}

#[tokio::test]
async fn subscribed_handlers_run_for_each_connection() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let registry = Registry::new()
        .sync(Listener {
            integration: "hub",
            subscriptions: vec!["issues".to_owned()],
            seen: seen.clone(),
            fail: false,
        })
        .sync(Listener {
            integration: "hub",
            subscriptions: vec!["push".to_owned()],
            seen: seen.clone(),
            fail: false,
        })
        .sync(Listener {
            integration: "hub",
            subscriptions: vec!["*".to_owned()],
            seen: Arc::new(Mutex::new(Vec::new())),
            fail: true,
        });
    let h = hooked(registry).await;
    add_connection(&h, "hub", "c1", json!({"installation_id": "5"}), json!({})).await;
    let body = r#"{"installation":{"id":5},"n":1}"#;
    let report = accepted(
        h.san
            .receive_webhook(
                "dev",
                "hub",
                request(
                    &[
                        ("x-hub-signature-256", &hub_sig(body)),
                        ("x-hub-event", "issues"),
                    ],
                    &[],
                    body,
                ),
            )
            .await
            .unwrap(),
    );
    // `issues` and `*`. The `*` handler panics: the log has it, the reply
    // does not change.
    assert_eq!(report.handlers, 2);
    h.san.flush().await;
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("c1".to_owned(), json!({"installation": {"id": 5}, "n": 1}))]
    );
    let key = san_mateo::ConnectionKey::new("hub", "c1");
    let page = h
        .san
        .list_records(
            "dev",
            &key,
            san_mateo::RecordsRequest {
                model: "Event".to_owned(),
                ..san_mateo::RecordsRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.records.len(), 1);
}

/// The payload goes to more than one place: one forward event for each
/// connection and one handler for each subscribed sync. Each gets all of
/// the payload, the last one too.
#[tokio::test]
async fn each_forward_event_and_handler_gets_the_whole_payload() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = |name: &str| Listener {
        integration: "hub",
        subscriptions: vec![name.to_owned()],
        seen: seen.clone(),
        fail: false,
    };
    let registry = Registry::new().sync(listener("push")).sync(listener("*"));
    let h = hooked(registry).await;
    for id in ["c1", "c2"] {
        add_connection(&h, "hub", id, json!({"installation_id": 9}), json!({})).await;
    }
    let body = r#"{"installation":{"id":9},"commits":[{"id":"a1"},{"id":"b2"}]}"#;
    let payload: Value = serde_json::from_str(body).unwrap();
    let report = accepted(
        h.san
            .receive_webhook(
                "dev",
                "hub",
                request(
                    &[
                        ("x-hub-signature-256", &hub_sig(body)),
                        ("x-hub-event", "push"),
                    ],
                    &[],
                    body,
                ),
            )
            .await
            .unwrap(),
    );
    assert_eq!(report.handlers, 4);
    let forwarded = forwards(&h).await;
    assert_eq!(forwarded.len(), 2);
    for event in &forwarded {
        assert_eq!(event["payload"], payload);
    }
    let mut seen = seen.lock().unwrap().clone();
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        vec![
            ("c1".to_owned(), payload.clone()),
            ("c1".to_owned(), payload.clone()),
            ("c2".to_owned(), payload.clone()),
            ("c2".to_owned(), payload),
        ]
    );
}

#[tokio::test]
async fn unknown_integrations_and_environments_fail() {
    let h = hooked(Registry::new()).await;
    let err = h
        .san
        .receive_webhook("dev", "nope", request(&[], &[], "{}"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UnknownIntegration(_)));
    assert!(
        h.san
            .receive_webhook("nope", "hub", request(&[], &[], "{}"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_webhook_secret_is_sealed_and_the_url_is_shown() {
    let h = hooked(Registry::new()).await;
    let i = h.san.get_integration("dev", "hub").await.unwrap();
    assert!(i.has_webhook_secret);
    assert!(!i.allow_unverified_webhooks);
    assert_eq!(i.webhook_url, format!("{}/webhook/dev/hub", common::SERVER));
    let row = h
        .store
        .get_integration("dev", "hub")
        .await
        .unwrap()
        .unwrap();
    let sealed = row.webhook_secret.unwrap();
    assert!(!sealed.contains(HUB_SECRET.as_str()));
    // The sealed secret of one row does not open in another row.
    let mut chat = h
        .store
        .get_integration("dev", "chat")
        .await
        .unwrap()
        .unwrap();
    chat.webhook_secret = Some(sealed);
    assert!(h.store.update_integration(chat).await.unwrap());
    let now = common::start().timestamp().to_string();
    let err = h
        .san
        .receive_webhook(
            "dev",
            "chat",
            request(
                &[
                    ("x-chat-signature", &chat_sig(&now, "{}")),
                    ("x-chat-time", &now),
                ],
                &[],
                "{}",
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Crypto), "{err:?}");
}
