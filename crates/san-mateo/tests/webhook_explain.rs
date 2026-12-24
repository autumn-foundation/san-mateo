//! Webhook explain: what San Mateo would do with an inbound provider
//! webhook, with no forward and no handler. ADR 0035.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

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
    CheckVerdict, Credentials, ImportConnection, InboundReply, InboundRequest, NewIntegration,
    Registry, Result, RoutedBy, Secret, SignatureMode, SyncContext, SyncFunction, SyncSpec,
    WebhookExplain, WebhookOutcome,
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
        challenge:
            pointer: /type
            equals: url_verification
            reply: /challenge
plain:
    display_name: Plain
    auth_mode: OAUTH2
    authorization_url: https://plain.example.com/authorize
    token_url: https://plain.example.com/token
authy:
    display_name: Authy
    auth_mode: OAUTH2
    authorization_url: https://authy.example.com/authorize
    token_url: https://authy.example.com/token
    inbound_webhook:
        event_type:
            header: authorization
";

static HUB_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);
static CHAT_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);
const SHARED: &str = "conn-shared-secret";

/// A sync that records each webhook that it gets.
struct Listener {
    seen: Arc<Mutex<Vec<Value>>>,
}

#[async_trait]
impl SyncFunction for Listener {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "listen-issues".to_owned(),
            integration: "hub".to_owned(),
            models: vec!["Event".to_owned()],
            frequency: Duration::from_secs(3600),
            auto_start: false,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        Ok(())
    }

    fn webhook_subscriptions(&self) -> Vec<String> {
        vec!["issues".to_owned()]
    }

    async fn on_webhook(&self, _ctx: &SyncContext, payload: Value) -> Result<()> {
        self.seen.lock().unwrap().push(payload);
        Ok(())
    }
}

async fn setup() -> (Harness, Arc<Mutex<Vec<Value>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let registry = Registry::new().sync(Listener { seen: seen.clone() });
    let h = harness_with_catalog(registry, CATALOG);
    for (key, secret) in [
        ("hub", Some(HUB_SECRET.as_str())),
        ("chat", Some(CHAT_SECRET.as_str())),
        ("plain", None),
        ("authy", None),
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
    add(&h, "hub", "c1", json!({"installation_id": 77}), json!({})).await;
    add(&h, "hub", "c2", json!({"installation_id": 78}), json!({})).await;
    add(
        &h,
        "plain",
        "p1",
        json!({}),
        json!({"webhookSecret": SHARED}),
    )
    .await;
    add(&h, "plain", "p2", json!({}), json!({})).await;
    (h, seen)
}

async fn add(h: &Harness, key: &str, id: &str, config: Value, metadata: Value) {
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

async fn forwards(h: &Harness) -> usize {
    h.san.flush().await;
    webhooks_sent(h)
        .into_iter()
        .filter(|w| w["type"] == "forward")
        .count()
}

/// What `receive_webhook` did, in the words of the explain.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Accepted {
        connections: Vec<String>,
        unverified: bool,
        handlers: usize,
        event_type: Option<String>,
    },
    Challenge(String),
    Rejected(String),
}

fn predicted(e: &WebhookExplain) -> Seen {
    match e.outcome {
        WebhookOutcome::Accepted => Seen::Accepted {
            connections: e
                .connections
                .iter()
                .filter_map(|c| c.connection_id.clone())
                .collect(),
            unverified: e.connections.iter().any(|c| c.unverified),
            handlers: e.connections.iter().map(|c| c.handlers.len()).sum(),
            event_type: e.event_type.clone(),
        },
        WebhookOutcome::Challenge => Seen::Challenge(e.challenge.clone().unwrap()),
        WebhookOutcome::Rejected => Seen::Rejected(e.refusal.as_ref().unwrap().code.clone()),
    }
}

fn observed(r: san_mateo::Result<InboundReply>) -> Seen {
    match r {
        Ok(InboundReply::Accepted(r)) => Seen::Accepted {
            connections: r.connections,
            unverified: r.unverified,
            handlers: r.handlers,
            event_type: r.event_type,
        },
        Ok(InboundReply::Challenge(c)) => Seen::Challenge(c),
        Err(e) => Seen::Rejected(e.code().to_owned()),
    }
}

/// Each case: (integration, request).
fn cases() -> Vec<(&'static str, InboundRequest)> {
    let routed = r#"{"action":"opened","installation":{"id":77}}"#;
    let wrong = format!(
        "sha256={}",
        san_mateo::webhook::sign(&common::random_secret(), routed.as_bytes())
    );
    let now = common::start().timestamp().to_string();
    let old = (common::start().timestamp() - 3_600).to_string();
    let check = r#"{"type":"url_verification","challenge":"abc"}"#;
    vec![
        (
            "hub",
            request(
                &[
                    ("x-hub-signature-256", &hub_sig(routed)),
                    ("x-hub-event", "issues"),
                ],
                &[],
                routed,
            ),
        ),
        (
            "hub",
            request(&[("x-hub-signature-256", &wrong)], &[], routed),
        ),
        ("hub", request(&[], &[], routed)),
        (
            "hub",
            request(
                &[("x-hub-signature-256", &hub_sig(routed))],
                &[("connectionId", "nobody")],
                routed,
            ),
        ),
        (
            "hub",
            request(
                &[("x-hub-signature-256", &hub_sig("{}"))],
                &[("connectionId", "c2")],
                "{}",
            ),
        ),
        (
            "chat",
            request(
                &[
                    ("x-chat-signature", &chat_sig(&now, check)),
                    ("x-chat-time", &now),
                ],
                &[],
                check,
            ),
        ),
        (
            "chat",
            request(
                &[
                    ("x-chat-signature", &chat_sig(&old, "{}")),
                    ("x-chat-time", &old),
                ],
                &[],
                "{}",
            ),
        ),
        (
            "plain",
            request(
                &[("x-san-mateo-webhook-secret", SHARED)],
                &[("connectionId", "p1")],
                "not json",
            ),
        ),
        (
            "plain",
            request(
                &[("x-san-mateo-webhook-secret", "guess")],
                &[("connectionId", "p1")],
                "{}",
            ),
        ),
        ("plain", request(&[], &[("connectionId", "p2")], "{}")),
        ("plain", request(&[], &[("connectionId", "nobody")], "{}")),
        ("plain", request(&[], &[], "{}")),
    ]
}

#[tokio::test]
async fn the_explain_gives_the_result_of_the_real_receive() {
    let (h, _) = setup().await;
    for allow in [false, true] {
        for key in ["hub", "chat", "plain", "authy"] {
            h.san
                .update_integration(
                    "dev",
                    key,
                    san_mateo::IntegrationPatch {
                        allow_unverified_webhooks: Some(allow),
                        ..san_mateo::IntegrationPatch::default()
                    },
                )
                .await
                .unwrap();
        }
        for (n, (key, req)) in cases().into_iter().enumerate() {
            let explain = h.san.explain_webhook("dev", key, &req).await.unwrap();
            let real = h.san.receive_webhook("dev", key, req).await;
            assert_eq!(
                predicted(&explain),
                observed(real),
                "case {n} ({key}, allow {allow}): {explain:?}"
            );
        }
    }
}

#[tokio::test]
async fn the_explain_sends_nothing_and_runs_no_handler() {
    let (h, seen) = setup().await;
    let before = forwards(&h).await;
    for (key, req) in cases() {
        h.san.explain_webhook("dev", key, &req).await.unwrap();
    }
    assert_eq!(forwards(&h).await, before, "no forward event");
    assert!(seen.lock().unwrap().is_empty(), "no handler ran");
}

#[tokio::test]
async fn the_explain_shows_the_facts_of_each_check() {
    let (h, _) = setup().await;
    let (_, signed) = cases().remove(0);
    let e = h.san.explain_webhook("dev", "hub", &signed).await.unwrap();
    assert_eq!(e.outcome, WebhookOutcome::Accepted);
    assert!(e.body_json);
    assert_eq!(e.routed_by, Some(RoutedBy::Payload));
    let sig = e.signature.unwrap();
    assert_eq!(sig.mode, SignatureMode::Hmac);
    assert!(sig.secret_set && sig.signature_present && sig.signature_valid && sig.fresh);
    assert_eq!(sig.check, CheckVerdict::Verified);
    assert_eq!(e.connections.len(), 1);
    assert_eq!(e.connections[0].connection_id.as_deref(), Some("c1"));
    assert_eq!(e.connections[0].handlers, vec!["listen-issues"]);
    assert!(
        e.connections[0].check.is_none(),
        "the integration check covers it"
    );

    // A wrong signature: the refusal, and no routing.
    let (_, wrong) = cases().remove(1);
    let e = h.san.explain_webhook("dev", "hub", &wrong).await.unwrap();
    assert_eq!(e.outcome, WebhookOutcome::Rejected);
    let refusal = e.refusal.unwrap();
    assert_eq!(refusal.code, "invalid_webhook_signature");
    let sig = e.signature.unwrap();
    assert!(sig.signature_present && !sig.signature_valid);
    assert_eq!(sig.check, CheckVerdict::Reject);
    assert_eq!(e.routed_by, None);
    assert!(e.connections.is_empty());

    // A stale timed signature: valid, but not fresh.
    let (_, stale) = cases().remove(6);
    let e = h.san.explain_webhook("dev", "chat", &stale).await.unwrap();
    let sig = e.signature.unwrap();
    assert!(sig.signature_valid && !sig.fresh);

    // A URL check.
    let (_, check) = cases().remove(5);
    let e = h.san.explain_webhook("dev", "chat", &check).await.unwrap();
    assert_eq!(e.outcome, WebhookOutcome::Challenge);
    assert_eq!(e.challenge.as_deref(), Some("abc"));

    // A wrong shared secret: the connection that fails, with its facts.
    let (_, shared) = cases().remove(8);
    let e = h
        .san
        .explain_webhook("dev", "plain", &shared)
        .await
        .unwrap();
    assert_eq!(e.outcome, WebhookOutcome::Rejected);
    assert!(e.signature.is_none());
    assert_eq!(e.routed_by, Some(RoutedBy::Query));
    let target = &e.connections[0];
    assert_eq!(target.connection_id.as_deref(), Some("p1"));
    let check = target.check.as_ref().unwrap();
    assert_eq!(check.mode, SignatureMode::SharedSecret);
    assert!(check.secret_set && check.signature_present && !check.signature_valid);
    assert_eq!(check.check, CheckVerdict::Reject);

    // A body that is not JSON.
    let (_, text) = cases().remove(7);
    let e = h.san.explain_webhook("dev", "plain", &text).await.unwrap();
    assert!(!e.body_json);
    assert_eq!(e.outcome, WebhookOutcome::Accepted);

    // No routing rule and no query: one event with no connection.
    let e = h
        .san
        .explain_webhook("dev", "plain", &request(&[], &[], "{}"))
        .await
        .unwrap();
    assert_eq!(e.routed_by, Some(RoutedBy::None));
}

#[tokio::test]
async fn an_unknown_integration_is_an_error() {
    let (h, _) = setup().await;
    let err = h
        .san
        .explain_webhook("dev", "nope", &request(&[], &[], "{}"))
        .await
        .unwrap_err();
    assert!(matches!(err, san_mateo::Error::UnknownIntegration(_)));
}

async fn post(
    h: &Harness,
    uri: &str,
    key: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {key}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_route_takes_the_provider_request_and_needs_the_list_scope() {
    let (h, seen) = setup().await;
    let body = r#"{"installation":{"id":78}}"#;
    let sig = hub_sig(body);
    let headers = [
        ("x-hub-signature-256", sig.as_str()),
        ("x-hub-event", "issues"),
    ];
    let (status, reply) = post(&h, "/explain/webhook/hub", SECRET, &headers, body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let data = &reply["data"];
    assert_eq!(data["outcome"], "accepted");
    assert_eq!(data["routed_by"], "payload");
    assert_eq!(data["signature"]["mode"], "hmac");
    assert_eq!(data["signature"]["check"], "verified");
    assert_eq!(data["connections"][0]["connection_id"], "c2");
    assert_eq!(data["connections"][0]["handlers"], json!(["listen-issues"]));
    assert_eq!(data["event_type"], "issues");
    assert!(!reply.to_string().contains(HUB_SECRET.as_str()));

    // The query goes through too.
    let (status, reply) = post(
        &h,
        "/explain/webhook/plain?connectionId=p1",
        SECRET,
        &[("x-san-mateo-webhook-secret", "guess")],
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["data"]["outcome"], "rejected");
    assert_eq!(
        reply["data"]["refusal"]["code"],
        "invalid_webhook_signature"
    );
    assert_eq!(
        reply["data"]["connections"][0]["check"]["mode"],
        "shared_secret"
    );
    assert!(!reply.to_string().contains(SHARED));

    let (status, _) = post(&h, "/explain/webhook/nope", SECRET, &[], "{}").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let proxier = h
        .san
        .create_api_key("dev", "proxier", Some(vec!["environment:proxy".into()]))
        .await
        .unwrap();
    let (status, _) = post(
        &h,
        "/explain/webhook/hub",
        proxier.secret.expose(),
        &headers,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lister = h
        .san
        .create_api_key(
            "dev",
            "lister",
            Some(vec!["environment:connections:list".into()]),
        )
        .await
        .unwrap();
    let (status, _) = post(
        &h,
        "/explain/webhook/hub",
        lister.secret.expose(),
        &headers,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(forwards(&h).await, 0, "the route sends nothing");
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_api_key_does_not_go_into_the_check() {
    // A provider that reads the event type from the authorization header.
    // The explain removes that header: it holds the API key of the caller,
    // not a provider value.
    let (h, _) = setup().await;
    h.san
        .update_integration(
            "dev",
            "authy",
            san_mateo::IntegrationPatch {
                allow_unverified_webhooks: Some(true),
                ..san_mateo::IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let (status, reply) = post(&h, "/explain/webhook/authy", SECRET, &[], "{}").await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["data"]["outcome"], "accepted");
    assert_eq!(reply["data"]["event_type"], Value::Null);
    assert!(!reply.to_string().contains(SECRET));
}

#[tokio::test]
async fn the_mcp_tool_calls_the_route() {
    let (h, seen) = setup().await;
    let body = r#"{"installation":{"id":77}}"#;
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "webhook_explain", "arguments": {
            "integration_id": "hub",
            "body": body,
            "headers": {"X-Hub-Signature-256": hub_sig(body), "x-hub-event": "push"},
            "query": {},
        }},
    });
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("authorization", format!("Bearer {SECRET}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(call.to_string()))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &v["result"];
    assert_eq!(result["isError"], false, "{v}");
    let data = &result["structuredContent"]["data"];
    assert_eq!(data["outcome"], "accepted");
    assert_eq!(data["event_type"], "push");
    assert_eq!(data["connections"][0]["connection_id"], "c1");
    assert_eq!(data["connections"][0]["handlers"], json!([]));
    assert_eq!(forwards(&h).await, 0);
    assert!(seen.lock().unwrap().is_empty());
}
