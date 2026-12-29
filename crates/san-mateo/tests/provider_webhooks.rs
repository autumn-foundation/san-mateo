//! The inbound webhook blocks of the built-in providers. Each test sends
//! what the docs of the provider say that it sends.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::BTreeMap;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use common::{Harness, harness_with_catalog, webhooks_sent};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{Credentials, ImportConnection, NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

/// The built-in catalog text.
const BUILTIN: &str = include_str!("../providers/providers.yaml");

/// The Unix time of the test clock, in seconds.
fn now() -> i64 {
    common::start().timestamp()
}

fn hmac_hex(secret: &str, data: &str) -> String {
    san_mateo::webhook::sign(secret, data.as_bytes())
}

fn hmac_base64(secret: &str, data: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(hex::decode(hmac_hex(secret, data)).unwrap())
}

/// A harness with one integration `it` of `provider`.
async fn harness(provider: &str, webhook_secret: Option<&str>, unverified: bool) -> Harness {
    let h = harness_with_catalog(Registry::new(), BUILTIN);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "it".to_owned(),
                provider: provider.to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                webhook_secret: webhook_secret.map(Secret::new),
                allow_unverified_webhooks: unverified,
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h
}

async fn connect(h: &Harness, id: &str, credentials: Credentials, config: Value, metadata: Value) {
    let (Value::Object(connection_config), Value::Object(metadata)) = (config, metadata) else {
        panic!("objects only");
    };
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                provider_config_key: "it".to_owned(),
                connection_id: Some(id.to_owned()),
                credentials,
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

fn oauth() -> Credentials {
    Credentials::OAuth2(OAuth2Credentials {
        access_token: "at".into(),
        refresh_token: None,
        expires_at: None,
        raw: json!({}),
    })
}

fn api_key() -> Credentials {
    Credentials::ApiKey {
        api_key: Secret::new("key"),
    }
}

/// The reply of the webhook route.
#[derive(Debug, PartialEq, Eq)]
struct Reply {
    status: StatusCode,
    content_type: Option<String>,
    body: String,
}

async fn post(h: &Harness, query: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/webhook/dev/it{query}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let content_type = res
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    Reply {
        status,
        content_type,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

async fn status(h: &Harness, query: &str, headers: &[(&str, &str)], body: &str) -> StatusCode {
    post(h, query, headers, body).await.status
}

/// The connection ids and the unverified flags of the forward events.
async fn forwards(h: &Harness) -> Vec<(Option<String>, bool)> {
    h.san.flush().await;
    webhooks_sent(h)
        .into_iter()
        .filter(|w| w["type"] == "forward")
        .map(|w| {
            (
                w["connectionId"].as_str().map(str::to_owned),
                w["unverified"] == json!(true),
            )
        })
        .collect()
}

fn to(id: &str) -> (Option<String>, bool) {
    (Some(id.to_owned()), false)
}

/// The explain of the same request: the mode and the event type.
async fn explain(
    h: &Harness,
    query: &[(&str, &str)],
    headers: &[(&str, &str)],
    body: &str,
) -> Value {
    let pairs = |p: &[(&str, &str)]| -> BTreeMap<String, String> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let request = san_mateo::InboundRequest {
        headers: pairs(headers),
        query: pairs(query),
        body: body.as_bytes().to_vec(),
    };
    serde_json::to_value(h.san.explain_webhook("dev", "it", &request).await.unwrap()).unwrap()
}

#[tokio::test]
async fn notion_events_go_to_the_workspace() {
    let token = common::random_secret();
    let h = harness("notion", Some(&token), false).await;
    connect(&h, "c1", oauth(), json!({"workspace_id": "w1"}), json!({})).await;
    connect(&h, "c2", oauth(), json!({"workspace_id": "w2"}), json!({})).await;
    let body = r#"{"id":"e1","workspace_id":"w1","type":"page.created","entity":{"id":"p"}}"#;
    let sig = format!("sha256={}", hmac_hex(&token, body));
    let headers = [("x-notion-signature", sig.as_str())];
    assert_eq!(status(&h, "", &headers, body).await, StatusCode::OK);
    assert_eq!(forwards(&h).await, vec![to("c1")]);
    assert_eq!(
        explain(&h, &[], &headers, body).await["event_type"],
        "page.created"
    );
    let changed = body.replace("w1", "w2");
    assert_eq!(
        status(&h, "", &headers, &changed).await,
        StatusCode::UNAUTHORIZED
    );
}

/// Notion sends its setup token before a secret can exist. It gets to the
/// product only while the integration allows unverified webhooks.
#[tokio::test]
async fn the_notion_setup_token_reaches_the_product_during_the_setup() {
    let body = r#"{"verification_token":"secret_abc"}"#;
    let closed = harness("notion", None, false).await;
    assert_eq!(
        status(&closed, "", &[], body).await,
        StatusCode::UNAUTHORIZED
    );
    let open = harness("notion", None, true).await;
    assert_eq!(status(&open, "", &[], body).await, StatusCode::OK);
    open.san.flush().await;
    let sent = webhooks_sent(&open);
    let event = sent.iter().find(|w| w["type"] == "forward").unwrap();
    assert_eq!(event["payload"]["verification_token"], "secret_abc");
}

#[tokio::test]
async fn linear_events_are_fresh_for_one_minute() {
    let secret = common::random_secret();
    let h = harness("linear", Some(&secret), false).await;
    connect(
        &h,
        "c1",
        oauth(),
        json!({"organizationId": "o1"}),
        json!({}),
    )
    .await;
    let body = |ms: i64| {
        json!({"action": "create", "type": "Comment", "organizationId": "o1", "webhookTimestamp": ms})
            .to_string()
    };
    let sent = now() * 1000;
    for (ms, want) in [
        (sent, StatusCode::OK),
        (sent - 60_000, StatusCode::OK),
        (sent - 60_001, StatusCode::UNAUTHORIZED),
        (sent + 60_001, StatusCode::UNAUTHORIZED),
        // A time in seconds is not a time in milliseconds.
        (sent / 1000, StatusCode::UNAUTHORIZED),
    ] {
        let b = body(ms);
        let sig = hmac_hex(&secret, &b);
        // The time header is not signed. A new one does not help a replay.
        let headers = [
            ("linear-signature", sig.as_str()),
            ("linear-timestamp", &sent.to_string()),
            ("linear-event", "Comment"),
        ];
        assert_eq!(status(&h, "", &headers, &b).await, want, "{ms}");
    }
    assert_eq!(forwards(&h).await, vec![to("c1"), to("c1")]);
    // No time at all is not fresh.
    let b = r#"{"organizationId":"o1"}"#;
    let sig = hmac_hex(&secret, b);
    assert_eq!(
        status(&h, "", &[("linear-signature", &sig)], b).await,
        StatusCode::UNAUTHORIZED
    );
}

/// Each Zendesk account makes its own webhook with its own secret.
#[tokio::test]
async fn zendesk_uses_the_secret_of_the_connection() {
    let (one, two) = (common::random_secret(), common::random_secret());
    let h = harness("zendesk", None, false).await;
    for (id, secret) in [("c1", &one), ("c2", &two)] {
        connect(
            &h,
            id,
            oauth(),
            json!({"subdomain": id}),
            json!({"webhookSecret": secret}),
        )
        .await;
    }
    let body = r#"{"type":"zen:event-type:ticket.created","account_id":1}"#;
    let time = "2023-11-14T22:13:20Z";
    let sig = hmac_base64(&one, &format!("{time}{body}"));
    let headers = [
        ("x-zendesk-webhook-signature", sig.as_str()),
        ("x-zendesk-webhook-signature-timestamp", time),
    ];
    assert_eq!(
        status(&h, "?connectionId=c1", &headers, body).await,
        StatusCode::OK
    );
    // The secret of one account does not open another account.
    for query in ["?connectionId=c2", "?connectionId=none", ""] {
        assert_eq!(
            status(&h, query, &headers, body).await,
            StatusCode::UNAUTHORIZED,
            "{query}"
        );
    }
    assert_eq!(forwards(&h).await, vec![to("c1")]);
    // Old, but signed.
    let old = "2023-11-14T22:08:19Z";
    let sig = hmac_base64(&one, &format!("{old}{body}"));
    let headers = [
        ("x-zendesk-webhook-signature", sig.as_str()),
        ("x-zendesk-webhook-signature-timestamp", old),
    ];
    assert_eq!(
        status(&h, "?connectionId=c1", &headers, body).await,
        StatusCode::UNAUTHORIZED
    );
}

/// With no secret on the connection, the secret of the integration counts.
#[tokio::test]
async fn a_connection_with_no_secret_uses_the_integration_secret() {
    let secret = common::random_secret();
    let h = harness("stripe", Some(&secret), false).await;
    connect(&h, "c1", api_key(), json!({}), json!({})).await;
    let body = r#"{"id":"evt_1","type":"charge.succeeded"}"#;
    let t = now();
    let header = format!("t={t},v1={}", hmac_hex(&secret, &format!("{t}.{body}")));
    assert_eq!(
        status(
            &h,
            "?connectionId=c1",
            &[("stripe-signature", &header)],
            body
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(forwards(&h).await, vec![to("c1")]);
}

#[tokio::test]
async fn stripe_takes_any_v1_signature_and_only_v1() {
    let (secret, other) = (common::random_secret(), common::random_secret());
    let h = harness("stripe", Some(&secret), false).await;
    let body = r#"{"id":"evt_1","type":"charge.succeeded"}"#;
    let t = now();
    let good = hmac_hex(&secret, &format!("{t}.{body}"));
    let bad = hmac_hex(&other, &format!("{t}.{body}"));
    let old = t - 301;
    let old_sig = hmac_hex(&secret, &format!("{old}.{body}"));
    for (header, want) in [
        (format!("t={t},v1={good}"), StatusCode::OK),
        // Two active secrets while a secret rolls.
        (format!("t={t},v1={bad},v1={good}"), StatusCode::OK),
        (
            format!("t={t},v1={good},v0={bad},secret=whsec_x,payload=ab"),
            StatusCode::OK,
        ),
        (format!("t={t},v1={bad}"), StatusCode::UNAUTHORIZED),
        // A downgrade: the good value in another scheme.
        (format!("t={t},v0={good}"), StatusCode::UNAUTHORIZED),
        (format!("v1={good}"), StatusCode::UNAUTHORIZED),
        (format!("t={t}"), StatusCode::UNAUTHORIZED),
        (format!("t={old},v1={old_sig}"), StatusCode::UNAUTHORIZED),
        // Two times: the check must not sign one and age the other.
        (
            format!("t={t},t={old},v1={old_sig}"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            format!("t={old},t={t},v1={old_sig}"),
            StatusCode::UNAUTHORIZED,
        ),
        (good.clone(), StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(
            status(&h, "", &[("stripe-signature", &header)], body).await,
            want
        );
    }
}

#[tokio::test]
async fn discord_checks_ed25519_and_replies_with_204() {
    let seed: [u8; 32] = rand::random();
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let public = hex::encode(pair.public_key().as_ref());
    let h = harness("discord", Some(&public), false).await;
    let time = now().to_string();
    let sign = |time: &str, body: &str| hex::encode(pair.sign(format!("{time}{body}").as_bytes()));
    let empty = Reply {
        status: StatusCode::NO_CONTENT,
        content_type: None,
        body: String::new(),
    };

    let ping = r#"{"version":1,"application_id":"1","type":0}"#;
    let sig = sign(&time, ping);
    let headers = [
        ("x-signature-ed25519", sig.as_str()),
        ("x-signature-timestamp", &time),
    ];
    assert_eq!(post(&h, "", &headers, ping).await, empty);
    assert_eq!(forwards(&h).await, vec![]);

    let event =
        r#"{"version":1,"application_id":"1","type":1,"event":{"type":"APPLICATION_AUTHORIZED"}}"#;
    // Discord sends wrong signatures on purpose and wants a 401.
    assert_eq!(
        status(&h, "", &headers, event).await,
        StatusCode::UNAUTHORIZED
    );
    let sig = sign(&time, event);
    let headers = [
        ("x-signature-ed25519", sig.as_str()),
        ("x-signature-timestamp", &time),
    ];
    assert_eq!(post(&h, "", &headers, event).await, empty);
    assert_eq!(forwards(&h).await, vec![(None, false)]);
    let e = explain(&h, &[], &headers, event).await;
    assert_eq!(e["signature"]["mode"], "ed25519");
    assert_eq!(e["event_type"], "APPLICATION_AUTHORIZED");
}

#[tokio::test]
async fn microsoft_validates_the_url_and_checks_each_client_state() {
    let secret = common::random_secret();
    let h = harness("microsoft", None, false).await;
    connect(
        &h,
        "c1",
        oauth(),
        json!({}),
        json!({"webhookSecret": secret}),
    )
    .await;
    // The token has escapes in the URL. The reply is the plain text.
    let reply = post(
        &h,
        "?connectionId=c1&validationToken=Validation%3A+a%2Fb%3C",
        &[],
        "",
    )
    .await;
    assert_eq!(
        reply,
        Reply {
            status: StatusCode::OK,
            content_type: Some("text/plain; charset=utf-8".to_owned()),
            body: "Validation: a/b<".to_owned(),
        }
    );
    let item = |state: &str| json!({"subscriptionId": "s", "clientState": state});
    let bare = json!({"subscriptionId": "s"});
    for (value, want) in [
        (json!([item(&secret)]), StatusCode::OK),
        (json!([item(&secret), item(&secret)]), StatusCode::OK),
        (json!([item(&secret), item("x")]), StatusCode::UNAUTHORIZED),
        (json!([item("x"), item(&secret)]), StatusCode::UNAUTHORIZED),
        (json!([item(&secret), bare]), StatusCode::UNAUTHORIZED),
        (json!([bare]), StatusCode::UNAUTHORIZED),
        (json!([]), StatusCode::UNAUTHORIZED),
        (json!("x"), StatusCode::UNAUTHORIZED),
    ] {
        let body = json!({ "value": value }).to_string();
        let got = status(&h, "?connectionId=c1", &[], &body).await;
        assert_eq!(got, want);
    }
    assert_eq!(forwards(&h).await, vec![to("c1"), to("c1")]);
}

#[tokio::test]
async fn sentry_events_go_to_the_installation() {
    let secret = common::random_secret();
    let h = harness("sentry", Some(&secret), false).await;
    for (id, uuid) in [("c1", "u1"), ("c2", "u2")] {
        connect(
            &h,
            id,
            oauth(),
            json!({"installation_uuid": uuid}),
            json!({}),
        )
        .await;
    }
    let body = r#"{"action":"created","installation":{"uuid":"u2"},"data":{}}"#;
    let sig = hmac_hex(&secret, body);
    let headers = [
        ("sentry-hook-signature", sig.as_str()),
        ("sentry-hook-resource", "issue"),
        // Sentry does not sign the time, so an old time changes nothing.
        ("sentry-hook-timestamp", "1"),
    ];
    assert_eq!(status(&h, "", &headers, body).await, StatusCode::OK);
    assert_eq!(forwards(&h).await, vec![to("c2")]);
    assert_eq!(
        explain(&h, &[], &headers, body).await["event_type"],
        "issue"
    );
    let changed = body.replace("u2", "u1");
    assert_eq!(
        status(&h, "", &headers, &changed).await,
        StatusCode::UNAUTHORIZED
    );
}

/// Each bot is a connection with its own `secret_token`.
#[tokio::test]
async fn telegram_updates_need_the_secret_of_the_bot() {
    let (one, two) = (common::random_secret(), common::random_secret());
    let h = harness("telegram", None, false).await;
    for (id, secret) in [("c1", &one), ("c2", &two)] {
        connect(
            &h,
            id,
            api_key(),
            json!({}),
            json!({"webhookSecret": secret}),
        )
        .await;
    }
    let body = r#"{"update_id":1,"message":{"text":"hi"}}"#;
    let headers = [("x-telegram-bot-api-secret-token", one.as_str())];
    assert_eq!(
        status(&h, "?connectionId=c1", &headers, body).await,
        StatusCode::OK
    );
    for query in ["?connectionId=c2", "?connectionId=none", ""] {
        assert_eq!(
            status(&h, query, &headers, body).await,
            StatusCode::UNAUTHORIZED,
            "{query}"
        );
    }
    assert_eq!(
        status(&h, "?connectionId=c1", &[], body).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(forwards(&h).await, vec![to("c1")]);
}
