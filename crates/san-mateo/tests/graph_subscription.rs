//! `GraphSubscription` makes, renews and replaces a Microsoft Graph
//! subscription, and acts on the lifecycle notifications.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::{Harness, harness_with_catalog, start};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectionKey, Credentials, GraphSubscription, ImportConnection, InboundReply, InboundRequest,
    NewIntegration, Registry, Secret, SyncRehearsalOptions,
};
use serde_json::{Map, Value, json};

const BUILTIN: &str = include_str!("../providers/providers.yaml");
const SUBSCRIPTIONS: &str = "https://graph.microsoft.com/v1.0/subscriptions";
const NAME: &str = "graph-me-messages";

fn key() -> ConnectionKey {
    ConnectionKey::new("ms", "user 1")
}

async fn harness(secret: Option<&str>) -> Harness {
    let sync = GraphSubscription::new("ms", "me/messages", "created,updated")
        .lifetime(Duration::from_secs(48 * 3600));
    let h = harness_with_catalog(Registry::new().sync(sync), BUILTIN);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "ms".to_owned(),
                provider: "microsoft".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    connect(&h, secret).await;
    h
}

async fn connect(h: &Harness, secret: Option<&str>) {
    let metadata = secret.map_or_else(Map::new, |s| {
        Map::from_iter([("webhookSecret".to_owned(), json!(s))])
    });
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                provider_config_key: "ms".to_owned(),
                connection_id: Some("user 1".to_owned()),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at".into(),
                    refresh_token: None,
                    expires_at: None,
                    raw: json!({}),
                }),
                connection_config: Map::new(),
                metadata,
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

/// Graph gives the subscription `id` that ends `hours` after the start.
fn graph_gives(h: &Harness, method: &str, url: &str, id: &str, hours: i64) {
    let end = start() + chrono::Duration::hours(hours);
    h.http.reply(
        method,
        url,
        HttpResponse::json(
            201,
            &json!({"id": id, "expirationDateTime": end.to_rfc3339()}),
        ),
    );
}

/// The Graph calls so far: the method, the path end and the body.
fn calls(h: &Harness) -> Vec<(String, String, Value)> {
    h.http
        .requests()
        .into_iter()
        .filter_map(|r| {
            let end = r.url.strip_prefix(SUBSCRIPTIONS)?.to_owned();
            let body = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            Some((r.method, end, body))
        })
        .collect()
}

fn methods(h: &Harness) -> Vec<String> {
    calls(h)
        .into_iter()
        .map(|(m, end, _)| format!("{m} {end}"))
        .collect()
}

async fn run(h: &Harness) -> bool {
    h.san.run_sync("dev", &key(), NAME).await.unwrap().success
}

async fn lifecycle(h: &Harness, secret: &str, id: &str, event: &str) {
    let body = json!({"value": [
        {"subscriptionId": id, "clientState": secret, "lifecycleEvent": event}
    ]});
    let reply = h
        .san
        .receive_webhook(
            "dev",
            "ms",
            InboundRequest {
                query: BTreeMap::from([("connectionId".to_owned(), "user 1".to_owned())]),
                body: body.to_string().into_bytes(),
                ..InboundRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(matches!(reply, InboundReply::Accepted(_)));
    h.san.flush().await;
}

#[tokio::test]
async fn the_sync_makes_a_subscription_and_renews_it_in_the_second_half() {
    let secret = common::random_secret();
    let h = harness(Some(&secret)).await;
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s1", 48);
    assert!(run(&h).await);
    let sent = calls(&h);
    assert_eq!(sent.len(), 1);
    let body = &sent[0].2;
    assert_eq!(body["resource"], "me/messages");
    assert_eq!(body["changeType"], "created,updated");
    assert_eq!(body["clientState"], secret.as_str());
    assert_eq!(body["expirationDateTime"], "2023-11-16T22:13:20.000Z");
    let url = body["notificationUrl"].as_str().unwrap();
    assert!(url.ends_with("/webhook/dev/ms?connectionId=user%201"));
    assert_eq!(body["lifecycleNotificationUrl"], url);

    h.clock.advance(chrono::Duration::hours(23));
    assert!(run(&h).await);
    assert_eq!(calls(&h).len(), 1, "the first half needs no renewal");

    h.clock.advance(chrono::Duration::hours(1));
    graph_gives(&h, "PATCH", &format!("{SUBSCRIPTIONS}/s1"), "s1", 72);
    assert!(run(&h).await);
    let sent = calls(&h);
    assert_eq!(sent[1].0, "PATCH");
    assert_eq!(
        sent[1].2,
        json!({"expirationDateTime": "2023-11-17T22:13:20.000Z"})
    );
    // The new end counts.
    h.clock.advance(chrono::Duration::hours(12));
    assert!(run(&h).await);
    assert_eq!(calls(&h).len(), 2);
}

#[tokio::test]
async fn a_subscription_that_graph_lost_is_made_again() {
    let secret = common::random_secret();
    let h = harness(Some(&secret)).await;
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s1", 48);
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s2", 90);
    assert!(run(&h).await);
    h.http.reply(
        "PATCH",
        &format!("{SUBSCRIPTIONS}/s1"),
        HttpResponse::new(404, ""),
    );
    h.clock.advance(chrono::Duration::hours(40));
    assert!(run(&h).await);
    assert_eq!(methods(&h), ["POST ", "PATCH /s1", "POST "]);
    // The new id is in use now.
    graph_gives(&h, "PATCH", &format!("{SUBSCRIPTIONS}/s2"), "s2", 200);
    h.clock.advance(chrono::Duration::hours(40));
    assert!(run(&h).await);
    assert_eq!(methods(&h).last().unwrap(), "PATCH /s2");
}

#[tokio::test]
async fn a_new_secret_replaces_the_subscription() {
    let h = harness(Some(&common::random_secret())).await;
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s1", 48);
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s2", 48);
    assert!(run(&h).await);
    let secret = common::random_secret();
    connect(&h, Some(&secret)).await;
    h.http.reply(
        "DELETE",
        &format!("{SUBSCRIPTIONS}/s1"),
        HttpResponse::new(204, ""),
    );
    assert!(run(&h).await);
    assert_eq!(methods(&h), ["POST ", "POST ", "DELETE /s1"]);
    assert_eq!(calls(&h)[1].2["clientState"], secret.as_str());
    assert!(run(&h).await);
    assert_eq!(calls(&h).len(), 3);
}

#[tokio::test]
async fn lifecycle_notifications_renew_and_replace() {
    let secret = common::random_secret();
    let h = harness(Some(&secret)).await;
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s1", 48);
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s2", 48);
    assert!(run(&h).await);
    // Another subscription, and an event with nothing to do.
    lifecycle(&h, &secret, "other", "subscriptionRemoved").await;
    lifecycle(&h, &secret, "s1", "missed").await;
    assert_eq!(calls(&h).len(), 1);

    graph_gives(&h, "PATCH", &format!("{SUBSCRIPTIONS}/s1"), "s1", 48);
    lifecycle(&h, &secret, "s1", "reauthorizationRequired").await;
    assert_eq!(methods(&h), ["POST ", "PATCH /s1"]);

    lifecycle(&h, &secret, "s1", "subscriptionRemoved").await;
    assert_eq!(methods(&h), ["POST ", "PATCH /s1", "POST "]);
    // Graph sends the event again. The old id is not in use now.
    lifecycle(&h, &secret, "s1", "subscriptionRemoved").await;
    assert_eq!(calls(&h).len(), 3);
}

#[tokio::test]
async fn a_bad_secret_or_a_refusal_fails_the_run() {
    for secret in [None, Some("x".repeat(129))] {
        let h = harness(secret.as_deref()).await;
        assert!(!run(&h).await);
        assert!(calls(&h).is_empty());
    }
    let h = harness(Some(&common::random_secret())).await;
    h.http
        .reply("POST", SUBSCRIPTIONS, HttpResponse::new(403, "no"));
    assert!(!run(&h).await);
    // The next run tries again.
    graph_gives(&h, "POST", SUBSCRIPTIONS, "s1", 48);
    assert!(run(&h).await);
}

#[tokio::test]
async fn a_rehearsal_makes_no_subscription() {
    let h = harness(Some(&common::random_secret())).await;
    let r = h
        .san
        .rehearse_sync("dev", &key(), NAME, SyncRehearsalOptions::default())
        .await
        .unwrap();
    assert!(!r.complete);
    assert_eq!(r.blocked.len(), 1);
    assert!(calls(&h).is_empty());
}
