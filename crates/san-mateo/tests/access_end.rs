//! A verified provider webhook that tells of an uninstall ends the access
//! of its connections. ADR 0068.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::LazyLock;

use chrono::Duration;
use common::{Harness, harness_with_catalog, webhooks_sent};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::{
    AccessEnd, Catalog, Credentials, EndUser, GrantSpec, HealthQuery, HealthState,
    ImportConnection, InboundReply, InboundReport, InboundRequest, IntegrationPatch,
    NewIntegration, Registry, Secret, WEBHOOK_ENDS_ACCESS,
};
use serde_json::{Value, json};

/// `hub` has no event time: a new install has a new installation id.
/// `chat` has one: a new install keeps the team id.
const CATALOG: &str = r"
hub:
    display_name: Hub
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    inbound_webhook:
        signature:
            header: x-hub-signature
        routing:
            - pointer: /installation/id
              connection_config: installation_id
        event_type:
            header: x-hub-event
        access_ended:
            - event: installation
              pointer: /action
              equals: deleted
chat:
    display_name: Chat
    auth_mode: OAUTH2
    authorization_url: https://chat.example.com/authorize
    token_url: https://chat.example.com/token
    inbound_webhook:
        signature:
            header: x-chat-signature
        routing:
            - pointer: /team_id
              connection_config: team.id
        event_type:
            pointer: /event/type
        access_ended:
            - event: app_uninstalled
              time_pointer: /event_time
";

static WEBHOOK_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);

async fn setup_with(option: Option<&str>, allow_unverified: bool) -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for key in ["hub", "chat"] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some("id".to_owned()),
                    client_secret: Some(Secret::new("secret")),
                    webhook_secret: Some(Secret::new(WEBHOOK_SECRET.as_str())),
                    allow_unverified_webhooks: allow_unverified,
                    custom: option
                        .map(|v| (WEBHOOK_ENDS_ACCESS.to_owned(), v.to_owned()))
                        .into_iter()
                        .collect(),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    connect(&h, "hub", "h1", json!({"installation_id": 77})).await;
    connect(&h, "hub", "h2", json!({"installation_id": 78})).await;
    connect(&h, "chat", "c1", json!({"team.id": "T1"})).await;
    connect(&h, "chat", "c2", json!({"team.id": "T1"})).await;
    connect(&h, "chat", "c3", json!({"team.id": "T2"})).await;
    h
}

async fn setup() -> Harness {
    setup_with(Some("true"), false).await
}

/// Connects or reconnects. The token has no expiry and no refresh token, so
/// no refresh can find out that it is dead.
async fn connect(h: &Harness, key: &str, id: &str, config: Value) {
    let Value::Object(connection_config) = config else {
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
                metadata: serde_json::Map::new(),
                tags: std::collections::BTreeMap::new(),
                end_user: Some(EndUser {
                    id: format!("user-{id}"),
                    ..EndUser::default()
                }),
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

fn hub(action: &str, installation: u64) -> InboundRequest {
    let body = json!({"action": action, "installation": {"id": installation}}).to_string();
    signed("x-hub-signature", &body, &[("x-hub-event", "installation")])
}

fn chat(team: &str, event_time: &Value) -> InboundRequest {
    let body = json!({
        "team_id": team,
        "event": {"type": "app_uninstalled"},
        "event_time": event_time,
    })
    .to_string();
    signed("x-chat-signature", &body, &[])
}

fn signed(header: &str, body: &str, headers: &[(&str, &str)]) -> InboundRequest {
    let signature = san_mateo::webhook::sign(WEBHOOK_SECRET.as_str(), body.as_bytes());
    let mut request = InboundRequest {
        body: body.as_bytes().to_vec(),
        ..InboundRequest::default()
    };
    request.headers.insert(header.to_owned(), signature);
    for (k, v) in headers {
        request.headers.insert((*k).to_owned(), (*v).to_owned());
    }
    request
}

/// The time of the harness clock plus `secs`, in Unix seconds.
fn at(secs: i64) -> Value {
    json!(common::start().timestamp() + secs)
}

async fn receive(h: &Harness, key: &str, request: InboundRequest) -> InboundReport {
    let reply = h.san.receive_webhook("dev", key, request).await.unwrap();
    h.san.flush().await;
    match reply {
        InboundReply::Accepted(r) => r,
        InboundReply::Challenge(c) => panic!("a challenge: {c}"),
    }
}

/// The connections that need a reconnect, sorted.
async fn dead(h: &Harness) -> Vec<String> {
    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    let mut ids: Vec<String> = report
        .attention
        .into_iter()
        .filter(|c| c.state == HealthState::Exhausted)
        .map(|c| {
            assert_eq!(c.state.next_step(), "reconnect");
            assert_eq!(c.failure_days_left, 0);
            c.connection_id
        })
        .collect();
    ids.sort();
    ids
}

fn sent(h: &Harness, kind: &str) -> Vec<Value> {
    webhooks_sent(h)
        .into_iter()
        .filter(|w| w["type"] == kind && w["operation"] != "creation")
        .collect()
}

#[tokio::test]
async fn an_uninstall_ends_each_connection_of_the_account() {
    let h = setup().await;
    assert_eq!(dead(&h).await, Vec::<String>::new());
    let report = receive(&h, "chat", chat("T1", &at(5))).await;
    assert_eq!(report.access_ended, ["c1", "c2"]);
    assert_eq!(dead(&h).await, ["c1", "c2"]);
    // The product still gets the webhook of the provider.
    assert_eq!(sent(&h, "forward").len(), 2);
    let auth = sent(&h, "auth");
    assert_eq!(auth.len(), 2);
    assert_eq!(auth[0]["operation"], "refresh");
    assert_eq!(auth[0]["success"], false);
    assert_eq!(auth[0]["error"]["type"], "provider_access_ended");
    assert_eq!(auth[0]["authMode"], "OAUTH2");
    assert_eq!(auth[0]["endUser"]["endUserId"], "user-c1");
}

#[tokio::test]
async fn a_second_delivery_sends_no_second_auth_event() {
    let h = setup().await;
    assert_eq!(
        receive(&h, "hub", hub("deleted", 77)).await.access_ended,
        ["h1"]
    );
    let again = receive(&h, "hub", hub("deleted", 77)).await;
    assert_eq!(again.access_ended, Vec::<String>::new());
    assert_eq!(dead(&h).await, ["h1"]);
    assert_eq!(sent(&h, "auth").len(), 1);
    assert_eq!(sent(&h, "forward").len(), 2);
}

#[tokio::test]
async fn an_agent_gets_a_connect_link_after_the_uninstall() {
    let h = setup().await;
    let created = h
        .san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "agent".to_owned(),
                end_user_id: "user-c1".to_owned(),
                integrations: vec![GrantIntegration::new("chat", false)],
                expires_in_ms: 3_600_000,
                max_uses: None,
                require_purpose: false,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let view = h.san.grant_view(created.token.expose()).await.unwrap();
    assert!(view.integrations[0].connected);
    receive(&h, "chat", chat("T1", &at(5))).await;
    let view = h.san.grant_view(created.token.expose()).await.unwrap();
    assert!(!view.integrations[0].connected);
    let link = view.integrations[0].connect_url.clone().unwrap();
    assert!(link.starts_with(common::GRANT_CONNECT), "{link}");
}

#[tokio::test]
async fn the_option_is_off_by_default() {
    for option in [None, Some("false")] {
        let h = setup_with(option, false).await;
        let report = receive(&h, "chat", chat("T1", &at(5))).await;
        assert_eq!(report.connections, ["c1", "c2"]);
        assert_eq!(report.access_ended, Vec::<String>::new());
        assert_eq!(dead(&h).await, Vec::<String>::new());
    }
}

#[tokio::test]
async fn a_replay_after_a_reconnect_ends_nothing() {
    let h = setup().await;
    let uninstall = chat("T1", &at(5));
    receive(&h, "chat", uninstall.clone()).await;
    h.clock.advance(Duration::seconds(60));
    connect(&h, "chat", "c1", json!({"team.id": "T1"})).await;
    assert_eq!(dead(&h).await, ["c2"]);
    let report = receive(&h, "chat", uninstall).await;
    assert_eq!(report.access_ended, Vec::<String>::new());
    assert_eq!(dead(&h).await, ["c2"]);
    // A new uninstall ends the new connection.
    let report = receive(&h, "chat", chat("T1", &at(90))).await;
    assert_eq!(report.access_ended, ["c1"]);
}

#[tokio::test]
async fn a_new_install_has_a_new_id_so_an_old_event_finds_nothing() {
    let h = setup().await;
    receive(&h, "hub", hub("deleted", 77)).await;
    connect(&h, "hub", "h1", json!({"installation_id": 90})).await;
    let report = receive(&h, "hub", hub("deleted", 77)).await;
    assert_eq!(report.connections, Vec::<String>::new());
    assert_eq!(dead(&h).await, Vec::<String>::new());
}

#[tokio::test]
async fn other_events_and_unknown_times_end_nothing() {
    let h = setup().await;
    receive(&h, "hub", hub("created", 77)).await;
    let body = json!({"action": "deleted", "installation": {"id": 77}}).to_string();
    let comment = signed(
        "x-hub-signature",
        &body,
        &[("x-hub-event", "issue_comment")],
    );
    receive(&h, "hub", comment).await;
    for time in [json!(null), json!("soon"), at(0), at(-5)] {
        receive(&h, "chat", chat("T1", &time)).await;
    }
    assert_eq!(dead(&h).await, Vec::<String>::new());
}

#[tokio::test]
async fn an_unverified_webhook_ends_nothing() {
    let h = setup_with(Some("true"), true).await;
    let mut request = chat("T1", &at(5));
    request.headers.clear();
    let report = receive(&h, "chat", request).await;
    assert!(report.unverified);
    assert_eq!(report.connections, ["c1", "c2"]);
    assert_eq!(dead(&h).await, Vec::<String>::new());
}

#[tokio::test]
async fn the_query_cannot_name_a_connection_of_another_account() {
    let h = setup().await;
    // The provider does not sign the query.
    let mut request = hub("deleted", 77);
    request
        .query
        .insert("connectionId".to_owned(), "h2".to_owned());
    let explain = h.san.explain_webhook("dev", "hub", &request).await.unwrap();
    assert_eq!(
        explain.connections[0].access_end,
        Some(AccessEnd::OtherAccount)
    );
    let report = receive(&h, "hub", request.clone()).await;
    assert_eq!(report.connections, ["h2"]);
    assert_eq!(dead(&h).await, Vec::<String>::new());
    request
        .query
        .insert("connectionId".to_owned(), "h1".to_owned());
    receive(&h, "hub", request).await;
    assert_eq!(dead(&h).await, ["h1"]);
}

#[tokio::test]
async fn a_body_with_no_account_ends_nothing() {
    let h = setup().await;
    let body = json!({"action": "deleted"}).to_string();
    let mut request = signed("x-hub-signature", &body, &[("x-hub-event", "installation")]);
    request
        .query
        .insert("connectionId".to_owned(), "h1".to_owned());
    let report = receive(&h, "hub", request).await;
    assert_eq!(report.connections, ["h1"]);
    assert_eq!(dead(&h).await, Vec::<String>::new());
}

#[tokio::test]
async fn the_explain_tells_the_decision_and_changes_nothing() {
    let h = setup().await;
    let decision = async |h: &Harness, key: &str, r: InboundRequest| {
        let e = h.san.explain_webhook("dev", key, &r).await.unwrap();
        e.connections[0].access_end
    };
    let ends = decision(&h, "chat", chat("T1", &at(5))).await;
    assert_eq!(ends, Some(AccessEnd::Ends));
    assert_eq!(json!(ends), "ends");
    let stale = decision(&h, "chat", chat("T1", &at(-5))).await;
    assert_eq!(stale, Some(AccessEnd::Stale));
    assert_eq!(decision(&h, "hub", hub("created", 77)).await, None);
    assert_eq!(dead(&h).await, Vec::<String>::new());

    let h = setup_with(None, true).await;
    let off = decision(&h, "chat", chat("T1", &at(5))).await;
    assert_eq!(off, Some(AccessEnd::Off));
    let h = setup_with(Some("true"), true).await;
    let mut request = chat("T1", &at(5));
    request.headers.clear();
    let unverified = decision(&h, "chat", request).await;
    assert_eq!(unverified, Some(AccessEnd::Unverified));
}

#[tokio::test]
async fn a_wrong_option_value_is_refused() {
    let h = setup().await;
    let custom = [(WEBHOOK_ENDS_ACCESS.to_owned(), "yes".to_owned())];
    let create = h
        .san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "hub-2".to_owned(),
                provider: "hub".to_owned(),
                custom: custom.clone().into_iter().collect(),
                ..NewIntegration::default()
            },
        )
        .await;
    let patch = h
        .san
        .update_integration(
            "dev",
            "hub",
            IntegrationPatch {
                custom: Some(custom.into_iter().collect()),
                ..IntegrationPatch::default()
            },
        )
        .await;
    for error in [create.unwrap_err(), patch.unwrap_err()] {
        assert_eq!(error.code(), "invalid_body");
        assert!(error.to_string().contains(WEBHOOK_ENDS_ACCESS), "{error}");
    }
}

/// The shapes come from the provider docs.
#[test]
fn the_builtin_catalog_knows_the_uninstall_events() {
    let catalog = Catalog::builtin().unwrap();
    for (name, event, action, time) in [
        ("github-app", "installation", Some("deleted"), None),
        ("sentry", "installation", Some("deleted"), None),
        ("slack", "app_uninstalled", None, Some("/event_time")),
    ] {
        let block = catalog.get(name).unwrap().inbound_webhook.clone().unwrap();
        let [rule] = block.access_ended.as_slice() else {
            panic!("{name}: one rule");
        };
        assert_eq!(rule.event, event, "{name}");
        assert_eq!(rule.equals.as_deref(), action, "{name}");
        assert_eq!(rule.pointer.is_some(), action.is_some(), "{name}");
        assert_eq!(rule.time_pointer.as_deref(), time, "{name}");
    }
}

/// A provider with no routing rule: only the webhook URL of the connection
/// names it.
#[tokio::test]
async fn with_no_routing_rule_the_url_names_the_connection() {
    let catalog = "solo:\n    auth_mode: OAUTH2\n    authorization_url: https://solo.example.com/a\n    token_url: https://solo.example.com/t\n    inbound_webhook:\n        signature: {header: x-solo-signature}\n        event_type: {pointer: /type}\n        access_ended: [{event: removed}]\n    proxy:\n        base_url: https://solo.example.com\n";
    let h = harness_with_catalog(Registry::new(), catalog);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "solo".to_owned(),
                provider: "solo".to_owned(),
                webhook_secret: Some(Secret::new(WEBHOOK_SECRET.as_str())),
                client_id: Some("id".to_owned()),
                custom: [(WEBHOOK_ENDS_ACCESS.to_owned(), "true".to_owned())].into(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    connect(&h, "solo", "s1", json!({})).await;
    let mut request = signed("x-solo-signature", r#"{"type":"removed"}"#, &[]);
    request
        .query
        .insert("connectionId".to_owned(), "s1".to_owned());
    assert_eq!(receive(&h, "solo", request).await.access_ended, ["s1"]);
    assert_eq!(dead(&h).await, ["s1"]);
}
