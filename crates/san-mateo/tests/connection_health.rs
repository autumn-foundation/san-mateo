//! The health of the connections of an environment: which connections need
//! a reconnect, a refresh or a review, worst first. ADR 0033.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Duration;
use common::*;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::store::Store as _;
use san_mateo::{
    ConnectOptions, ConnectSessionInput, Credentials, Error, GetOptions, HealthQuery, HealthState,
    ImportConnection,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

async fn import(h: &Harness, key: &str, id: &str, expires_in: Option<Duration>) {
    import_with(h, key, id, expires_in, Some("rt-health")).await;
}

async fn import_with(
    h: &Harness,
    key: &str,
    id: &str,
    expires_in: Option<Duration>,
    refresh_token: Option<&str>,
) {
    let now = now(h);
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.into()),
                provider_config_key: key.into(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at-health".into(),
                    refresh_token: refresh_token.map(Into::into),
                    expires_at: expires_in.map(|d| now + d),
                    raw: json!({}),
                }),
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

/// Sets the refresh counters of a stored connection.
async fn set_failures(h: &Harness, key: &str, id: &str, attempts: u32, exhausted: bool) {
    let mut row = h
        .store
        .get_connection("dev", key, id)
        .await
        .unwrap()
        .unwrap();
    row.refresh_attempts = attempts;
    row.refresh_exhausted = exhausted;
    row.last_refresh_failure = Some(now(h));
    h.store.update_connection(&row).await.unwrap().unwrap();
}

/// Five `crm` connections, one in each state, 31 days after the import.
async fn five_states() -> Harness {
    let h = ready().await;
    import(&h, "crm", "ok", Some(Duration::days(365))).await;
    import(&h, "crm", "idle", Some(Duration::days(365))).await;
    import(&h, "crm", "expired", Some(Duration::hours(1))).await;
    import(&h, "crm", "failing", Some(Duration::days(365))).await;
    import(&h, "crm", "dead", Some(Duration::days(365))).await;
    h.clock.advance(Duration::days(31));
    h.san
        .get_connection(
            "dev",
            &san_mateo::ConnectionKey::new("crm", "ok"),
            GetOptions::default(),
        )
        .await
        .unwrap();
    set_failures(&h, "crm", "failing", 2, false).await;
    set_failures(&h, "crm", "dead", 4, true).await;
    h
}

fn ids(h: &san_mateo::ConnectionHealth) -> Vec<(&str, HealthState)> {
    h.attention
        .iter()
        .map(|c| (c.connection_id.as_str(), c.state))
        .collect()
}

#[tokio::test]
async fn each_state_is_counted_and_the_worst_comes_first() {
    let h = five_states().await;
    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    assert_eq!(report.checked_at, now(&h));
    let c = report.counts;
    assert_eq!(
        (c.healthy, c.idle, c.expired, c.failing, c.exhausted),
        (1, 1, 1, 1, 1)
    );
    assert_eq!(
        ids(&report),
        [
            ("dead", HealthState::Exhausted),
            ("failing", HealthState::Failing),
            ("expired", HealthState::Expired),
            ("idle", HealthState::Idle),
        ]
    );
    let failing = &report.attention[1];
    assert_eq!(failing.refresh_attempts, 2);
    assert_eq!(failing.failure_days_left, 2);
    assert_eq!(failing.state.next_step(), "watch");
    assert!(failing.last_refresh_failure.is_some());
    let dead = &report.attention[0];
    assert_eq!(dead.failure_days_left, 0);
    assert_eq!(dead.state.next_step(), "reconnect");
    assert_eq!(report.attention[2].state.next_step(), "refresh");
    assert_eq!(report.attention[3].state.next_step(), "review");
    assert_eq!(report.attention[3].last_fetched_at, None);
}

#[tokio::test]
async fn with_no_idle_time_an_unread_connection_is_healthy() {
    let h = five_states().await;
    let report = h
        .san
        .connection_health(
            "dev",
            &HealthQuery {
                idle_after: None,
                ..HealthQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!((report.counts.healthy, report.counts.idle), (2, 0));
    assert_eq!(report.attention.len(), 3);
}

/// Reads a connection on day 40 and gives it new credentials on day 41.
/// The report must keep the read, so the connection is not idle.
async fn assert_reconnect_keeps_the_read(exhausted: bool) {
    let h = ready().await;
    let year = 365 * 86_400;
    let key = connect_crm(&h, "at-1", Some("rt-1"), Some(year))
        .await
        .key();
    h.clock.advance(Duration::days(40));
    let read_at = now(&h);
    h.san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap();
    h.clock.advance(Duration::days(1));
    if exhausted {
        set_failures(&h, "crm", &key.connection_id, 4, true).await;
    }

    let session = h
        .san
        .create_reconnect_session("dev", &key, ConnectSessionInput::default())
        .await
        .unwrap();
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply("at-2", Some("rt-2"), Some(year)),
    );
    let url = h
        .san
        .oauth_start(session.token.expose(), "crm", ConnectOptions::default())
        .await
        .unwrap();
    let callback = BTreeMap::from([
        ("code".to_owned(), "c2".to_owned()),
        ("state".to_owned(), query_of(&url)["state"].clone()),
    ]);
    h.san.oauth_callback(&callback).await.unwrap();

    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    assert_eq!(ids(&report), []);
    assert_eq!(report.counts.healthy, 1);
    let row = h
        .store
        .get_connection("dev", "crm", &key.connection_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.last_fetched_at, Some(read_at));
}

#[tokio::test]
async fn a_reconnect_keeps_the_last_read() {
    assert_reconnect_keeps_the_read(false).await;
}

#[tokio::test]
async fn a_reconnect_of_an_exhausted_connection_keeps_the_last_read() {
    assert_reconnect_keeps_the_read(true).await;
}

#[tokio::test]
async fn an_import_over_a_connection_keeps_the_last_read() {
    let h = ready().await;
    import(&h, "crm", "c1", None).await;
    h.clock.advance(Duration::days(40));
    h.san
        .get_connection(
            "dev",
            &san_mateo::ConnectionKey::new("crm", "c1"),
            GetOptions::default(),
        )
        .await
        .unwrap();
    import(&h, "crm", "c1", None).await;
    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    assert_eq!(ids(&report), []);
}

#[tokio::test]
async fn a_failing_connection_with_fewer_days_left_comes_first() {
    let h = ready().await;
    import(&h, "crm", "b-two-days", None).await;
    import(&h, "crm", "a-three-days", None).await;
    import(&h, "crm", "c-one-day", None).await;
    set_failures(&h, "crm", "b-two-days", 2, false).await;
    set_failures(&h, "crm", "a-three-days", 1, false).await;
    set_failures(&h, "crm", "c-one-day", 3, false).await;
    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    let order: Vec<(&str, u32)> = report
        .attention
        .iter()
        .map(|c| (c.connection_id.as_str(), c.failure_days_left))
        .collect();
    assert_eq!(
        order,
        [("c-one-day", 1), ("b-two-days", 2), ("a-three-days", 3)]
    );
}

#[tokio::test]
async fn a_token_with_no_expiry_is_never_expired() {
    let h = ready().await;
    import(&h, "crm", "forever", None).await;
    h.clock.advance(Duration::days(3_000));
    let report = h
        .san
        .connection_health(
            "dev",
            &HealthQuery {
                idle_after: None,
                ..HealthQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(report.counts.healthy, 1);
    assert!(report.attention.is_empty());
}

#[tokio::test]
async fn a_new_connection_is_not_idle() {
    let h = ready().await;
    import(&h, "crm", "fresh", None).await;
    h.clock.advance(Duration::days(29));
    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    assert_eq!(report.counts.healthy, 1);
    h.clock.advance(Duration::days(1));
    let report = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    assert_eq!(report.counts.idle, 1, "idle at 30 days");
}

#[tokio::test]
async fn the_integration_filter_and_an_empty_environment() {
    let h = five_states().await;
    import(&h, "zen", "z1", None).await;
    let report = h
        .san
        .connection_health(
            "dev",
            &HealthQuery {
                provider_config_key: Some("zen".into()),
                ..HealthQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(report.counts.healthy, 1);
    assert!(report.attention.is_empty());

    let report = h
        .san
        .connection_health("prod", &HealthQuery::default())
        .await
        .unwrap();
    let c = report.counts;
    assert_eq!(c.healthy + c.idle + c.expired + c.failing + c.exhausted, 0);
}

#[tokio::test]
async fn an_unknown_environment_is_an_error() {
    let h = ready().await;
    let err = h
        .san
        .connection_health("qa", &HealthQuery::default())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
}

#[tokio::test]
async fn the_report_writes_nothing() {
    let h = five_states().await;
    let before = h.store.get_connection("dev", "crm", "idle").await.unwrap();
    let calls = h.http.requests().len();
    h.san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    let after = h.store.get_connection("dev", "crm", "idle").await.unwrap();
    assert_eq!(before, after);
    assert_eq!(h.http.requests().len(), calls, "no provider call");
}

async fn get(h: &Harness, uri: &str, key: &str) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_route_gives_the_report_as_json() {
    let h = five_states().await;
    let (status, body) = get(&h, "/health/connections", SECRET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let data = &body["data"];
    assert_eq!(data["idle_days"], 30);
    assert_eq!(
        data["counts"],
        json!({"healthy": 1, "idle": 1, "expired": 1, "failing": 1, "lapsed": 0, "exhausted": 1})
    );
    let attention = data["attention"].as_array().unwrap();
    assert_eq!(attention.len(), 4);
    assert_eq!(attention[0]["connection_id"], "dead");
    assert_eq!(attention[0]["provider_config_key"], "crm");
    assert_eq!(attention[0]["provider"], "crm");
    assert_eq!(attention[0]["state"], "exhausted");
    assert_eq!(attention[0]["next_step"], "reconnect");
    assert_eq!(attention[1]["failure_days_left"], 2);
    assert_eq!(attention[1]["refresh_attempts"], 2);
    assert!(attention[2]["credentials_expires_at"].is_string());
    assert!(attention[3]["last_fetched_at"].is_null());
    // The reply holds no credential value.
    let text = body.to_string();
    assert!(!text.contains("at-health"), "the reply holds a token");
    assert!(!text.contains("rt-health"), "the reply holds a token");
}

/// `(connection_id, state, next_step)` of each item of the route.
async fn steps(h: &Harness) -> Vec<(String, String, String)> {
    let (status, body) = get(h, "/health/connections", SECRET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    body["data"]["attention"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                text(&c["connection_id"]),
                text(&c["state"]),
                text(&c["next_step"]),
            )
        })
        .collect()
}

/// No read can renew an expired token with no refresh token. Only the end
/// user can, so the report asks for a reconnect. (#216)
#[tokio::test]
async fn an_expired_token_with_no_refresh_token_asks_for_a_reconnect() {
    let h = ready().await;
    let hour = Some(Duration::hours(1));
    import_with(&h, "crm", "none", hour, None).await;
    import_with(&h, "crm", "empty", hour, Some("")).await;
    import(&h, "crm", "renewable", hour).await;
    import(&h, "crm", "failing", hour).await;
    import(&h, "crm", "dead", hour).await;
    set_failures(&h, "crm", "failing", 2, false).await;
    set_failures(&h, "crm", "dead", 4, true).await;
    assert_eq!(steps(&h).await.len(), 2, "no token is expired yet");

    h.clock.advance(Duration::hours(2));
    let want = [
        ("dead", "exhausted", "reconnect"),
        ("empty", "lapsed", "reconnect"),
        ("none", "lapsed", "reconnect"),
        ("failing", "failing", "watch"),
        ("renewable", "expired", "refresh"),
    ]
    .map(|(id, state, step)| (id.to_owned(), state.to_owned(), step.to_owned()));
    assert_eq!(steps(&h).await, want);
    let (_, body) = get(&h, "/health/connections", SECRET).await;
    assert_eq!(
        body["data"]["counts"],
        json!({"healthy": 0, "idle": 0, "expired": 1, "failing": 1, "lapsed": 2, "exhausted": 1})
    );

    // The reconnect is the step that works.
    import(&h, "crm", "none", Some(Duration::hours(1))).await;
    assert!(steps(&h).await.iter().all(|(id, ..)| id != "none"));
}

/// A row from before the `refreshable` column says that a refresh can renew
/// it. The refresh sweep corrects the row, and then the report. (#216)
#[tokio::test]
async fn the_sweep_corrects_the_state_of_an_old_row() {
    let h = ready().await;
    import_with(&h, "crm", "old", Some(Duration::hours(1)), None).await;
    let mut row = h
        .store
        .get_connection("dev", "crm", "old")
        .await
        .unwrap()
        .unwrap();
    row.refreshable = true;
    h.store.update_connection(&row).await.unwrap().unwrap();
    h.clock.advance(Duration::hours(2));
    assert_eq!(steps(&h).await[0].1, "expired");
    h.san
        .refresh_due(std::time::Duration::from_secs(300), 10)
        .await
        .unwrap();
    assert_eq!(steps(&h).await[0].1, "lapsed");
}

#[tokio::test]
async fn the_route_takes_the_idle_days_and_the_integration() {
    let h = five_states().await;
    let (status, body) = get(&h, "/health/connections?idle_days=0", SECRET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["idle_days"], Value::Null);
    assert_eq!(body["data"]["counts"]["idle"], 0);

    let (_, body) = get(&h, "/health/connections?idle_days=40", SECRET).await;
    assert_eq!(body["data"]["idle_days"], 40);
    assert_eq!(body["data"]["counts"]["idle"], 0);

    let (_, body) = get(&h, "/health/connections?integrationId=zen", SECRET).await;
    assert_eq!(body["data"]["attention"], json!([]));

    for bad in ["x", "-1", "36501"] {
        let (status, body) = get(&h, &format!("/health/connections?idle_days={bad}"), SECRET).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}

#[tokio::test]
async fn the_route_needs_the_connections_list_scope() {
    let h = five_states().await;
    let narrow = h
        .san
        .create_api_key(
            "dev",
            "reader",
            Some(vec!["environment:integrations:read".into()]),
        )
        .await
        .unwrap();
    let (status, _) = get(&h, "/health/connections", narrow.secret.expose()).await;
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
    let (status, body) = get(&h, "/health/connections", lister.secret.expose()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn the_mcp_tool_calls_the_route() {
    let h = five_states().await;
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "connections_health", "arguments": {"idle_days": 0}},
    });
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("authorization", format!("Bearer {SECRET}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(body.to_string()))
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
    assert_eq!(data["counts"]["exhausted"], 1);
    assert_eq!(data["counts"]["idle"], 0);
}
