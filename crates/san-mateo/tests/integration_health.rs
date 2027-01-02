//! The health of the integrations: `GET /health/integrations` tells from the
//! grant call log if a failure comes from one connection, or from the
//! provider or the app. ADR 0070.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Duration, Utc};
use common::*;
use san_mateo::policy::{GRANT_ALLOW, GRANT_READ_ONLY};
use san_mateo::store::{GrantCallRow, Store as _};
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

const PATH: &str = "/health/integrations";

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn report(h: &Harness, query: &str) -> Value {
    let (status, body) = send(h, "GET", &format!("{PATH}{query}"), SECRET, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"].clone()
}

fn row(at: DateTime<Utc>, key: &str, connection: &str, status: Option<u16>) -> GrantCallRow {
    GrantCallRow {
        id: Uuid::new_v4(),
        environment: "dev".to_owned(),
        grant_id: Uuid::from_u128(1),
        integration: key.to_owned(),
        connection_id: Some(connection.to_owned()),
        method: "GET".to_owned(),
        path: "/v3/notes".to_owned(),
        status,
        verdict: GRANT_ALLOW,
        at,
        goal: None,
        intent: None,
    }
}

/// Logs one call now for each `(connection, status)`, in order.
async fn log(h: &Harness, key: &str, calls: &[(&str, u16)]) {
    for (connection, status) in calls {
        h.store
            .insert_grant_call(row(now(h), key, connection, Some(*status)))
            .await
            .unwrap();
    }
}

/// `(fault, scope, next_step, count)` of each fault of the integration `i`.
fn faults(report: &Value, i: usize) -> Vec<(&str, &str, &str, u64)> {
    report["integrations"][i]["faults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["fault"].as_str().unwrap(),
                f["scope"].as_str().unwrap(),
                f["next_step"].as_str().unwrap(),
                f["count"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn one_refused_connection_among_good_ones_asks_for_a_reconnect() {
    let h = ready().await;
    log(&h, "crm", &[("a", 200), ("b", 401), ("c", 404)]).await;
    let r = report(&h, "").await;
    assert_eq!(
        faults(&r, 0),
        [("unauthorized", "some", "reconnect", 1)],
        "a 404 is an answer"
    );
    let item = &r["integrations"][0];
    assert_eq!(item["provider_config_key"], "crm");
    assert_eq!(item["connections"], 3);
    assert_eq!(item["replies"], 3);
    assert_eq!(item["no_reply"], 0);
    let hit = &item["faults"][0]["connections"];
    assert_eq!(hit.as_array().unwrap().len(), 1);
    assert_eq!(hit[0]["connection_id"], "b");
    assert_eq!(hit[0]["status"], 401);
    assert_eq!(
        san_mateo::clock::parse_instant(&hit[0]["at"]),
        Some(now(&h))
    );
}

#[tokio::test]
async fn the_scope_gives_the_next_step_of_each_fault() {
    for (status, fault, unsure, some, most) in [
        (
            401,
            "unauthorized",
            "check_connection",
            "reconnect",
            "check_integration",
        ),
        (429, "rate_limited", "slow_down", "slow_down", "slow_down"),
        (503, "server_error", "wait", "review_calls", "wait"),
    ] {
        let h = ready().await;
        log(&h, "crm", &[("a", status)]).await;
        let r = report(&h, "").await;
        assert_eq!(faults(&r, 0), [(fault, "unsure", unsure, 1)]);
        log(&h, "crm", &[("b", 200)]).await;
        let r = report(&h, "").await;
        assert_eq!(faults(&r, 0), [(fault, "some", some, 1)]);
        log(&h, "crm", &[("b", status)]).await;
        let r = report(&h, "").await;
        assert_eq!(faults(&r, 0), [(fault, "most", most, 2)]);
    }
}

#[tokio::test]
async fn the_newest_reply_of_a_connection_counts() {
    let h = ready().await;
    // An outage that ended: each connection works again.
    log(&h, "crm", &[("a", 503), ("b", 503), ("a", 200), ("b", 200)]).await;
    let r = report(&h, "").await;
    assert_eq!(r["integrations"][0]["replies"], 4);
    assert_eq!(r["integrations"][0]["connections"], 2);
    assert!(faults(&r, 0).is_empty(), "{r}");

    // The order of the log counts, not the start of the call: this slow
    // call started first and ended last.
    let slow = row(now(&h) - Duration::minutes(5), "crm", "a", Some(504));
    h.store.insert_grant_call(slow).await.unwrap();
    let r = report(&h, "").await;
    assert_eq!(faults(&r, 0), [("server_error", "some", "review_calls", 1)]);
}

#[tokio::test]
async fn only_replies_of_the_provider_in_the_window_count() {
    let h = ready().await;
    log(&h, "crm", &[("old", 401)]).await;
    h.clock.advance(Duration::hours(2));
    let at = now(&h);
    for call in [
        // A refusal of San Mateo: the call did not go out.
        GrantCallRow {
            verdict: GRANT_READ_ONLY,
            ..row(at, "crm", "a", None)
        },
        // The status of a tool tells about the code of the app.
        GrantCallRow {
            method: "TOOL".to_owned(),
            ..row(at, "crm", "a", Some(500))
        },
        // No final reply: an outage, or a caller that went away.
        row(at, "crm", "a", None),
        GrantCallRow {
            environment: "prod".to_owned(),
            ..row(at, "crm", "a", Some(500))
        },
    ] {
        h.store.insert_grant_call(call).await.unwrap();
    }
    let r = report(&h, "").await;
    assert_eq!(r["window_ms"], 3_600_000);
    assert_eq!(r["complete"], true);
    assert_eq!(
        r["integrations"],
        json!([{
            "provider_config_key": "crm", "connections": 0, "replies": 0,
            "no_reply": 1, "faults": [],
        }])
    );
    // A longer window sees the old call.
    let r = report(&h, "?window_ms=10800000").await;
    assert_eq!(
        faults(&r, 0),
        [("unauthorized", "unsure", "check_connection", 1)]
    );
}

#[tokio::test]
async fn the_widest_fault_comes_first() {
    let h = ready().await;
    log(&h, "basic", &[("a", 200)]).await;
    log(&h, "crm", &[("a", 401), ("b", 200)]).await;
    log(&h, "open", &[("a", 500)]).await;
    log(
        &h,
        "zen",
        &[("a", 401), ("b", 503), ("c", 503), ("d", 503), ("e", 429)],
    )
    .await;
    let r = report(&h, "").await;
    let keys: Vec<&str> = r["integrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["provider_config_key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["zen", "crm", "open", "basic"]);
    assert_eq!(
        faults(&r, 0),
        [
            ("server_error", "most", "wait", 3),
            ("unauthorized", "some", "reconnect", 1),
            ("rate_limited", "some", "slow_down", 1),
        ]
    );
}

#[tokio::test]
async fn a_long_fault_names_the_first_connections_and_counts_all() {
    let h = ready().await;
    let max = san_mateo::service::MAX_FAULT_CONNECTIONS;
    for i in 0..=max {
        log(&h, "crm", &[(&format!("c-{i:03}"), 500)]).await;
    }
    let r = report(&h, "").await;
    let fault = &r["integrations"][0]["faults"][0];
    assert_eq!(fault["count"], max + 1);
    let named = fault["connections"].as_array().unwrap();
    assert_eq!(named.len(), max);
    assert_eq!(named[0]["connection_id"], "c-000");
}

#[tokio::test]
async fn a_report_past_the_read_limit_is_not_complete() {
    let h = ready().await;
    let max = san_mateo::service::MAX_HEALTH_CALLS;
    let old = now(&h);
    h.store
        .insert_grant_call(row(old, "crm", "first", Some(500)))
        .await
        .unwrap();
    h.clock.advance(Duration::hours(2));
    for _ in 0..max {
        log(&h, "crm", &[("a", 200)]).await;
    }
    let r = report(&h, "").await;
    assert_eq!(r["complete"], true, "the older call is not in the window");
    assert_eq!(r["integrations"][0]["replies"], max);
    let r = report(&h, "?window_ms=10800000").await;
    assert_eq!(r["complete"], false);
    assert_eq!(r["integrations"][0]["connections"], 1);
}

#[tokio::test]
async fn a_call_through_the_grant_proxy_is_in_the_report() {
    let h = ready().await;
    connect_crm(&h, "at-health", None, None).await;
    h.http.reply(
        "GET",
        "https://api.crm.example.com/v3/notes",
        HttpResponse::json(401, &json!({"error": "revoked"})),
    );
    let (status, grant) = send(
        &h,
        "POST",
        "/grants",
        SECRET,
        Some(json!({
            "display_name": "bot", "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 3_600_000,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    let token = grant["data"]["token"].as_str().unwrap();
    let (status, _) = send(&h, "GET", "/grant/proxy/crm/v3/notes", token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let sent = h.http.requests().len();
    let r = report(&h, "").await;
    assert_eq!(
        faults(&r, 0),
        [("unauthorized", "unsure", "check_connection", 1)]
    );
    assert_eq!(
        h.http.requests().len(),
        sent,
        "the report calls no provider"
    );
    assert!(!r.to_string().contains("at-health"), "no token");
}

#[tokio::test]
async fn the_route_checks_the_window_and_the_scope() {
    let h = ready().await;
    let r = report(&h, "").await;
    assert_eq!(r["integrations"], json!([]));
    for bad in ["59999", "604800001", "-1", "x", ""] {
        let uri = format!("{PATH}?window_ms={bad}");
        let (status, body) = send(&h, "GET", &uri, SECRET, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    for (scope, want) in [
        ("environment:audit:read", StatusCode::OK),
        ("environment:connections:list", StatusCode::FORBIDDEN),
    ] {
        let key = h
            .san
            .create_api_key("dev", scope, Some(vec![scope.to_owned()]))
            .await
            .unwrap();
        let (status, body) = send(&h, "GET", PATH, key.secret.expose(), None).await;
        assert_eq!(status, want, "{scope}: {body}");
    }
    let unknown = h.san.integration_health("nowhere", 3_600_000).await;
    assert!(matches!(unknown, Err(san_mateo::Error::Invalid(_))));
}
