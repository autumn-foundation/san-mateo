//! The grant runway: `GET /grants/{id}/runway` for the owner and
//! `GET /grant/runway` for the holder of a grant token. The runway tells
//! when a grant stops: at its expiry, or earlier when the calls of its
//! chain run out at the rate of a recent window (ADR 0042).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Duration, Utc};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const HOUR_MS: u64 = 60 * 60 * 1000;

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn ids(r: &Value) -> (String, String) {
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

/// A root grant for `user-1` with read access to `crm`, one day of life
/// and `max_uses` calls.
async fn root(h: &Harness, max_uses: Option<u64>) -> (String, String) {
    let (status, r) = call(
        h,
        "POST",
        "/grants",
        &[AUTH],
        Some(json!({
            "display_name": "planner",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": DAY_MS,
            "max_uses": max_uses,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

async fn narrow(h: &Harness, token: &str, name: &str, max_uses: u64) -> (String, String) {
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        h,
        "POST",
        "/grants/narrow",
        &[("authorization", auth.as_str())],
        Some(json!({"display_name": name, "max_uses": max_uses})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    ids(&r)
}

/// Sends `n` grant proxy calls to `integration` with `token`.
async fn calls(h: &Harness, token: &str, integration: &str, n: usize) {
    let auth = format!("Bearer {token}");
    for _ in 0..n {
        call(
            h,
            "GET",
            &format!("/grant/proxy/{integration}/v3/notes"),
            &[("authorization", auth.as_str())],
            None,
        )
        .await;
    }
}

async fn owner_runway(h: &Harness, id: &str, query: &str) -> (StatusCode, Value) {
    call(
        h,
        "GET",
        &format!("/grants/{id}/runway{query}"),
        &[AUTH],
        None,
    )
    .await
}

async fn holder_runway(h: &Harness, token: &str, query: &str) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        "GET",
        &format!("/grant/runway{query}"),
        &[("authorization", auth.as_str())],
        None,
    )
    .await
}

fn at(v: &Value) -> DateTime<Utc> {
    san_mateo::clock::parse_instant(v).unwrap_or_else(|| panic!("not a time: {v}"))
}

async fn crm_ready() -> Harness {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    h
}

#[tokio::test]
async fn the_owner_sees_the_calls_end_before_the_expiry() {
    let h = crm_ready().await;
    let (root_id, token) = root(&h, Some(10)).await;
    let (_, ann) = narrow(&h, &token, "ann", 8).await;
    h.clock.advance(Duration::minutes(30));
    calls(&h, &ann, "crm", 4).await;
    h.clock.advance(Duration::minutes(30));
    let now = now(&h);

    // 4 calls in the last hour and 6 calls left: 90 minutes.
    let (status, r) = owner_runway(&h, &root_id, "").await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let d = &r["data"];
    assert_eq!(d["grant_id"], root_id.as_str());
    assert_eq!(d["window_ms"], HOUR_MS);
    assert_eq!(d["standing"], "live");
    assert_eq!(d["ends_by"], "calls");
    assert_eq!(d["limit_grant_id"], root_id.as_str());
    assert_eq!(d["complete"], true);
    assert_eq!(at(&d["ends_at"]), now + Duration::minutes(90));
    let chain = d["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0]["grant_id"], root_id.as_str());
    assert_eq!(chain[0]["calls_left"], 6);
    assert_eq!(chain[0]["calls"], 4);
    assert_eq!(chain[0]["span_ms"], HOUR_MS);
    assert_eq!(at(&chain[0]["runs_out_at"]), now + Duration::minutes(90));
    assert_eq!(
        at(&chain[0]["expires_at"]),
        now + Duration::hours(23),
        "one day from the creation"
    );
}

#[tokio::test]
async fn a_sub_agent_sees_its_own_limit_and_the_shared_limit_above_it() {
    let h = crm_ready().await;
    let (root_id, token) = root(&h, Some(10)).await;
    let (ann_id, ann) = narrow(&h, &token, "ann", 5).await;
    let (_, bob) = narrow(&h, &token, "bob", 5).await;
    calls(&h, &ann, "crm", 1).await;
    calls(&h, &bob, "crm", 3).await;
    h.clock.advance(Duration::hours(1));
    let now = now(&h);

    // Ann: 4 own calls left at 1 call an hour is 4 hours. The root: 6
    // calls left at 4 calls an hour (Ann and Bob) is 90 minutes. The root
    // ends Ann first.
    let (status, r) = holder_runway(&h, &ann, "").await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let d = &r["data"];
    assert_eq!(d["grant_id"], ann_id.as_str());
    assert_eq!(d["ends_by"], "calls");
    assert_eq!(at(&d["ends_at"]), now + Duration::minutes(90));
    assert_eq!(
        d["limit_grant_id"],
        Value::Null,
        "the limit is a grant above the holder"
    );
    let chain = d["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0]["grant_id"], Value::Null, "no id above the holder");
    assert_eq!(chain[0]["calls_left"], 6);
    assert_eq!(chain[0]["calls"], 4);
    assert_eq!(chain[1]["grant_id"], ann_id.as_str());
    assert_eq!(chain[1]["calls_left"], 4);
    assert_eq!(chain[1]["calls"], 1);
    assert_eq!(at(&chain[1]["runs_out_at"]), now + Duration::hours(4));
    assert!(!r.to_string().contains(&root_id), "no id above the holder");
    assert!(!r.to_string().contains("smg_"), "no token");

    // The owner sees the same forecast, with each id.
    let (_, o) = owner_runway(&h, &ann_id, "").await;
    assert_eq!(o["data"]["ends_at"], d["ends_at"]);
    assert_eq!(o["data"]["limit_grant_id"], root_id.as_str());
    assert_eq!(o["data"]["chain"][0]["grant_id"], root_id.as_str());
}

#[tokio::test]
async fn an_idle_grant_or_a_grant_with_no_limit_ends_at_its_expiry() {
    let h = crm_ready().await;
    let (idle_id, _) = root(&h, Some(10)).await;
    let (free_id, free) = root(&h, None).await;
    calls(&h, &free, "crm", 50).await;
    h.clock.advance(Duration::minutes(10));

    for id in [&idle_id, &free_id] {
        let (status, r) = owner_runway(&h, id, "").await;
        assert_eq!(status, StatusCode::OK, "{r}");
        let d = &r["data"];
        assert_eq!(d["ends_by"], "expiry", "{r}");
        assert_eq!(d["ends_at"], d["chain"][0]["expires_at"]);
        assert_eq!(d["chain"][0]["runs_out_at"], Value::Null);
        assert_eq!(d["limit_grant_id"], id.as_str());
    }
    let (_, r) = owner_runway(&h, &free_id, "").await;
    assert_eq!(r["data"]["chain"][0]["calls_left"], Value::Null);
    assert_eq!(r["data"]["chain"][0]["calls"], 50);
    assert_eq!(
        r["data"]["chain"][0]["span_ms"],
        10 * 60 * 1000,
        "the window starts at the creation of a young grant"
    );
}

#[tokio::test]
async fn only_charged_calls_in_the_window_count() {
    let h = crm_ready().await;
    let (id, token) = root(&h, Some(100)).await;
    // Old calls, out of a one hour window.
    calls(&h, &token, "crm", 10).await;
    h.clock.advance(Duration::hours(2));
    // Refused calls charge nothing.
    calls(&h, &token, "hubspot", 5).await;
    calls(&h, &token, "crm", 2).await;
    let now = now(&h);

    let (_, r) = owner_runway(&h, &id, "").await;
    let c = &r["data"]["chain"][0];
    assert_eq!(c["calls"], 2, "{r}");
    assert_eq!(c["calls_left"], 88);
    // 88 calls left at 2 calls an hour: 44 hours, after the expiry.
    assert_eq!(at(&c["runs_out_at"]), now + Duration::hours(44));
    assert_eq!(r["data"]["ends_by"], "expiry");

    // A three hour window sees the old calls too: 12 calls in 3 hours.
    let (_, r) = owner_runway(&h, &id, "?window_ms=10800000").await;
    let c = &r["data"]["chain"][0];
    assert_eq!(r["data"]["window_ms"], 3 * HOUR_MS);
    assert_eq!(c["calls"], 12);
    assert_eq!(c["span_ms"], 2 * HOUR_MS, "the grant is two hours old");
    assert_eq!(at(&c["runs_out_at"]), now + Duration::minutes(88 * 10));
}

/// Adds `n` allowed calls of the grant `id` to the call log at `at`.
async fn log_calls(h: &Harness, id: &str, n: u32, at: DateTime<Utc>) {
    use san_mateo::store::{GrantCallRow, Store as _};
    for _ in 0..n {
        h.store
            .insert_grant_call(GrantCallRow {
                id: uuid::Uuid::new_v4(),
                environment: "dev".to_owned(),
                grant_id: uuid::Uuid::parse_str(id).unwrap(),
                integration: "crm".to_owned(),
                connection_id: None,
                method: "GET".to_owned(),
                path: "/v3/notes".to_owned(),
                status: Some(200),
                verdict: 0,
                at,
                goal: None,
                intent: None,
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_runway_is_not_complete_only_past_the_read_limit_in_the_window() {
    let h = crm_ready().await;
    let max = san_mateo::service::MAX_GRANT_CALLS;
    let (id, _) = root(&h, None).await;
    let old = now(&h);
    h.clock.advance(Duration::hours(2));
    let recent = now(&h);

    log_calls(&h, &id, max, recent).await;
    let (_, r) = owner_runway(&h, &id, "").await;
    assert_eq!(r["data"]["complete"], true, "the runway read each entry");
    assert_eq!(r["data"]["chain"][0]["calls"], max);

    // One more entry, before the window of one hour. A window of three
    // hours holds it.
    log_calls(&h, &id, 1, old).await;
    let (_, r) = owner_runway(&h, &id, "").await;
    assert_eq!(
        r["data"]["complete"], true,
        "the entry is not in the window"
    );
    let (_, r) = owner_runway(&h, &id, "?window_ms=10800000").await;
    assert_eq!(r["data"]["complete"], false, "the entry is in the window");
    assert_eq!(r["data"]["chain"][0]["calls"], max);

    log_calls(&h, &id, 1, recent).await;
    let (_, r) = owner_runway(&h, &id, "").await;
    assert_eq!(r["data"]["complete"], false, "one entry past the limit");
    assert_eq!(r["data"]["chain"][0]["calls"], max);
}

#[tokio::test]
async fn a_grant_that_does_not_stand_has_ended() {
    let h = crm_ready().await;
    let (id, token) = root(&h, Some(3)).await;
    let (child_id, child) = narrow(&h, &token, "ann", 3).await;
    calls(&h, &child, "crm", 3).await;
    let now = now(&h);

    let (_, r) = holder_runway(&h, &child, "").await;
    let d = &r["data"];
    assert_eq!(d["standing"], "exhausted", "{r}");
    assert_eq!(d["ends_by"], "ended");
    assert_eq!(at(&d["ends_at"]), now);
    assert_eq!(d["limit_grant_id"], Value::Null, "the root ends first");
    assert_eq!(d["chain"][0]["calls_left"], 0);

    let (status, _) = call(&h, "DELETE", &format!("/grants/{child_id}"), &[AUTH], None).await;
    assert!(status.is_success());
    let (_, r) = owner_runway(&h, &child_id, "").await;
    assert_eq!(r["data"]["standing"], "exhausted", "the root is first");
    let (_, r) = owner_runway(&h, &id, "").await;
    assert_eq!(r["data"]["standing"], "exhausted");
    assert_eq!(r["data"]["limit_grant_id"], id.as_str());
}

#[tokio::test]
async fn a_revoked_grant_has_ended() {
    let h = crm_ready().await;
    let (id, _) = root(&h, Some(3)).await;
    let (status, _) = call(&h, "DELETE", &format!("/grants/{id}"), &[AUTH], None).await;
    assert!(status.is_success());
    let (_, r) = owner_runway(&h, &id, "").await;
    assert_eq!(r["data"]["standing"], "revoked", "{r}");
    assert_eq!(r["data"]["ends_by"], "ended");
}

#[tokio::test]
async fn a_holder_reaches_only_its_own_grant_and_below() {
    let h = crm_ready().await;
    let (root_id, token) = root(&h, Some(10)).await;
    let (ann_id, ann) = narrow(&h, &token, "ann", 5).await;
    let (bob_id, _) = narrow(&h, &token, "bob", 5).await;
    let (helper_id, _) = narrow(&h, &ann, "helper", 2).await;

    let (status, r) = holder_runway(&h, &ann, &format!("?grant_id={helper_id}")).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["grant_id"], helper_id.as_str());
    let chain = r["data"]["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 3);
    assert_eq!(chain[0]["grant_id"], Value::Null);
    assert_eq!(chain[1]["grant_id"], ann_id.as_str());
    assert_eq!(chain[2]["grant_id"], helper_id.as_str());

    let unknown = uuid::Uuid::nil().to_string();
    let (s_unknown, b_unknown) = holder_runway(&h, &ann, &format!("?grant_id={unknown}")).await;
    for other in [&root_id, &bob_id] {
        let (status, b) = holder_runway(&h, &ann, &format!("?grant_id={other}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{b}");
        assert_eq!(status, s_unknown);
        assert_eq!(
            b["error"]["code"], b_unknown["error"]["code"],
            "out of reach looks like unknown"
        );
    }

    let (status, _) = holder_runway(&h, "smg_nope", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_bad_query_is_refused() {
    let h = crm_ready().await;
    let (id, token) = root(&h, Some(10)).await;
    for q in [
        "?window_ms=10",
        "?window_ms=abc",
        "?window_ms=604800001",
        "?window=3600000",
    ] {
        let (status, r) = owner_runway(&h, &id, q).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{q}: {r}");
        let (status, r) = holder_runway(&h, &token, q).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{q}: {r}");
    }
    // A bad id looks like an unknown grant, as on the other grant routes.
    let (status, _) = holder_runway(&h, &token, "?grant_id=nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = owner_runway(&h, "nope", "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let unknown = uuid::Uuid::nil();
    let (status, _) = owner_runway(&h, &unknown.to_string(), "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, r) = owner_runway(&h, &id, "?window_ms=60000").await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (status, r) = owner_runway(&h, &id, "?window_ms=604800000").await;
    assert_eq!(status, StatusCode::OK, "{r}");
}
