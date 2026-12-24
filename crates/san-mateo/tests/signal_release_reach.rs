//! The reach of a grant holder through revocation signals (ADR 0040, ADR
//! 0044).
//!
//! A holder can end its own grant and the grants below it, and no other
//! grant (ADR 0040). When an environment sends SETs to an SSF receiver,
//! each grant end gives a CAEP `session-revoked` SET with a `complex`
//! subject: `user` is the end user and `session` is the grant. A San Mateo
//! receiver reads only `user`, and revokes each grant of that end user.
//!
//! These tests send the SETs between two environments through the real
//! routes: `POST /grant/release` as the holder, then `POST /ssf/{env}/push`
//! with the bytes that the transmitter pushed. They check that a release
//! does not reach a grant that the holder cannot release.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::functions::Registry;
use san_mateo::provider::Catalog;
use san_mateo::proxy::ProxySettings;
use san_mateo::service::{
    EnvironmentConfig, GrantSpec, SanMateo, SignalIssuer, SignalStream, SignalSubject,
    SignalTransmitter,
};
use san_mateo::store::{GrantIntegration, MemoryStore};
use san_mateo::transport::{HttpResponse, MemoryTransport};
use san_mateo::{NewIntegration, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");
const PEER_SECRET: &str = "sk_test_peer_0123456789";
const DEV_PUSH: &str = "https://sm.example.com/ssf/dev/push";
const PEER_PUSH: &str = "https://sm.example.com/ssf/peer/push";
const HOUR_MS: u64 = 60 * 60 * 1000;
/// The end user of `common::end_user`.
const END_USER: &str = "user-1";
const NOTES: &str = "https://api.crm.example.com/v3/notes";

/// `dev` and `peer` send their SETs to each other, and each trusts the
/// key set of the other with the `opaque` subject format. This is the
/// round trip of `tests/signal_transmitter.rs`, in both directions.
fn harness(keys: Option<(Value, Value)>) -> Harness {
    let http = MemoryTransport::new();
    http.reply("POST", DEV_PUSH, HttpResponse::new(202, ""));
    http.reply("POST", PEER_PUSH, HttpResponse::new(202, ""));
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = webhooks();
    let mut to_peer = SignalTransmitter::new(PEM, "dev-1");
    to_peer.streams = vec![SignalStream::new(PEER_PUSH)];
    dev.signal_transmitter = Some(to_peer);
    let mut peer = EnvironmentConfig::new("peer", PEER_SECRET);
    let mut to_dev = SignalTransmitter::new(PEM, "peer-1");
    to_dev.streams = vec![SignalStream::new(DEV_PUSH)];
    peer.signal_transmitter = Some(to_dev);
    if let Some((dev_keys, peer_keys)) = keys {
        let mut from_dev = SignalIssuer::new("https://sm.example.com/ssf/dev");
        from_dev.jwks = Some(dev_keys);
        from_dev.subject = SignalSubject::Opaque;
        peer.signal_issuers = vec![from_dev];
        let mut from_peer = SignalIssuer::new("https://sm.example.com/ssf/peer");
        from_peer.jwks = Some(peer_keys);
        from_peer.subject = SignalSubject::Opaque;
        dev.signal_issuers = vec![from_peer];
    }
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .environment(peer)
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(memory.clone())
        .key_ring(keys_ring())
        .transport(Arc::new(http.clone()))
        .clock(clock.clone())
        .entropy(Arc::new(SeqEntropy::default()))
        .proxy_settings(ProxySettings {
            initial_backoff_ms: 0,
            ..ProxySettings::default()
        })
        .registry(Registry::new())
        .build()
        .unwrap();
    Harness {
        san,
        http,
        clock,
        store: memory,
        keys: keys_ring(),
    }
}

fn keys_ring() -> san_mateo::crypto::KeyRing {
    keys()
}

async fn ready_pair() -> Harness {
    let first = harness(None);
    let dev_keys = first.san.signal_jwks("dev").unwrap();
    let peer_keys = first.san.signal_jwks("peer").unwrap();
    let h = harness(Some((dev_keys, peer_keys)));
    for env in ["dev", "peer"] {
        h.san
            .create_integration(
                env,
                NewIntegration {
                    unique_key: "crm".to_owned(),
                    provider: "crm".to_owned(),
                    client_id: Some("crm-client".to_owned()),
                    client_secret: Some(Secret::new("crm-secret")),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
}

/// A root grant of the owner for [`END_USER`]: (id, token).
async fn owner_grant(h: &Harness, env: &str, name: &str) -> (String, String) {
    let created = h
        .san
        .create_grant(
            env,
            GrantSpec {
                display_name: name.to_owned(),
                end_user_id: END_USER.to_owned(),
                integrations: vec![GrantIntegration::new("crm", false)],
                expires_in_ms: HOUR_MS,
                max_uses: None,
                require_purpose: false,
                approval: san_mateo::store::ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    (
        created.grant.id.to_string(),
        created.token.expose().to_owned(),
    )
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The holder narrows its grant for a sub-agent: (id, token).
async fn narrow(h: &Harness, token: &str) -> (String, String) {
    narrow_with(h, token, json!({"display_name": "sub-agent"})).await
}

async fn narrow_with(h: &Harness, token: &str, body: Value) -> (String, String) {
    let auth = format!("Bearer {token}");
    let (status, r) = call(
        h,
        "POST",
        "/grants/narrow",
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
        ],
        Body::from(body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "narrow: {status}");
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

/// Sends the SETs that one environment pushed to `url`, from the `skip`th
/// on, to the push route of `env`, as the network would. Gives the number
/// of SETs pushed to `url` so far.
async fn deliver(h: &Harness, url: &str, env: &str, skip: usize) -> usize {
    h.san.flush().await;
    let pushed = h.http.requests_to(url);
    for push in pushed.iter().skip(skip) {
        let (status, _) = call(
            h,
            "POST",
            &format!("/ssf/{env}/push"),
            &[("content-type", "application/secevent+jwt")],
            Body::from(push.body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "push to {env}");
    }
    pushed.len()
}

async fn revoked(h: &Harness, env: &str, id: &str) -> bool {
    h.san
        .get_grant(env, id.parse().unwrap())
        .await
        .unwrap()
        .revoked_at
        .is_some()
}

#[tokio::test]
async fn a_release_does_not_end_the_grants_of_other_agents_in_a_receiver() {
    let h = ready_pair().await;
    // Another agent of the same end user works in `peer`.
    let (other, _) = owner_grant(&h, "peer", "other-agent").await;
    // The attacker is a sub-agent: it holds only a child grant in `dev`.
    let (_, planner_token) = owner_grant(&h, "dev", "planner").await;
    let (_, child_token) = narrow(&h, &planner_token).await;
    // It releases its own grant, which ADR 0040 lets it do.
    let auth = format!("Bearer {child_token}");
    let (status, _) = call(
        &h,
        "POST",
        "/grant/release",
        &[("authorization", &auth)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deliver(&h, PEER_PUSH, "peer", 0).await, 1, "one SET");
    assert!(
        !revoked(&h, "peer", &other).await,
        "the release of a child grant in dev ended a grant of another agent in peer"
    );
}

#[tokio::test]
async fn a_release_does_not_come_back_to_end_the_grant_above_the_holder() {
    let h = ready_pair().await;
    let (_, _) = owner_grant(&h, "peer", "other-agent").await;
    let (planner, planner_token) = owner_grant(&h, "dev", "planner").await;
    let (sibling, _) = owner_grant(&h, "dev", "sibling").await;
    let (_, child_token) = narrow(&h, &planner_token).await;
    let auth = format!("Bearer {child_token}");
    let (status, _) = call(
        &h,
        "POST",
        "/grant/release",
        &[("authorization", &auth)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // dev -> peer, then the SETs of peer for the grants it ended -> dev.
    deliver(&h, PEER_PUSH, "peer", 0).await;
    deliver(&h, DEV_PUSH, "dev", 0).await;
    assert!(
        !revoked(&h, "dev", &planner).await,
        "the release of a child came back and ended its parent grant"
    );
    assert!(
        !revoked(&h, "dev", &sibling).await,
        "the release of a child came back and ended a sibling root grant"
    );
}

#[tokio::test]
async fn the_last_call_of_a_child_does_not_end_the_grants_of_other_agents_in_a_receiver() {
    let h = ready_pair().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (other, _) = owner_grant(&h, "peer", "other-agent").await;
    let (_, planner_token) = owner_grant(&h, "dev", "planner").await;
    // The sub-agent gives itself a child with one call, and uses it.
    let (_, child_token) = narrow_with(
        &h,
        &planner_token,
        json!({"display_name": "one-call", "max_uses": 1}),
    )
    .await;
    let auth = format!("Bearer {child_token}");
    let (status, _) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[("authorization", &auth)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deliver(&h, PEER_PUSH, "peer", 0).await, 1, "one SET");
    assert!(
        !revoked(&h, "peer", &other).await,
        "the last call of a child grant in dev ended a grant of another agent in peer"
    );
}
