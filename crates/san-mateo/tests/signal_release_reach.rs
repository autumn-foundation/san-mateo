//! The reach of a grant end that crosses an SSF pair (ADR 0044, ADR 0040).
//! `dev` and `peer` each send SETs to the other. A holder ends only its own
//! grant and the grants below it, in both environments. An owner
//! revocation still ends each grant of the person in the receiver, and
//! does not come back. (#151)

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::Secret;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::provider::Catalog;
use san_mateo::service::{
    EnvironmentConfig, GrantCreated, GrantSpec, SanMateo, SignalIssuer, SignalStream,
    SignalSubject, SignalTransmitter,
};
use san_mateo::store::{GrantIntegration, MemoryStore};
use san_mateo::transport::{HttpResponse, MemoryTransport};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");
const PEER_SECRET: &str = "sk_test_peer_0123456789";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const HOUR_MS: u64 = 60 * 60 * 1000;
/// More rounds than a pair that stops needs.
const MAX_ROUNDS: usize = 5;

/// The push URL that `env` receives SETs on.
fn inbox(env: &str) -> String {
    format!("https://{env}.example.com/ssf/{env}/push")
}

/// An environment that sends its SETs to `other` and trusts the SETs of
/// `other`.
fn paired(name: &str, secret: &str, other: &str) -> EnvironmentConfig {
    let mut transmitter = SignalTransmitter::new(PEM, "k1");
    transmitter.streams = vec![SignalStream::new(inbox(other))];
    // Both environments have the same key, so one key set checks both.
    let keys = SanMateo::builder()
        .server_url(SERVER)
        .environment({
            let mut e = EnvironmentConfig::new(other, secret);
            e.signal_transmitter = Some(transmitter.clone());
            e
        })
        .store(Arc::new(MemoryStore::new()))
        .key_ring(keys())
        .transport(Arc::new(MemoryTransport::new()))
        .build()
        .unwrap()
        .signal_jwks(other)
        .unwrap();
    let mut from_other = SignalIssuer::new(format!("{SERVER}/ssf/{other}"));
    from_other.jwks = Some(keys);
    from_other.audience = Some(inbox(name));
    from_other.subject = SignalSubject::Opaque;
    let mut env = EnvironmentConfig::new(name, secret);
    env.signal_transmitter = Some(transmitter);
    env.signal_issuers = vec![from_other];
    env
}

async fn pair() -> Harness {
    let http = MemoryTransport::new();
    for env in ["dev", "peer"] {
        http.reply("POST", &inbox(env), HttpResponse::new(202, ""));
    }
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let clock = Arc::new(ManualClock::new(start()));
    let store = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(paired("dev", SECRET, "peer"))
        .environment(paired("peer", PEER_SECRET, "dev"))
        .environment(EnvironmentConfig::new("prod", PROD_SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(store.clone())
        .key_ring(keys())
        .transport(Arc::new(http.clone()))
        .clock(clock.clone())
        .entropy(Arc::new(SeqEntropy::default()))
        .build()
        .unwrap();
    let h = Harness {
        san,
        http,
        clock,
        store,
        keys: keys(),
    };
    add_integrations(&h).await;
    h.san
        .create_integration(
            "peer",
            san_mateo::NewIntegration {
                unique_key: "crm".to_owned(),
                provider: "crm".to_owned(),
                client_id: Some("c".to_owned()),
                client_secret: Some(Secret::new("s")),
                ..san_mateo::NewIntegration::default()
            },
        )
        .await
        .unwrap();
    connect_crm(&h, "at-1", None, None).await;
    h
}

async fn grant(h: &Harness, env: &str) -> GrantCreated {
    h.san
        .create_grant(
            env,
            GrantSpec {
                display_name: "agent".to_owned(),
                end_user_id: end_user().id,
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
        .unwrap()
}

async fn send(h: &Harness, method: &str, uri: &str, token: &str, body: &Value) -> Value {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(status.is_success(), "{method} {uri}: {status}");
    serde_json::from_slice(&bytes).unwrap()
}

/// Narrows a grant as its holder. Returns the token of the child.
async fn narrow(h: &Harness, parent: &GrantCreated, body: &Value) -> String {
    let child = send(h, "POST", "/grants/narrow", parent.token.expose(), body).await;
    child["data"]["token"].as_str().unwrap().to_owned()
}

/// Delivers each SET to its receiver, and the SETs that this causes, until
/// no more come. Each receiver must answer 202. Returns the number of SETs.
async fn deliver(h: &Harness) -> usize {
    let mut done = [0_usize; 2];
    for _ in 0..MAX_ROUNDS {
        h.san.flush().await;
        let mut moved = false;
        for (i, env) in ["dev", "peer"].into_iter().enumerate() {
            let pushes = h.http.requests_to(&inbox(env));
            for p in &pushes[done[i]..] {
                let res = san_mateo::api::router(h.san.clone())
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(format!("/ssf/{env}/push"))
                            .header("content-type", "application/secevent+jwt")
                            .body(Body::from(p.body.clone()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::ACCEPTED, "a push to {env}");
                moved = true;
            }
            done[i] = pushes.len();
        }
        if !moved {
            return done.iter().sum();
        }
    }
    panic!("the pair still sends SETs after {MAX_ROUNDS} rounds");
}

async fn live(h: &Harness, env: &str, g: &GrantCreated) -> bool {
    let g = h.san.get_grant(env, g.grant.id).await.unwrap();
    g.revoked_at.is_none()
}

#[tokio::test]
async fn a_release_of_a_child_ends_no_other_grant_in_the_pair() {
    let h = pair().await;
    let parent = grant(&h, "dev").await;
    let sibling = grant(&h, "dev").await;
    let other = grant(&h, "peer").await;
    let child = narrow(&h, &parent, &json!({})).await;

    send(&h, "POST", "/grant/release", &child, &Value::Null).await;

    let sent = deliver(&h).await;
    assert!(live(&h, "peer", &other).await, "a grant of another agent");
    assert!(live(&h, "dev", &parent).await, "the grant above the holder");
    assert!(live(&h, "dev", &sibling).await, "a grant beside it");
    assert_eq!(sent, 1, "one SET, for the child");
}

#[tokio::test]
async fn the_last_call_of_a_child_ends_no_other_grant_in_the_pair() {
    let h = pair().await;
    let parent = grant(&h, "dev").await;
    let sibling = grant(&h, "dev").await;
    let other = grant(&h, "peer").await;
    let child = narrow(&h, &parent, &json!({"max_uses": 1})).await;

    send(&h, "GET", "/grant/proxy/crm/v3/notes", &child, &Value::Null).await;

    let sent = deliver(&h).await;
    assert!(live(&h, "peer", &other).await, "a grant of another agent");
    assert!(live(&h, "dev", &parent).await, "the grant above the holder");
    assert!(live(&h, "dev", &sibling).await, "a grant beside it");
    assert_eq!(sent, 1, "one SET, for the child");
}

#[tokio::test]
async fn an_owner_revocation_ends_the_receiver_grants_and_does_not_come_back() {
    let h = pair().await;
    let revoked = grant(&h, "dev").await;
    let sibling = grant(&h, "dev").await;
    let other = grant(&h, "peer").await;

    h.san.revoke_grant("dev", revoked.grant.id).await.unwrap();

    let sent = deliver(&h).await;
    assert!(
        !live(&h, "peer", &other).await,
        "the owner names the person"
    );
    assert!(
        live(&h, "dev", &sibling).await,
        "the signal does not return"
    );
    assert_eq!(sent, 2, "one SET out, one SET back");
}
