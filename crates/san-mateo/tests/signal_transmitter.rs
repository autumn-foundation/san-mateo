//! Revocation signals out (ADR 0044): the SETs that an environment signs
//! and pushes when a grant ends early or a connection is deleted, its key
//! set and metadata, and a round trip into the SSF receiver.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::functions::Registry;
use san_mateo::jwt::{Jwks, Jwt};
use san_mateo::model::ConnectionKey;
use san_mateo::provider::Catalog;
use san_mateo::proxy::ProxySettings;
use san_mateo::service::{
    CAEP_CREDENTIAL_CHANGE, CAEP_SESSION_REVOKED, EnvironmentConfig, GrantSpec, SanMateo,
    SignalIssuer, SignalOutcome, SignalStream, SignalSubject, SignalTransmitter,
};
use san_mateo::store::{GrantIntegration, MemoryStore};
use san_mateo::transport::{HttpResponse, MemoryTransport};
use san_mateo::{NarrowSpec, ProxyRequest, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");
const RP: &str = "https://rp.example.com/ssf/push";
const RP_SESSIONS: &str = "https://sessions.example.com/ssf";
const RP_AUTH: &str = "Bearer rp-secret";
const PEER_RP: &str = "https://peer-rp.example.com/ssf";
const ISSUER: &str = "https://sm.example.com/ssf/dev";
const HOUR_MS: u64 = 60 * 60 * 1000;

fn transmitter() -> SignalTransmitter {
    let mut t = SignalTransmitter::new(PEM, "ssf-1");
    let mut rp = SignalStream::new(RP);
    rp.authorization = Some(Secret::new(RP_AUTH));
    let mut sessions = SignalStream::new(RP_SESSIONS);
    sessions.audience = Some("urn:sessions".to_owned());
    sessions.events = vec![CAEP_SESSION_REVOKED.to_owned()];
    t.streams = vec![rp, sessions];
    t
}

/// `dev` sends SETs to two streams. `peer` receives the SETs of `dev` as
/// an SSF receiver would. `prod` sends none.
fn harness(peer_keys: Option<Value>) -> Harness {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply("POST", RP, HttpResponse::new(202, ""));
    http.reply("POST", RP_SESSIONS, HttpResponse::new(202, ""));
    http.reply("POST", PEER_RP, HttpResponse::new(202, ""));
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = webhooks();
    dev.signal_transmitter = Some(transmitter());
    let mut peer = EnvironmentConfig::new("peer", "sk_test_peer_0123456789");
    if let Some(keys) = peer_keys {
        let mut from_dev = SignalIssuer::new(ISSUER);
        from_dev.jwks = Some(keys);
        from_dev.audience = Some(RP.to_owned());
        from_dev.subject = SignalSubject::Opaque;
        peer.signal_issuers = vec![from_dev];
        let mut out = SignalTransmitter::new(PEM, "peer-1");
        out.streams = vec![SignalStream::new(PEER_RP)];
        peer.signal_transmitter = Some(out);
    }
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .environment(peer)
        .environment(EnvironmentConfig::new("prod", PROD_SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(memory.clone())
        .key_ring(keys())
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
        keys: keys(),
    }
}

async fn ready_harness() -> Harness {
    let h = harness(None);
    add_integrations(&h).await;
    h
}

fn spec(end_user: &str, max_uses: Option<u64>) -> GrantSpec {
    GrantSpec {
        display_name: "agent".to_owned(),
        end_user_id: end_user.to_owned(),
        integrations: vec![GrantIntegration::new("crm", false)],
        expires_in_ms: HOUR_MS,
        max_uses,
        require_purpose: false,
        approval: san_mateo::store::ApprovalMode::None,
        require_dpop: false,
        dpop_jkt: None,
    }
}

/// The SETs pushed to `url` so far, checked against the key set of `dev`:
/// each one has a good signature, `typ`, `iss`, `jti` and one event.
async fn sets(h: &Harness, url: &str) -> Vec<Value> {
    h.san.flush().await;
    let keys = Jwks::from_value(&h.san.signal_jwks("dev").unwrap()).unwrap();
    h.http
        .requests_to(url)
        .into_iter()
        .map(|r| {
            assert_eq!(
                r.header_value("content-type"),
                Some("application/secevent+jwt")
            );
            let text = String::from_utf8(r.body).unwrap();
            let jwt = Jwt::parse(&text).unwrap();
            assert!(keys.verify(&jwt), "the signature checks");
            assert_eq!(jwt.header_str("typ"), Some("secevent+jwt"));
            assert_eq!(jwt.header_str("kid"), Some("ssf-1"));
            assert_eq!(jwt.claim_str("iss"), Some(ISSUER));
            assert!(jwt.claim_str("jti").is_some() && !jwt.has_claim("sub"));
            let claims: Value =
                serde_json::from_slice(&base64_decode(text.split('.').nth(1).unwrap())).unwrap();
            assert_eq!(claims["events"].as_object().unwrap().len(), 1);
            claims
        })
        .collect()
}

fn base64_decode(part: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap()
}

fn session_of(set: &Value) -> String {
    set["sub_id"]["session"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn an_owner_revocation_sends_a_set_for_the_grant_and_each_live_child() {
    let h = ready_harness().await;
    let root = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    let child = h
        .san
        .narrow_grant(root.token.expose(), NarrowSpec::default())
        .await
        .unwrap();
    let dead_child = h
        .san
        .narrow_grant(root.token.expose(), NarrowSpec::default())
        .await
        .unwrap();
    h.san
        .revoke_grant("dev", dead_child.grant.id)
        .await
        .unwrap();
    let before = sets(&h, RP).await.len();
    assert_eq!(before, 1, "the child revocation sent one SET");

    h.san.revoke_grant("dev", root.grant.id).await.unwrap();
    let all = sets(&h, RP).await;
    let new = &all[before..];
    let mut ids: Vec<String> = new.iter().map(session_of).collect();
    ids.sort();
    let mut want = vec![root.grant.id.to_string(), child.grant.id.to_string()];
    want.sort();
    assert_eq!(ids, want, "the root and its live child, not the dead child");
    for set in new {
        assert_eq!(set["aud"], RP);
        let event = &set["events"][CAEP_SESSION_REVOKED];
        assert_eq!(event["initiating_entity"], "admin");
        assert!(event["event_timestamp"].is_i64());
        assert_eq!(set["sub_id"]["format"], "complex");
        assert_eq!(
            set["sub_id"]["user"],
            json!({"format": "opaque", "id": "u1"})
        );
    }
    assert_eq!(new[0]["txn"], new[1]["txn"], "one action, one txn");
    // Each push has the Authorization header of its stream.
    let pushes = h.http.requests_to(RP);
    assert!(
        pushes
            .iter()
            .all(|r| r.header_value("authorization") == Some(RP_AUTH))
    );
    // The second stream has its own audience and no header.
    let other = sets(&h, RP_SESSIONS).await;
    assert_eq!(other.len(), all.len());
    assert!(other.iter().all(|s| s["aud"] == "urn:sessions"));
    let pushes = h.http.requests_to(RP_SESSIONS);
    assert!(
        pushes
            .iter()
            .all(|r| r.header_value("authorization").is_none())
    );
}

/// One stop (ADR 0060) sends one SET for each live grant of the person, as
/// the owner, and names the person.
#[tokio::test]
async fn a_stop_of_all_agents_sends_a_set_for_each_live_grant() {
    let h = ready_harness().await;
    let a = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    let b = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    h.san.create_grant("dev", spec("u2", None)).await.unwrap();
    assert_eq!(h.san.revoke_agent_access("dev", "u1").await.unwrap(), 2);
    assert_eq!(h.san.revoke_agent_access("dev", "u1").await.unwrap(), 0);
    let all = sets(&h, RP).await;
    let mut ids: Vec<String> = all.iter().map(session_of).collect();
    ids.sort();
    let mut want = vec![a.grant.id.to_string(), b.grant.id.to_string()];
    want.sort();
    assert_eq!(ids, want);
    for set in &all {
        let event = &set["events"][CAEP_SESSION_REVOKED];
        assert_eq!(event["initiating_entity"], "admin");
        assert_eq!(set["sub_id"]["user"]["id"], "u1");
    }
}

/// A SET of an owner names the person, and a receiver ends each grant of
/// that person. The end of a decoy (ADR 0069) must not do that.
#[tokio::test]
async fn the_end_of_a_decoy_sends_no_set() {
    let h = ready_harness().await;
    let decoy = san_mateo::DecoySpec {
        display_name: "decoy".to_owned(),
        end_user_id: "u1".to_owned(),
        expires_in_ms: 60_000,
    };
    let d = h.san.create_decoy_grant("dev", decoy).await.unwrap();
    assert_eq!(h.san.revoke_agent_access("dev", "u1").await.unwrap(), 0);
    let kept = h.san.get_grant("dev", d.grant.id).await.unwrap();
    assert_eq!(kept.revoked_at, None);
    h.san.revoke_grant("dev", d.grant.id).await.unwrap();
    let ended = h.san.get_grant("dev", d.grant.id).await.unwrap();
    assert!(ended.revoked_at.is_some());
    assert_eq!(sets(&h, RP).await, [] as [Value; 0]);
}

#[tokio::test]
async fn a_release_sends_one_set_and_a_second_release_none() {
    let h = ready_harness().await;
    let g = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    h.san.release_grant(g.token.expose(), None).await.unwrap();
    h.san.release_grant(g.token.expose(), None).await.unwrap();
    let all = sets(&h, RP).await;
    assert_eq!(all.len(), 1);
    assert_eq!(session_of(&all[0]), g.grant.id.to_string());
    assert_eq!(
        all[0]["events"][CAEP_SESSION_REVOKED]["initiating_entity"],
        "user"
    );
    assert!(all[0]["sub_id"].get("user").is_none(), "no person");
}

#[tokio::test]
async fn the_last_call_of_a_grant_sends_one_set() {
    const NOTES: &str = "https://api.crm.example.com/v3/notes";
    let h = ready_harness().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let g = h
        .san
        .create_grant("dev", spec(&end_user().id, Some(2)))
        .await
        .unwrap();
    let call = || ProxyRequest::new("GET", "/v3/notes");
    h.san
        .grant_proxy(g.token.expose(), "crm", call())
        .await
        .unwrap();
    assert!(sets(&h, RP).await.is_empty(), "one call is left");
    h.san
        .grant_proxy(g.token.expose(), "crm", call())
        .await
        .unwrap();
    let all = sets(&h, RP).await;
    assert_eq!(all.len(), 1);
    let event = &all[0]["events"][CAEP_SESSION_REVOKED];
    assert_eq!(event["initiating_entity"], "policy");
    assert_eq!(event["reason_admin"]["en"], "The grant used its last call.");
    // A refused call sends nothing more.
    assert!(
        h.san
            .grant_proxy(g.token.expose(), "crm", call())
            .await
            .is_err()
    );
    assert_eq!(sets(&h, RP).await.len(), 1);
}

#[tokio::test]
async fn a_deleted_connection_sends_a_credential_change() {
    let h = ready_harness().await;
    let c = connect_crm(&h, "at-1", None, None).await;
    h.san
        .delete_connection("dev", &ConnectionKey::new("crm", &c.connection_id))
        .await
        .unwrap();
    let all = sets(&h, RP).await;
    assert_eq!(all.len(), 1);
    let event = &all[0]["events"][CAEP_CREDENTIAL_CHANGE];
    assert_eq!(event["change_type"], "delete");
    assert_eq!(event["credential_type"], "connection");
    assert_eq!(event["friendly_name"], c.connection_id.as_str());
    assert_eq!(all[0]["sub_id"]["application"]["id"], "crm");
    assert_eq!(all[0]["sub_id"]["user"]["id"], end_user().id.as_str());
    // The second stream asks for session events only.
    assert!(sets(&h, RP_SESSIONS).await.is_empty());
}

#[tokio::test]
async fn a_failed_push_is_retried() {
    let h = ready_harness().await;
    let g = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    h.san.revoke_grant("dev", g.grant.id).await.unwrap();
    h.san.flush().await;
    assert_eq!(h.http.requests_to(RP).len(), 1);
    // The fake replies in order: a 503, then a 202.
    h.http.reply("POST", RP, HttpResponse::new(503, ""));
    h.http.reply("POST", RP, HttpResponse::new(202, ""));
    let g = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    h.san.revoke_grant("dev", g.grant.id).await.unwrap();
    h.san.flush().await;
    assert_eq!(h.http.requests_to(RP).len(), 3, "one retry after the 503");
    // A 400 is final.
    h.http.reply(
        "POST",
        RP,
        HttpResponse::new(400, r#"{"err":"invalid_audience"}"#),
    );
    let g = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    h.san.revoke_grant("dev", g.grant.id).await.unwrap();
    h.san.flush().await;
    assert_eq!(h.http.requests_to(RP).len(), 4);
}

#[tokio::test]
async fn an_environment_with_no_transmitter_sends_nothing() {
    let h = ready_harness().await;
    for key in ["crm"] {
        h.san
            .create_integration(
                "prod",
                san_mateo::NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some("c".to_owned()),
                    client_secret: Some(Secret::new("s")),
                    ..san_mateo::NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    let g = h.san.create_grant("prod", spec("u1", None)).await.unwrap();
    h.san.revoke_grant("prod", g.grant.id).await.unwrap();
    h.san.flush().await;
    assert!(h.http.requests_to(RP).is_empty());
}

async fn get(h: &Harness, uri: &str) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let res = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn the_metadata_and_the_key_set_are_public() {
    let h = harness(None);
    let (status, doc) = get(&h, "/.well-known/ssf-configuration/ssf/dev").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(doc["spec_version"], "1_0");
    assert_eq!(doc["issuer"], ISSUER);
    assert_eq!(doc["jwks_uri"], format!("{ISSUER}/jwks.json"));
    assert_eq!(
        doc["delivery_methods_supported"],
        json!(["urn:ietf:rfc:8935"])
    );
    let (status, keys) = get(&h, "/ssf/dev/jwks.json").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(keys["keys"][0]["kid"], "ssf-1");
    assert!(keys["keys"][0].get("d").is_none(), "no private part");
    for uri in [
        "/ssf/prod/jwks.json",
        "/.well-known/ssf-configuration/ssf/prod",
    ] {
        let (status, body) = get(&h, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(body["error"]["code"], "unknown_transmitter");
    }
}

#[tokio::test]
async fn a_set_of_one_environment_revokes_in_a_receiver() {
    // The receiver trusts the key set that the transmitter publishes.
    let keys = harness(None).san.signal_jwks("dev").unwrap();
    let h = harness(Some(keys));
    add_integrations(&h).await;
    for key in ["crm"] {
        h.san
            .create_integration(
                "peer",
                san_mateo::NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some("c".to_owned()),
                    client_secret: Some(Secret::new("s")),
                    ..san_mateo::NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    let downstream = h.san.create_grant("peer", spec("u1", None)).await.unwrap();
    let g = h.san.create_grant("dev", spec("u1", None)).await.unwrap();
    h.san.revoke_grant("dev", g.grant.id).await.unwrap();
    h.san.flush().await;
    let push = &h.http.requests_to(RP)[0];
    let set = String::from_utf8(push.body.clone()).unwrap();
    let outcome = h
        .san
        .receive_signal("peer", push.header_value("authorization"), &set)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        Ok(SignalOutcome::Revoked {
            event: CAEP_SESSION_REVOKED.to_owned(),
            end_user_id: "u1".to_owned(),
            grants: 1,
        })
    );
    let after = h.san.get_grant("peer", downstream.grant.id).await.unwrap();
    assert!(after.revoked_at.is_some());
    // The receiver sends its own SET for the grant that the signal ended.
    h.san.flush().await;
    let pushed = h.http.requests_to(PEER_RP);
    assert_eq!(pushed.len(), 1);
    let text = String::from_utf8(pushed[0].body.clone()).unwrap();
    let claims: Value =
        serde_json::from_slice(&base64_decode(text.split('.').nth(1).unwrap())).unwrap();
    assert_eq!(claims["iss"], "https://sm.example.com/ssf/peer");
    assert_eq!(session_of(&claims), downstream.grant.id.to_string());
    assert_eq!(
        claims["events"][CAEP_SESSION_REVOKED]["initiating_entity"],
        "policy"
    );
}

#[test]
fn a_bad_transmitter_stops_the_build() {
    let mut env = EnvironmentConfig::new("dev", SECRET);
    let mut t = transmitter();
    t.signing_key = Secret::new("not a key");
    env.signal_transmitter = Some(t);
    let err = SanMateo::builder()
        .server_url(SERVER)
        .environment(env)
        .store(Arc::new(MemoryStore::new()))
        .key_ring(keys())
        .transport(Arc::new(MemoryTransport::new()))
        .build()
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("signing_key"), "{err}");
}
