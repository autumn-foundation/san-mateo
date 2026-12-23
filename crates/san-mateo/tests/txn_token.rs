//! Delegation chains that a downstream can read (ADR 0045): the signed
//! transaction token on a grant call, its key set, and the actor chain in
//! the OCSF export.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

#[path = "../src/jwt_test_keys.rs"]
mod keys;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::functions::Registry;
use san_mateo::jwt::{Jwks, Jwt};
use san_mateo::provider::Catalog;
use san_mateo::proxy::ProxySettings;
use san_mateo::service::{EnvironmentConfig, SanMateo, TxnTokenConfig, grant_actor};
use san_mateo::store::MemoryStore;
use san_mateo::transport::{HttpResponse, MemoryTransport};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const ISSUER: &str = "https://sm.example.com/txn-token/dev";

/// A harness whose `dev` environment has the transaction tokens of
/// `txn`, with one integration for each test provider.
async fn harness_txn(txn: Option<TxnTokenConfig>) -> Harness {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = webhooks();
    dev.txn_tokens = txn;
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .environment(EnvironmentConfig::new("prod", PROD_SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(memory.clone())
        .key_ring(common::keys())
        .transport(Arc::new(http.clone()))
        .clock(clock.clone())
        .entropy(Arc::new(SeqEntropy::default()))
        .proxy_settings(ProxySettings {
            initial_backoff_ms: 0,
            max_wait_ms: 5_000,
            ..ProxySettings::default()
        })
        .registry(Registry::new())
        .build()
        .unwrap();
    let h = Harness {
        san,
        http,
        clock,
        store: memory,
        keys: common::keys(),
    };
    add_integrations(&h).await;
    h
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Vec<(String, String)>, Value) {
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
    let head = res
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        head,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A root grant for `user-1` on crm, and a child narrowed from it, and a
/// grandchild narrowed from the child. Returns the three tokens and ids.
async fn chain(h: &Harness) -> [(String, Uuid); 3] {
    connect_crm(h, "at-1", None, None).await;
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (status, _, root) = call(
        h,
        "POST",
        "/grants",
        &[("authorization", AUTH)],
        Some(json!({
            "display_name": "planner",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": true}],
            "expires_in_ms": 86_400_000,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{root}");
    let mut out = vec![(
        root["data"]["token"].as_str().unwrap().to_owned(),
        Uuid::parse_str(root["data"]["id"].as_str().unwrap()).unwrap(),
    )];
    for name in ["researcher", "writer"] {
        h.clock.advance(chrono::Duration::seconds(1));
        let parent = format!("Bearer {}", out.last().unwrap().0);
        let (status, _, child) = call(
            h,
            "POST",
            "/grants/narrow",
            &[("authorization", &parent)],
            Some(json!({"display_name": name})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{child}");
        out.push((
            child["data"]["token"].as_str().unwrap().to_owned(),
            Uuid::parse_str(child["data"]["id"].as_str().unwrap()).unwrap(),
        ));
    }
    out.try_into().unwrap()
}

fn txn_header(h: &Harness) -> Option<String> {
    let sent = h.http.requests_to(NOTES);
    let last = sent.last().unwrap();
    last.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("txn-token"))
        .map(|(_, v)| v.clone())
}

#[tokio::test]
async fn a_grant_call_carries_a_signed_chain_that_the_upstream_can_check() {
    let pem = keys::rsa_pem();
    let mut txn = TxnTokenConfig::new(pem, "txn-1").audience("crm", "crm.acme.example");
    txn.intent = true;
    let h = harness_txn(Some(txn)).await;
    let [(_, root), (_, middle), (token, leaf)] = chain(&h).await;
    h.clock.advance(chrono::Duration::seconds(1));
    let bearer = format!("Bearer {token}");
    let (status, _, body) = call(
        &h,
        "POST",
        "/grant/proxy/crm/v3/notes?q=secret",
        &[
            ("authorization", &bearer),
            ("san-mateo-intent", "add%20a%20note"),
            // The agent cannot send a token of its own.
            ("san-mateo-proxy-txn-token", "forged"),
        ],
        Some(json!({"text": "hi"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let sent = h.http.requests_to(NOTES);
    let headers = &sent.last().unwrap().headers;
    let tokens: Vec<&String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("txn-token"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(tokens.len(), 1, "one token, never the forged one");
    assert_ne!(tokens[0], "forged");
    assert!(!headers.iter().any(|(k, _)| k.starts_with("san-mateo")));

    // The upstream reads the key set from the open route and checks the token.
    let (status, head, key_set) = call(&h, "GET", "/txn-token/dev/jwks", &[], None).await;
    assert_eq!(status, StatusCode::OK, "{key_set}");
    assert!(
        head.iter()
            .any(|(k, v)| k == "content-type" && v == "application/jwk-set+json")
    );
    assert_eq!(key_set["keys"][0]["kid"], "txn-1");
    assert!(key_set["keys"][0].get("d").is_none(), "no private part");
    let jwks = Jwks::from_value(&key_set).unwrap();
    let jwt = Jwt::parse(tokens[0]).unwrap();
    assert!(jwks.verify(&jwt));
    assert_eq!(jwt.header_str("typ"), Some("txntoken+jwt"));
    assert_eq!(jwt.header_str("kid"), Some("txn-1"));
    assert_eq!(jwt.claim_str("iss"), Some(ISSUER));
    assert!(jwt.audience_is("crm.acme.example"));
    assert_eq!(jwt.claim_str("sub"), Some("user-1"));
    assert_eq!(jwt.claim_str("scope"), Some("crm:write"));
    let claims = claims_of(tokens[0]);
    assert_eq!(claims["act"]["sub"], grant_actor(leaf));
    assert_eq!(
        claims["actchain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["sub"].clone())
            .collect::<Vec<_>>(),
        vec![json!(grant_actor(root)), json!(grant_actor(middle))]
    );
    assert_eq!(claims["tctx"]["path"], "/v3/notes", "no query string");
    assert_eq!(claims["agentic_ctx"]["intent"], "add a note");
    let iat = claims["iat"].as_i64().unwrap();
    assert_eq!(claims["exp"].as_i64().unwrap() - iat, 60);
    assert_eq!(iat, now(&h).timestamp());

    // The `txn` claim is the id of the OCSF event of the same call, and the
    // event has the same chain.
    let (status, _, page) = call(&h, "GET", "/audit/ocsf", &[("authorization", AUTH)], None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let event = page["data"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(event["metadata"]["uid"], claims["txn"]);
    let sm = &event["unmapped"]["san_mateo"];
    assert_eq!(sm["act"], claims["act"]);
    assert_eq!(
        sm["actchain"],
        json!([{"sub": grant_actor(root)}, {"sub": grant_actor(middle)}])
    );
    assert!(sm.get("actchain_truncated").is_none());
    assert!(!page.to_string().contains("smg_"));
}

/// Decodes the claims of a compact JWS, with no check.
fn claims_of(token: &str) -> Value {
    use base64::Engine as _;
    let part = token.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn the_intent_stays_home_unless_the_owner_turns_it_on() {
    let txn = TxnTokenConfig::new(keys::rsa_pem(), "k").audience("crm", "crm.acme.example");
    let h = harness_txn(Some(txn)).await;
    let [_, _, (token, _)] = chain(&h).await;
    let bearer = format!("Bearer {token}");
    let (status, _, _) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[("authorization", &bearer), ("san-mateo-intent", "read")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claims = claims_of(&txn_header(&h).unwrap());
    assert!(claims.get("agentic_ctx").is_none());
    assert_eq!(claims["scope"], "crm:read");
}

#[tokio::test]
async fn the_token_never_outlives_the_chain() {
    let mut txn = TxnTokenConfig::new(keys::rsa_pem(), "k").audience("crm", "crm.acme.example");
    txn.ttl_ms = 300_000;
    let h = harness_txn(Some(txn)).await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (_, _, root) = call(
        &h,
        "POST",
        "/grants",
        &[("authorization", AUTH)],
        Some(json!({
            "display_name": "short",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 30_000,
        })),
    )
    .await;
    let bearer = format!("Bearer {}", root["data"]["token"].as_str().unwrap());
    let (status, _, _) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claims = claims_of(&txn_header(&h).unwrap());
    assert_eq!(claims["exp"].as_i64().unwrap(), now(&h).timestamp() + 30);
    assert_eq!(claims["actchain"], json!([]));
}

#[tokio::test]
async fn an_integration_that_is_not_listed_gets_no_token() {
    let txn = TxnTokenConfig::new(keys::rsa_pem(), "k").audience("zen", "zen.acme.example");
    let h = harness_txn(Some(txn)).await;
    let [_, _, (token, _)] = chain(&h).await;
    let bearer = format!("Bearer {token}");
    let (status, _, _) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[
            ("authorization", &bearer),
            ("san-mateo-proxy-txn-token", "forged"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        txn_header(&h),
        None,
        "no token, and the forged one is dropped"
    );
}

#[tokio::test]
async fn a_refused_call_sends_nothing_and_the_key_set_hides_unknown_environments() {
    let txn = TxnTokenConfig::new(keys::rsa_pem(), "k").audience("crm", "crm.acme.example");
    let h = harness_txn(Some(txn)).await;
    let [_, _, (token, _)] = chain(&h).await;
    let bearer = format!("Bearer {token}");
    let before = h.http.requests_to(NOTES).len();
    let (status, _, _) = call(
        &h,
        "GET",
        "/grant/proxy/zen/v1/me",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(h.http.requests_to(NOTES).len(), before);

    for env in ["prod", "nope"] {
        let (status, head, body) =
            call(&h, "GET", &format!("/txn-token/{env}/jwks"), &[], None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{env}");
        assert_eq!(body["error"]["code"], "unknown_txn_token_issuer");
        assert!(
            head.iter()
                .any(|(k, v)| k == "san-mateo-error" && v == "unknown_txn_token_issuer")
        );
    }
}

#[tokio::test]
async fn with_no_configuration_no_call_carries_a_token() {
    let h = harness_txn(None).await;
    let [_, _, (token, _)] = chain(&h).await;
    let bearer = format!("Bearer {token}");
    let (status, _, _) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(txn_header(&h), None);
    // The OCSF export still has the chain.
    let (_, _, page) = call(&h, "GET", "/audit/ocsf", &[("authorization", AUTH)], None).await;
    let event = page["data"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(
        event["unmapped"]["san_mateo"]["actchain"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn a_bad_configuration_fails_the_build() {
    let pem = keys::rsa_pem();
    for bad in [
        TxnTokenConfig::new("not a key", "k").audience("crm", "a"),
        TxnTokenConfig::new(pem.clone(), "k"),
        TxnTokenConfig::new(pem, "").audience("crm", "a"),
    ] {
        let mut dev = EnvironmentConfig::new("dev", SECRET);
        dev.txn_tokens = Some(bad);
        let built = SanMateo::builder()
            .server_url(SERVER)
            .environment(dev)
            .key_ring(common::keys())
            .transport(Arc::new(MemoryTransport::new()))
            .build();
        assert!(built.is_err());
    }
}

/// A held call with a transaction token goes through after the approval.
/// Each send gets a new token, so the hash of the call must not include
/// it (ADR 0050). The agent also sends its own `Txn-Token`, which never
/// goes upstream.
#[tokio::test]
async fn an_approved_call_carries_its_token_once() {
    let txn = TxnTokenConfig::new(keys::rsa_pem(), "k").audience("crm", "crm.acme.example");
    let h = harness_txn(Some(txn)).await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    let (status, _, body) = call(
        &h,
        "POST",
        "/grants",
        &[("authorization", AUTH)],
        Some(json!({
            "display_name": "agent",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": true}],
            "expires_in_ms": 3_600_000,
            "approval": "writes",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bearer = format!("Bearer {}", body["data"]["token"].as_str().unwrap());
    let headers = [("authorization", bearer.as_str()), ("txn-token", "forged")];
    let send = || {
        call(
            &h,
            "POST",
            "/grant/proxy/crm/v3/notes",
            &headers,
            Some(json!({"text": "hi"})),
        )
    };
    let (status, _, held) = send().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{held}");
    assert_eq!(held["error"]["code"], "approval_pending");
    let id = held["error"]["approval"]["id"].as_str().unwrap().to_owned();
    let (status, _, body) = call(
        &h,
        "POST",
        &format!("/grant-approvals/{id}/approve"),
        &[("authorization", AUTH)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = send().await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = txn_header(&h).unwrap();
    assert_ne!(token, "forged");
    assert_eq!(claims_of(&token)["scope"], "crm:write");
    let (status, _, again) = send().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{again}");
    assert_eq!(again["error"]["code"], "approval_pending");
    assert_eq!(h.http.requests_to(NOTES).len(), 1);
}
