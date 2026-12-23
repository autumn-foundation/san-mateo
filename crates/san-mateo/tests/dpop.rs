//! DPoP on grant tokens (RFC 9449, ADR 0046): a grant bound to a key at
//! creation or by its first proof, the proof checks, replay, narrowing,
//! each holder route, and a router nested under a prefix.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

mod common;

#[path = "../src/jwt_test_keys.rs"]
mod keys;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use common::*;
use keys::SigningKey;
use san_mateo::dpop::token_hash;
use san_mateo::jwt::PublicJwk;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const PROXY_PATH: &str = "/grant/proxy/crm/v3/notes";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }

    fn code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }

    fn challenge(&self) -> String {
        self.headers
            .get_all("www-authenticate")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

async fn send(
    app: Router,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> Reply {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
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
    let headers = res.headers().clone();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> Reply {
    send(
        san_mateo::api::router(h.san.clone()),
        method,
        uri,
        headers,
        body,
    )
    .await
}

fn jkt(key: &SigningKey) -> String {
    PublicJwk::from_value(&key.jwk())
        .unwrap()
        .thumbprint()
        .to_owned()
}

/// A DPoP proof of `key` for `method` to `url` with `token`.
fn proof(h: &Harness, key: &SigningKey, method: &str, url: &str, token: &str, jti: &str) -> String {
    let iat = now(h).timestamp();
    key.sign(
        &json!({"typ": "dpop+jwt", "jwk": key.jwk()}),
        &json!({"jti": jti, "htm": method, "htu": url, "iat": iat, "ath": token_hash(token)}),
    )
}

fn dpop_headers(token: &str, proof: String) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("DPoP {token}")), ("dpop", proof)]
}

fn bearer(token: &str) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {token}"))]
}

async fn new_grant(h: &Harness, extra: Value) -> (String, String) {
    let mut body = json!({
        "display_name": "agent-1",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true}],
        "expires_in_ms": DAY_MS,
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let r = call(
        h,
        "POST",
        "/grants",
        &[(AUTH.0, AUTH.1.to_owned())],
        Some(body),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let d = &r.json()["data"];
    (
        d["id"].as_str().unwrap().to_owned(),
        d["token"].as_str().unwrap().to_owned(),
    )
}

async fn grant_json(h: &Harness, id: &str) -> Value {
    let r = call(
        h,
        "GET",
        &format!("/grants/{id}"),
        &[(AUTH.0, AUTH.1.to_owned())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    r.json()["data"].clone()
}

async fn ready_crm() -> Harness {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    h
}

fn url(path: &str) -> String {
    format!("{SERVER}{path}")
}

#[tokio::test]
async fn a_bound_grant_takes_its_key_and_nothing_else() {
    let h = ready_crm().await;
    let key = SigningKey::p256("agent");
    let (id, token) = new_grant(&h, json!({"dpop_jkt": jkt(&key)})).await;
    let g = grant_json(&h, &id).await;
    assert_eq!(g["require_dpop"], true);
    assert_eq!(g["dpop_jkt"], jkt(&key));

    // A bearer request, as with a stolen token, is refused.
    let r = call(&h, "GET", PROXY_PATH, &bearer(&token), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "dpop_required");
    assert!(
        r.challenge().contains("DPoP algs=\"ES256 RS256\""),
        "{}",
        r.challenge()
    );
    // The DPoP scheme with no proof is refused too.
    let r = call(
        &h,
        "GET",
        PROXY_PATH,
        &[("authorization", format!("DPoP {token}"))],
        None,
    )
    .await;
    assert_eq!(r.code(), "invalid_dpop_proof");
    assert!(r.challenge().contains("error=\"invalid_dpop_proof\""));
    assert!(h.http.requests_to(NOTES).is_empty());

    // A good proof passes. The query does not count in the htu.
    let p = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j1");
    let r = call(
        &h,
        "GET",
        &format!("{PROXY_PATH}?limit=5"),
        &dpop_headers(&token, p.clone()),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let sent = h.http.requests_to(NOTES);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].header_value("dpop"), None, "the proof stays here");
    assert_eq!(sent[0].header_value("authorization"), Some("Bearer at-1"));

    // The same proof again is a replay.
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");

    // Another key, another method, another URL and another token fail.
    let thief = SigningKey::p256("thief");
    let p = proof(&h, &thief, "GET", &url(PROXY_PATH), &token, "j2");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "dpop_wrong_key");
    assert!(r.challenge().contains("error=\"invalid_token\""));
    let p = proof(&h, &key, "POST", &url(PROXY_PATH), &token, "j3");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");
    let p = proof(
        &h,
        &key,
        "GET",
        &url("/grant/proxy/crm/v3/other"),
        &token,
        "j4",
    );
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");
    let p = proof(&h, &key, "GET", &url(PROXY_PATH), "smg_other", "j5");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");

    // Two proofs are one too many.
    let a = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j6");
    let b = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j7");
    let mut headers = dpop_headers(&token, a);
    headers.push(("dpop", b));
    let r = call(&h, "GET", PROXY_PATH, &headers, None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");

    // An old proof fails.
    let old = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j8");
    h.clock.advance(chrono::Duration::minutes(3));
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, old), None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");
    assert_eq!(
        h.http.requests_to(NOTES).len(),
        1,
        "no refused call went out"
    );
}

#[tokio::test]
async fn the_first_proof_binds_a_grant_that_requires_dpop() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!({"require_dpop": true})).await;
    assert_eq!(grant_json(&h, &id).await["dpop_jkt"], Value::Null);
    let r = call(&h, "GET", PROXY_PATH, &bearer(&token), None).await;
    assert_eq!(r.code(), "dpop_required");

    let key = SigningKey::rsa("agent");
    let p = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j1");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(grant_json(&h, &id).await["dpop_jkt"], jkt(&key));

    // Now only that key works.
    let late = SigningKey::p256("late");
    let p = proof(&h, &late, "GET", &url(PROXY_PATH), &token, "j2");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "dpop_wrong_key");
    let p = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j3");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn a_bearer_grant_takes_no_dpop_request() {
    let h = ready_crm().await;
    let (id, token) = new_grant(&h, json!({})).await;
    let g = grant_json(&h, &id).await;
    assert_eq!(
        (g["require_dpop"].clone(), g["dpop_jkt"].clone()),
        (json!(false), Value::Null)
    );
    let key = SigningKey::p256("agent");
    let p = proof(&h, &key, "GET", &url(PROXY_PATH), &token, "j1");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "dpop_not_required");
    let r = call(&h, "GET", PROXY_PATH, &bearer(&token), None).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn a_bad_thumbprint_is_refused_at_creation() {
    let h = ready().await;
    for bad in [
        "short",
        "x".repeat(43).replace('x', "+").as_str(),
        &"a".repeat(44),
    ] {
        let r = call(
            &h,
            "POST",
            "/grants",
            &[(AUTH.0, AUTH.1.to_owned())],
            Some(json!({
                "display_name": "a", "end_user_id": "u", "expires_in_ms": DAY_MS,
                "integrations": [{"key": "crm", "write": false}], "dpop_jkt": bad,
            })),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn a_narrowed_grant_keeps_dpop_and_can_name_a_sub_agent_key() {
    let h = ready_crm().await;
    let key = SigningKey::p256("agent");
    let (_, token) = new_grant(&h, json!({"dpop_jkt": jkt(&key)})).await;

    // Narrowing is a holder route: it needs a proof too.
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &bearer(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(r.code(), "dpop_required");

    // A child with no key of its own keeps the key of its parent, even
    // when it asks for no DPoP.
    let p = proof(&h, &key, "POST", &url("/grants/narrow"), &token, "n1");
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &dpop_headers(&token, p),
        Some(json!({"require_dpop": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let child = r.json()["data"].clone();
    assert_eq!(child["require_dpop"], true);
    assert_eq!(child["dpop_jkt"], jkt(&key));

    // A child for a sub-agent with its own key.
    let sub = SigningKey::rsa("sub");
    let p = proof(&h, &key, "POST", &url("/grants/narrow"), &token, "n2");
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &dpop_headers(&token, p),
        Some(json!({"dpop_jkt": jkt(&sub), "integrations": [{"key": "crm", "write": false}]})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let sub_token = r.json()["data"]["token"].as_str().unwrap().to_owned();
    let p = proof(&h, &key, "GET", &url(PROXY_PATH), &sub_token, "s1");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&sub_token, p), None).await;
    assert_eq!(
        r.code(),
        "dpop_wrong_key",
        "the parent key does not use the child"
    );
    let p = proof(&h, &sub, "GET", &url(PROXY_PATH), &sub_token, "s2");
    let r = call(&h, "GET", PROXY_PATH, &dpop_headers(&sub_token, p), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
}

#[tokio::test]
async fn a_bearer_grant_can_make_a_dpop_child() {
    let h = ready_crm().await;
    let (_, token) = new_grant(&h, json!({})).await;
    let sub = SigningKey::p256("sub");
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &bearer(&token),
        Some(json!({"dpop_jkt": jkt(&sub)})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let child = r.json()["data"]["token"].as_str().unwrap().to_owned();
    let r = call(&h, "GET", PROXY_PATH, &bearer(&child), None).await;
    assert_eq!(r.code(), "dpop_required");
}

#[tokio::test]
async fn each_holder_route_refuses_a_bearer_request_for_a_dpop_grant() {
    let h = ready_crm().await;
    let key = SigningKey::p256("agent");
    let (_, token) = new_grant(&h, json!({"dpop_jkt": jkt(&key)})).await;
    let routes: [(&str, &str, Option<Value>); 8] = [
        ("GET", "/grant", None),
        ("POST", "/grant/check", Some(json!({"integration": "crm"}))),
        ("GET", "/grant/tree", None),
        ("GET", "/grant/runway", None),
        ("POST", "/grants/narrow", Some(json!({}))),
        ("GET", PROXY_PATH, None),
        (
            "POST",
            "/grant/mcp",
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
        ),
        ("POST", "/grant/release", None),
    ];
    for (i, (method, path, body)) in routes.iter().enumerate() {
        let r = call(&h, method, path, &bearer(&token), body.clone()).await;
        assert_eq!(r.code(), "dpop_required", "{method} {path}");
        // With a proof, each route works. Release goes last: it ends the grant.
        let p = proof(&h, &key, method, &url(path), &token, &format!("r{i}"));
        let mut headers = dpop_headers(&token, p);
        if *path == "/grant/mcp" {
            headers.push(("accept", "application/json, text/event-stream".to_owned()));
        }
        let r = call(&h, method, path, &headers, body.clone()).await;
        assert!(
            r.status.is_success(),
            "{method} {path}: {} {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        );
    }
}

#[tokio::test]
async fn a_nested_router_takes_the_url_that_the_client_used() {
    let h = ready_crm().await;
    let key = SigningKey::p256("agent");
    let (_, token) = new_grant(&h, json!({"dpop_jkt": jkt(&key)})).await;
    let app = || Router::new().nest("/sm", san_mateo::api::router(h.san.clone()));
    let nested = format!("/sm{PROXY_PATH}");
    let p = proof(&h, &key, "GET", &url(&nested), &token, "n1");
    let r = send(app(), "GET", &nested, &dpop_headers(&token, p), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    // A URL on another host is refused.
    let p = proof(
        &h,
        &key,
        "GET",
        &format!("https://evil.example.com{nested}"),
        &token,
        "n2",
    );
    let r = send(app(), "GET", &nested, &dpop_headers(&token, p), None).await;
    assert_eq!(r.code(), "invalid_dpop_proof");
}

#[tokio::test]
async fn the_tool_route_refuses_a_bearer_request_for_a_dpop_grant() {
    let h = ready_crm().await;
    let key = SigningKey::p256("agent");
    let (_, token) = new_grant(&h, json!({"dpop_jkt": jkt(&key)})).await;
    let r = call(
        &h,
        "POST",
        "/grant/tools/crm/create-note",
        &bearer(&token),
        Some(json!({"input": {}})),
    )
    .await;
    assert_eq!(r.code(), "dpop_required");
}

/// The holder route of approval-gated grants (ADR 0050) takes a grant token
/// through the DPoP sender check, as each other holder route does. A held
/// call of a bound grant gives a ticket, and only the key reads it.
#[tokio::test]
async fn the_approval_route_of_a_bound_grant_needs_its_key() {
    let h = ready_crm().await;
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    let key = SigningKey::p256("agent");
    let (_, token) = new_grant(&h, json!({"dpop_jkt": jkt(&key), "approval": "writes"})).await;
    let p = proof(&h, &key, "POST", &url(PROXY_PATH), &token, "a1");
    let r = call(
        &h,
        "POST",
        PROXY_PATH,
        &dpop_headers(&token, p),
        Some(json!({"text": "hi"})),
    )
    .await;
    assert_eq!(r.code(), "approval_pending");
    let id = r.json()["error"]["approval"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/grant/approvals/{id}");
    let r = call(&h, "GET", &path, &bearer(&token), None).await;
    assert_eq!(r.code(), "dpop_required");
    let p = proof(&h, &key, "GET", &url(&path), &token, "a2");
    let r = call(&h, "GET", &path, &dpop_headers(&token, p), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["data"]["status"], "pending");
}
