//! DPoP on MCP sign-in tokens (RFC 9449, ADR 0046): a proof at the token
//! endpoint binds the access token and the refresh token to the key of the
//! client. A bound API key takes only DPoP requests on `/mcp` and on the
//! REST routes. A bound grant takes only DPoP requests on `/grant/mcp`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

#[path = "../src/jwt_test_keys.rs"]
mod keys;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use common::*;
use keys::SigningKey;
use san_mateo::dpop::token_hash;
use san_mateo::jwt::PublicJwk;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CLIENT: &str = "https://client.example/oauth/meta.json";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";
/// RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const TOKEN_URL: &str = "https://sm.example.com/oauth2/dev/token";
const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn challenge(&self) -> String {
        self.headers
            .get_all("www-authenticate")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or_default()
    }
}

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
    content_type: &str,
    body: &str,
) -> Reply {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    if !body.is_empty() {
        req = req.header("content-type", content_type);
    }
    let res = app
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn jkt(key: &SigningKey) -> String {
    PublicJwk::from_value(&key.jwk())
        .unwrap()
        .thumbprint()
        .to_owned()
}

/// A DPoP proof of `key`. With a token, the proof has its `ath`.
fn proof(
    h: &Harness,
    key: &SigningKey,
    method: &str,
    url: &str,
    token: Option<&str>,
    jti: &str,
) -> String {
    let mut claims = json!({"jti": jti, "htm": method, "htu": url, "iat": now(h).timestamp()});
    if let Some(t) = token {
        claims["ath"] = json!(token_hash(t));
    }
    key.sign(&json!({"typ": "dpop+jwt", "jwk": key.jwk()}), &claims)
}

fn bearer(token: &str) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {token}"))]
}

fn dpop(token: &str, proof: String) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("DPoP {token}")), ("dpop", proof)]
}

fn serve_client(h: &Harness) {
    h.http.reply(
        "GET",
        CLIENT,
        HttpResponse::json(
            200,
            &json!({
                "client_id": CLIENT,
                "client_name": "Example agent",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            }),
        ),
    );
}

/// Runs the authorize and approve steps for `resource`. Returns the code.
async fn code(h: &Harness, resource: &str, approval: &Value) -> String {
    let uri = format!(
        "/oauth2/dev/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", CLIENT),
            ("redirect_uri", REDIRECT),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", resource),
            ("state", "st-1"),
            ("scope", "mcp"),
        ])
    );
    let r = send(h, "GET", &uri, &[], "", "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let loc = r.headers["location"].to_str().unwrap();
    let id = query_of(loc)["request_id"].clone();
    let r = send(
        h,
        "POST",
        &format!("/oauth2/requests/{id}/approve"),
        &bearer(SECRET),
        "application/json",
        &approval.to_string(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    query_of(r.body["redirect_to"].as_str().unwrap())["code"].clone()
}

async fn token(h: &Harness, pairs: &[(&str, &str)], proof: Option<String>) -> Reply {
    let headers: Vec<(&str, String)> = proof.into_iter().map(|p| ("dpop", p)).collect();
    send(
        h,
        "POST",
        "/oauth2/dev/token",
        &headers,
        "application/x-www-form-urlencoded",
        &form(pairs),
    )
    .await
}

async fn exchange(h: &Harness, code: &str, resource: &str, proof: Option<String>) -> Reply {
    token(
        h,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", VERIFIER),
            ("client_id", CLIENT),
            ("redirect_uri", REDIRECT),
            ("resource", resource),
        ],
        proof,
    )
    .await
}

async fn refresh(h: &Harness, refresh_token: &str, proof: Option<String>) -> Reply {
    token(
        h,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLIENT),
        ],
        proof,
    )
    .await
}

async fn tools_list(h: &Harness, path: &str, headers: &[(&str, String)]) -> Reply {
    send(
        h,
        "POST",
        path,
        headers,
        "application/json",
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
    )
    .await
}

fn s(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_owned()
}

fn mcp_url() -> String {
    format!("{SERVER}/mcp")
}

fn mcp_approval() -> Value {
    json!({
        "scopes": ["environment:mcp", "environment:connections:list"],
        "expires_in_ms": HOUR_MS,
        "refresh_for_ms": DAY_MS,
    })
}

#[tokio::test]
async fn the_metadata_lists_the_dpop_algorithms() {
    let h = ready().await;
    for uri in [
        "/.well-known/oauth-authorization-server/oauth2/dev",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource/grant/mcp",
    ] {
        let r = send(&h, "GET", uri, &[], "", "").await;
        assert_eq!(r.status, StatusCode::OK, "{uri}");
        assert_eq!(
            r.body["dpop_signing_alg_values_supported"],
            json!(["ES256", "RS256"]),
            "{uri}"
        );
    }
}

#[tokio::test]
async fn a_proof_at_the_token_endpoint_binds_the_api_key() {
    let h = ready().await;
    serve_client(&h);
    let key = SigningKey::p256("client");
    let code = code(&h, &mcp_url(), &mcp_approval()).await;
    let p = proof(&h, &key, "POST", TOKEN_URL, None, "t1");
    let r = exchange(&h, &code, &mcp_url(), Some(p)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["token_type"], "DPoP");
    let access = s(&r.body, "access_token");

    // A bearer request, as with a stolen token, is refused.
    let r = tools_list(&h, "/mcp", &bearer(&access)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "dpop_required");
    assert!(r.challenge().contains("DPoP algs="), "{}", r.challenge());

    // A good proof passes, one time.
    let p = proof(&h, &key, "POST", &mcp_url(), Some(&access), "m1");
    let r = tools_list(&h, "/mcp", &dpop(&access, p.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = tools_list(&h, "/mcp", &dpop(&access, p)).await;
    assert_eq!(r.code(), "invalid_dpop_proof");

    // The key of another client fails.
    let thief = SigningKey::p256("thief");
    let p = proof(&h, &thief, "POST", &mcp_url(), Some(&access), "m2");
    let r = tools_list(&h, "/mcp", &dpop(&access, p)).await;
    assert_eq!(r.code(), "dpop_wrong_key");

    // A REST route of the key needs the proof too, with its own URL.
    let r = send(&h, "GET", "/connections", &bearer(&access), "", "").await;
    assert_eq!(r.code(), "dpop_required");
    let conns = format!("{SERVER}/connections");
    let p = proof(&h, &key, "GET", &conns, Some(&access), "r1");
    let r = send(&h, "GET", "/connections", &dpop(&access, p), "", "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let p = proof(&h, &key, "GET", &mcp_url(), Some(&access), "r2");
    let r = send(&h, "GET", "/connections", &dpop(&access, p), "", "").await;
    assert_eq!(r.code(), "invalid_dpop_proof", "another URL");
}

#[tokio::test]
async fn a_sign_in_with_no_proof_stays_a_bearer_sign_in() {
    let h = ready().await;
    serve_client(&h);
    let code = code(&h, &mcp_url(), &mcp_approval()).await;
    let r = exchange(&h, &code, &mcp_url(), None).await;
    assert_eq!(r.body["token_type"], "Bearer");
    let access = s(&r.body, "access_token");
    let r = tools_list(&h, "/mcp", &bearer(&access)).await;
    assert_eq!(r.status, StatusCode::OK);
    // The DPoP scheme for a bearer key is refused.
    let key = SigningKey::p256("client");
    let p = proof(&h, &key, "POST", &mcp_url(), Some(&access), "m1");
    let r = tools_list(&h, "/mcp", &dpop(&access, p)).await;
    assert_eq!(r.code(), "dpop_not_required");
    // So is the secret key of the configuration.
    let p = proof(
        &h,
        &key,
        "GET",
        &format!("{SERVER}/connections"),
        Some(SECRET),
        "m2",
    );
    let r = send(&h, "GET", "/connections", &dpop(SECRET, p), "", "").await;
    assert_eq!(r.code(), "dpop_not_required");
}

#[tokio::test]
async fn a_bad_proof_at_the_token_endpoint_is_refused() {
    let h = ready().await;
    serve_client(&h);
    let key = SigningKey::p256("client");
    let code = code(&h, &mcp_url(), &mcp_approval()).await;
    let bad = [
        proof(&h, &key, "POST", &mcp_url(), None, "t1"),
        proof(&h, &key, "GET", TOKEN_URL, None, "t2"),
        "not a jwt".to_owned(),
    ];
    for p in bad {
        let r = exchange(&h, &code, &mcp_url(), Some(p)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(r.body["error"], "invalid_dpop_proof", "{}", r.body);
    }
    // A refused proof does not use the code.
    let good = proof(&h, &key, "POST", TOKEN_URL, None, "t3");
    let r = exchange(&h, &code, &mcp_url(), Some(good.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // A proof works one time.
    let code2 = self::code(&h, &mcp_url(), &mcp_approval()).await;
    let r = exchange(&h, &code2, &mcp_url(), Some(good)).await;
    assert_eq!(r.body["error"], "invalid_dpop_proof", "{}", r.body);
}

#[tokio::test]
async fn a_bound_refresh_token_needs_the_same_key() {
    let h = ready().await;
    serve_client(&h);
    let key = SigningKey::rsa("client");
    let code = code(&h, &mcp_url(), &mcp_approval()).await;
    let p = proof(&h, &key, "POST", TOKEN_URL, None, "t1");
    let first = exchange(&h, &code, &mcp_url(), Some(p)).await.body;
    let refresh1 = s(&first, "refresh_token");

    // A refresh with a proof of the key gives a new bound pair.
    let p = proof(&h, &key, "POST", TOKEN_URL, None, "t2");
    let r = refresh(&h, &refresh1, Some(p)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["token_type"], "DPoP");
    let access2 = s(&r.body, "access_token");
    let refresh2 = s(&r.body, "refresh_token");
    let p = proof(&h, &key, "POST", &mcp_url(), Some(&access2), "m1");
    assert_eq!(
        tools_list(&h, "/mcp", &dpop(&access2, p)).await.status,
        StatusCode::OK
    );

    // A stolen refresh token with no proof, or with another key, ends the
    // sign-in.
    let thief = SigningKey::p256("thief");
    let p = proof(&h, &thief, "POST", TOKEN_URL, None, "t3");
    let r = refresh(&h, &refresh2, Some(p)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_dpop_proof", "{}", r.body);
    let p = proof(&h, &key, "POST", &mcp_url(), Some(&access2), "m2");
    assert_eq!(
        tools_list(&h, "/mcp", &dpop(&access2, p)).await.status,
        StatusCode::UNAUTHORIZED,
        "the sign-in is revoked"
    );
}

#[tokio::test]
async fn a_refresh_with_no_proof_ends_a_bound_sign_in() {
    let h = ready().await;
    serve_client(&h);
    let key = SigningKey::p256("client");
    let code = code(&h, &mcp_url(), &mcp_approval()).await;
    let p = proof(&h, &key, "POST", TOKEN_URL, None, "t1");
    let first = exchange(&h, &code, &mcp_url(), Some(p)).await.body;
    let r = refresh(&h, &s(&first, "refresh_token"), None).await;
    assert_eq!(r.body["error"], "invalid_dpop_proof", "{}", r.body);
    let access = s(&first, "access_token");
    let p = proof(&h, &key, "POST", &mcp_url(), Some(&access), "m1");
    assert_eq!(
        tools_list(&h, "/mcp", &dpop(&access, p)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_bearer_refresh_token_can_get_a_bound_access_token() {
    let h = ready().await;
    serve_client(&h);
    let code = code(&h, &mcp_url(), &mcp_approval()).await;
    let first = exchange(&h, &code, &mcp_url(), None).await.body;
    let key = SigningKey::p256("client");
    let p = proof(&h, &key, "POST", TOKEN_URL, None, "t1");
    let r = refresh(&h, &s(&first, "refresh_token"), Some(p)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["token_type"], "DPoP");
    let access = s(&r.body, "access_token");
    assert_eq!(
        tools_list(&h, "/mcp", &bearer(&access)).await.code(),
        "dpop_required"
    );
    // The refresh token stays a bearer token.
    let r = refresh(&h, &s(&r.body, "refresh_token"), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["token_type"], "Bearer");
}

#[tokio::test]
async fn a_grant_sign_in_with_a_proof_gives_a_bound_grant() {
    let h = ready().await;
    serve_client(&h);
    let resource = format!("{SERVER}/grant/mcp");
    let approval = json!({
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": false}],
        "expires_in_ms": HOUR_MS,
    });
    let code = code(&h, &resource, &approval).await;
    let key = SigningKey::p256("client");
    let p = proof(&h, &key, "POST", TOKEN_URL, None, "t1");
    let r = exchange(&h, &code, &resource, Some(p)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["token_type"], "DPoP");
    let grant = s(&r.body, "access_token");
    let r = tools_list(&h, "/grant/mcp", &bearer(&grant)).await;
    assert_eq!(r.code(), "dpop_required");
    let p = proof(&h, &key, "POST", &resource, Some(&grant), "g1");
    let r = tools_list(&h, "/grant/mcp", &dpop(&grant, p)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // A tool call passes too: the server sends its inner request.
    let p = proof(&h, &key, "POST", &resource, Some(&grant), "g3");
    let r = send(
        &h,
        "POST",
        "/grant/mcp",
        &dpop(&grant, p),
        "application/json",
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "grant_get", "arguments": {}}})
        .to_string(),
    )
    .await;
    assert_eq!(r.body["result"]["isError"], false, "{}", r.body);
    let p = proof(
        &h,
        &key,
        "GET",
        &format!("{SERVER}/grant"),
        Some(&grant),
        "g2",
    );
    let r = send(&h, "GET", "/grant", &dpop(&grant, p), "", "").await;
    assert_eq!(r.body["data"]["require_dpop"], true, "{}", r.body);
    assert_eq!(r.body["data"]["dpop_jkt"], jkt(&key));
}
