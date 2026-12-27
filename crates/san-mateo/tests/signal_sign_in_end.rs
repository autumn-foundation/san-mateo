//! Warden: a security event (ADR 0044) must end each MCP grant sign-in of
//! the end user, also when the access token of the sign-in is expired at
//! that time. An agent that sleeps longer than the life of its access
//! token has only a refresh token. Before the fix the event skipped the
//! expired grant, so the next refresh gave a new grant.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "../src/jwt_test_keys.rs"]
mod keys;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Duration;
use common::*;
use keys::SigningKey;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::provider::Catalog;
use san_mateo::service::{
    CAEP_SESSION_REVOKED, EnvironmentConfig, SanMateo, SignalIssuer, SignalOutcome, SignalSubject,
};
use san_mateo::store::MemoryStore;
use san_mateo::transport::{HttpResponse, MemoryTransport};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const IDP: &str = "https://acme.okta.com";
const CLIENT: &str = "https://client.example/oauth/meta.json";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";
/// RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;

struct Reply {
    status: StatusCode,
    location: String,
    body: Value,
}

struct Tokens {
    access: String,
    refresh: String,
}

/// `dev` has MCP sign-in, and takes SETs of the identity provider with
/// `opaque` subjects. The end user has a `crm` connection.
async fn fixture() -> (Harness, SigningKey) {
    let idp = SigningKey::p256("idp-1");
    let mut issuer = SignalIssuer::new(IDP);
    issuer.jwks = Some(idp.jwks());
    issuer.subject = SignalSubject::Opaque;
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.oauth_login_url = Some(LOGIN.to_owned());
    dev.signal_issuers = vec![issuer];

    let http = MemoryTransport::new();
    http.reply(
        "GET",
        CLIENT,
        HttpResponse::json(
            200,
            &json!({
                "client_id": CLIENT,
                "client_name": "Example agent",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
            }),
        ),
    );
    http.reply(
        "GET",
        NOTES,
        HttpResponse::json(200, &json!(["sentinel-note"])),
    );
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(memory.clone())
        .key_ring(common::keys())
        .transport(Arc::new(http.clone()))
        .clock(clock.clone())
        .entropy(Arc::new(SeqEntropy::default()))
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
    connect_crm(&h, "at-1", None, None).await;
    (h, idp)
}

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    content: (&str, String),
) -> Reply {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let (media, body) = content;
    if !media.is_empty() {
        req = req.header("content-type", media);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    Reply {
        status,
        location,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn form(pairs: &[(&str, &str)]) -> (&'static str, String) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    ("application/x-www-form-urlencoded", body)
}

fn tokens(body: &Value) -> Tokens {
    let text = |k: &str| body[k].as_str().unwrap_or_default().to_owned();
    Tokens {
        access: text("access_token"),
        refresh: text("refresh_token"),
    }
}

/// Signs an agent in to `/grant/mcp` for `end_user_id`: an access token of
/// one hour, and a sign-in of 30 days.
async fn sign_in(h: &Harness, end_user_id: &str) -> Tokens {
    let resource = format!("{SERVER}/grant/mcp");
    let (_, query) = form(&[
        ("response_type", "code"),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", &resource),
    ]);
    let uri = format!("/oauth2/dev/authorize?{query}");
    let r = send(h, "GET", &uri, None, ("", String::new())).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let id = query_of(&r.location)["request_id"].clone();
    let approval = json!({
        "end_user_id": end_user_id,
        "integrations": [{"key": "crm", "write": false}],
        "expires_in_ms": HOUR_MS,
        "refresh_for_ms": 30 * DAY_MS,
    });
    let uri = format!("/oauth2/requests/{id}/approve");
    let json = ("application/json", approval.to_string());
    let r = send(h, "POST", &uri, Some(SECRET), json).await;
    assert_eq!(r.status, StatusCode::OK);
    let code = query_of(r.body["redirect_to"].as_str().unwrap())["code"].clone();
    let exchange = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("code_verifier", VERIFIER),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("resource", &resource),
    ]);
    let r = send(h, "POST", "/oauth2/dev/token", None, exchange).await;
    assert_eq!(r.status, StatusCode::OK);
    tokens(&r.body)
}

async fn refresh(h: &Harness, token: &str) -> Reply {
    let body = form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", token),
        ("client_id", CLIENT),
    ]);
    send(h, "POST", "/oauth2/dev/token", None, body).await
}

/// A signed CAEP `session-revoked` SET for `end_user_id`.
fn session_revoked(h: &Harness, idp: &SigningKey, end_user_id: &str) -> String {
    idp.sign(
        &json!({"typ": "secevent+jwt"}),
        &json!({
            "iss": IDP,
            "aud": format!("{SERVER}/ssf/dev/push"),
            "iat": now(h).timestamp(),
            "jti": format!("set-{end_user_id}"),
            "sub_id": {"format": "opaque", "id": end_user_id},
            "events": {CAEP_SESSION_REVOKED: {"initiating_entity": "admin"}},
        }),
    )
}

async fn push(h: &Harness, set: String) {
    let body = ("application/secevent+jwt", set);
    let r = send(h, "POST", "/ssf/dev/push", None, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
}

/// The agent refreshes and reads the notes of the end user. Returns the
/// status of the refresh.
async fn refresh_and_read(h: &Harness, token: &str) -> StatusCode {
    let r = refresh(h, token).await;
    if r.status == StatusCode::OK {
        let access = tokens(&r.body).access;
        let uri = "/grant/proxy/crm/v3/notes";
        send(h, "GET", uri, Some(&access), ("", String::new())).await;
    } else {
        assert_eq!(r.body["error"], "invalid_grant");
    }
    r.status
}

#[tokio::test]
async fn a_security_event_ends_a_sign_in_whose_access_token_is_expired() {
    let (h, idp) = fixture().await;
    let agent = sign_in(&h, &end_user().id).await;
    // The agent sleeps. Its access token of one hour ends.
    h.clock.advance(Duration::hours(2));
    // The identity provider ends the session of the person.
    push(&h, session_revoked(&h, &idp, &end_user().id)).await;
    // The agent wakes with its refresh token.
    h.clock.advance(Duration::hours(8));
    let status = refresh_and_read(&h, &agent.refresh).await;
    assert_eq!(
        h.http.requests_to(NOTES).len(),
        0,
        "the agent read the account of the person after the security event"
    );
    assert_eq!(status, StatusCode::BAD_REQUEST, "the sign-in is ended");
}

#[tokio::test]
async fn a_security_event_ends_a_sign_in_whose_access_token_is_live() {
    let (h, idp) = fixture().await;
    let agent = sign_in(&h, &end_user().id).await;
    push(&h, session_revoked(&h, &idp, &end_user().id)).await;
    let status = refresh_and_read(&h, &agent.refresh).await;
    assert_eq!(h.http.requests_to(NOTES).len(), 0);
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_security_event_leaves_the_sleeping_sign_in_of_another_person() {
    let (h, idp) = fixture().await;
    let agent = sign_in(&h, &end_user().id).await;
    h.clock.advance(Duration::hours(2));
    push(&h, session_revoked(&h, &idp, "user-2")).await;
    let status = refresh_and_read(&h, &agent.refresh).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.http.requests_to(NOTES).len(), 1);
}

/// The count of a SET is the grants that were live. An expired grant was
/// ended before the event, so it does not count.
#[tokio::test]
async fn a_security_event_counts_only_the_live_grants() {
    let (h, idp) = fixture().await;
    sign_in(&h, &end_user().id).await;
    h.clock.advance(Duration::hours(2));
    sign_in(&h, &end_user().id).await;
    let set = session_revoked(&h, &idp, &end_user().id);
    let outcome = h.san.receive_signal("dev", None, &set).await.unwrap();
    let Ok(SignalOutcome::Revoked { grants, .. }) = outcome else {
        panic!("the SET revokes");
    };
    assert_eq!(grants, 1);
}

/// The owner stops the agents of a person (ADR 0060). A sleeping agent has
/// no live grant, so the access does not show it, but the stop must end its
/// sign-in too.
#[tokio::test]
async fn an_owner_stop_ends_a_sign_in_whose_access_token_is_expired() {
    let (h, _) = fixture().await;
    let person = end_user().id;
    let agent = sign_in(&h, &person).await;
    let other = sign_in(&h, "user-2").await;
    h.clock.advance(Duration::hours(2));
    let access = h.san.agent_access("dev", &person).await.unwrap();
    assert!(access.grants.is_empty(), "the grant is expired");

    let body = json!({"end_user_id": person}).to_string();
    let content = ("application/json", body);
    let r = send(&h, "POST", "/grants/revoke", Some(SECRET), content).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["data"]["ended"], 0, "no grant was live");

    let status = refresh_and_read(&h, &agent.refresh).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the sign-in is ended");
    assert_eq!(h.http.requests_to(NOTES).len(), 0);
    assert_eq!(refresh(&h, &other.refresh).await.status, StatusCode::OK);
}
