//! An OAuth code of one integration must not go to another integration.
//!
//! Threat: a malicious provider (`evil`) is one of the integrations of the
//! product, and its owner is also an end user of the product (Mallory).
//! Mallory starts a connect flow for the honest provider `mail` and keeps
//! its URL. A victim clicks "connect evil". The authorization endpoint of
//! `evil` sends the browser of the victim to the `mail` URL of Mallory, but
//! with the `state` of the victim. The victim agrees at `mail` (or `mail`
//! asks nothing, because the victim agreed before). With one callback URL
//! for all integrations, San Mateo sees the `state` of `evil` and posts the
//! `mail` code to the token endpoint of `evil`. Mallory then puts that code
//! in her own `mail` callback. PKCE does not help: the code has the
//! challenge of the flow of Mallory. Her connection gets the `mail` tokens
//! of the victim.
//!
//! RFC 9700 section 4.4 (mix-up): use a distinct redirect URI for each
//! issuer, and check it. `custom.own_callback` gives an integration its own
//! callback URL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use san_mateo::store::ConnectionFilter;
use san_mateo::{ConnectSessionInput, EndUser, Registry};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = r"
mail:
    auth_mode: OAUTH2
    authorization_url: https://mail.example.com/authorize
    token_url: https://mail.example.com/token
    proxy:
        base_url: https://api.mail.example.com
evil:
    auth_mode: OAUTH2
    authorization_url: https://evil.example.net/authorize
    token_url: https://evil.example.net/token
    proxy:
        base_url: https://api.evil.example.net
";

const MAIL_TOKEN: &str = "https://mail.example.com/token";
const EVIL_TOKEN: &str = "https://evil.example.net/token";
const VICTIM_CODE: &str = "code-SENTINEL-VICTIM";

struct Reply {
    status: StatusCode,
    location: Option<url::Url>,
    cookie: String,
    body: String,
}

impl Reply {
    /// The query of the `Location` header.
    fn query(&self) -> BTreeMap<String, String> {
        let url = self.location.as_ref().expect("a redirect");
        url.query_pairs().into_owned().collect()
    }
}

async fn send(h: &Harness, req: Request<Body>) -> Reply {
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let text = |v: &header::HeaderValue| v.to_str().unwrap().to_owned();
    let location = res
        .headers()
        .get(header::LOCATION)
        .map(|v| url::Url::parse(&text(v)).unwrap());
    let cookie = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| text(v).split(';').next().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("; ");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        location,
        cookie,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

/// The developer adds an integration through the API.
async fn add(h: &Harness, key: &str, custom: Value) -> Reply {
    let body = json!({
        "unique_key": key,
        "provider": key,
        "credentials": {"client_id": format!("{key}-client"), "client_secret": random_secret()},
        "custom": custom,
    });
    send(
        h,
        Request::builder()
            .method("POST")
            .uri("/integrations")
            .header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

/// `mail` has its own callback URL. `evil` uses the shared one.
async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    let mail = add(&h, "mail", json!({"own_callback": "true"})).await;
    assert_eq!(mail.status, StatusCode::OK, "{}", mail.body);
    let evil = add(&h, "evil", json!({})).await;
    assert_eq!(evil.status, StatusCode::OK, "{}", evil.body);
    h
}

async fn get(h: &Harness, uri: &str, cookie: &str) -> Reply {
    send(
        h,
        Request::builder()
            .uri(uri)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

/// The end user `user` clicks "connect `key`" in a new browser.
async fn start(h: &Harness, user: &str, key: &str) -> Reply {
    let session = h
        .san
        .create_connect_session(
            "dev",
            ConnectSessionInput {
                end_user: Some(EndUser {
                    id: user.to_owned(),
                    ..EndUser::default()
                }),
                ..ConnectSessionInput::default()
            },
        )
        .await
        .unwrap();
    let r = get(
        h,
        &format!(
            "/oauth/connect/{key}?connect_session_token={}",
            session.token.expose()
        ),
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
    r
}

/// The path of the redirect URI that a flow sends to the provider.
fn callback_path(flow: &Reply) -> String {
    let uri = url::Url::parse(&flow.query()["redirect_uri"]).unwrap();
    uri.path().to_owned()
}

async fn connections_of(h: &Harness, user: &str) -> usize {
    h.san
        .list_connections(
            "dev",
            &ConnectionFilter {
                end_user_id: Some(user.to_owned()),
                ..ConnectionFilter::default()
            },
        )
        .await
        .unwrap()
        .len()
}

/// The token endpoints: `mail` accepts the code, `evil` keeps what it gets.
fn token_endpoints(h: &Harness) {
    h.http
        .reply("POST", MAIL_TOKEN, token_reply("at-mail", None, None));
    h.http
        .reply("POST", EVIL_TOKEN, token_reply("at-evil", None, None));
}

fn evil_has_the_code(h: &Harness) -> bool {
    h.http
        .requests_to(EVIL_TOKEN)
        .iter()
        .any(|r| String::from_utf8_lossy(&r.body).contains(VICTIM_CODE))
}

#[tokio::test]
async fn a_malicious_provider_does_not_get_the_code_of_another_integration() {
    let h = harness().await;
    token_endpoints(&h);
    let mallory = start(&h, "mallory", "mail").await;
    let victim = start(&h, "victim", "evil").await;

    // `evil` sends the victim to the `mail` URL of Mallory with the state of
    // the victim. `mail` sends the code to the redirect URI of that URL.
    let uri = format!(
        "{}?code={VICTIM_CODE}&state={}",
        callback_path(&mallory),
        victim.query()["state"]
    );
    get(&h, &uri, &victim.cookie).await;

    // Mallory puts the code in her own callback, if `evil` got it.
    if evil_has_the_code(&h) {
        let uri = format!(
            "{}?code={VICTIM_CODE}&state={}",
            callback_path(&mallory),
            mallory.query()["state"]
        );
        get(&h, &uri, &mallory.cookie).await;
    }
    assert_eq!(
        connections_of(&h, "mallory").await,
        0,
        "Mallory got a mail connection with the code of the victim"
    );
    assert!(
        !evil_has_the_code(&h),
        "the mail code of the victim went to the token endpoint of evil"
    );
    assert_eq!(connections_of(&h, "victim").await, 0);
}

#[tokio::test]
async fn a_flow_ends_only_at_its_own_callback() {
    let h = harness().await;
    token_endpoints(&h);
    for path in [
        "/oauth/callback",
        "/oauth/callback/evil",
        "/oauth/callback/other",
    ] {
        let flow = start(&h, "alice", "mail").await;
        let uri = format!("{path}?code={VICTIM_CODE}&state={}", flow.query()["state"]);
        let r = get(&h, &uri, &flow.cookie).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}: {}", r.body);
        assert!(r.body.contains("invalid_oauth_state"), "{path}: {}", r.body);
    }
    // An integration with the shared callback has no callback of its own.
    let flow = start(&h, "alice", "evil").await;
    let uri = format!(
        "/oauth/callback/evil?code={VICTIM_CODE}&state={}",
        flow.query()["state"]
    );
    let r = get(&h, &uri, &flow.cookie).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(connections_of(&h, "alice").await, 0);
    assert!(h.http.requests_to(MAIL_TOKEN).is_empty());
    assert!(h.http.requests_to(EVIL_TOKEN).is_empty());
}

#[tokio::test]
async fn an_integration_connects_at_its_own_callback() {
    let h = harness().await;
    token_endpoints(&h);
    let flow = start(&h, "alice", "mail").await;
    assert_eq!(
        flow.query()["redirect_uri"],
        format!("{SERVER}/oauth/callback/mail")
    );
    let uri = format!(
        "{}?code=c1&state={}",
        callback_path(&flow),
        flow.query()["state"]
    );
    let done = get(&h, &uri, &flow.cookie).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(connections_of(&h, "alice").await, 1);
    // The token request repeats the redirect URI (RFC 6749, section 4.1.3).
    let request = &h.http.requests_to(MAIL_TOKEN)[0];
    let sent: BTreeMap<String, String> = url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect();
    assert_eq!(
        sent["redirect_uri"],
        format!("{SERVER}/oauth/callback/mail")
    );
}

#[tokio::test]
async fn an_integration_without_the_option_keeps_the_shared_callback() {
    let h = harness().await;
    token_endpoints(&h);
    let flow = start(&h, "alice", "evil").await;
    assert_eq!(callback_path(&flow), "/oauth/callback");
    let uri = format!("/oauth/callback?code=c1&state={}", flow.query()["state"]);
    let done = get(&h, &uri, &flow.cookie).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

/// A wrong value must not look like the option is on.
#[tokio::test]
async fn a_wrong_option_value_is_refused() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    let r = add(&h, "mail", json!({"own_callback": "yes"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = add(&h, "mail", json!({"own_callback": "false"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let patch = Request::builder()
        .method("PATCH")
        .uri("/integrations/mail")
        .header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"custom": {"own_callback": "TRUE"}}).to_string(),
        ))
        .unwrap();
    let r = send(&h, patch).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
}
