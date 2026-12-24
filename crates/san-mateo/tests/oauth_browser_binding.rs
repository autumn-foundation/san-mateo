//! The OAuth callback must come from the browser that started the flow.
//!
//! Threat: an end user of the product (Mallory) starts an OAuth connect in
//! her own connect session. She does not go to the provider herself. She
//! sends the provider URL (it holds the `state`) to a victim. The victim
//! signs in and agrees on the real consent screen of the product. The
//! provider sends the browser of the victim to the San Mateo callback. If
//! the callback accepts any browser, the connection gets the tokens of the
//! victim and the end user of Mallory, so Mallory reads the provider data
//! of the victim through the product.
//!
//! RFC 9700 section 4.7.1: bind the `state` to the user agent.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use san_mateo::store::ConnectionFilter;
use san_mateo::{ConnectSessionInput, EndUser, NewIntegration, Registry, Secret};
use tower::ServiceExt as _;

const CATALOG: &str = r"
hub:
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    proxy:
        base_url: https://api.hub.example.com
o1:
    auth_mode: OAUTH1
    request_url: https://o1.example.com/oauth/request_token
    authorization_url: https://o1.example.com/oauth/authorize
    token_url: https://o1.example.com/oauth/access_token
    proxy:
        base_url: https://api.o1.example.com
";

const TOKEN_URL: &str = "https://hub.example.com/token";

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "hub".to_owned(),
                provider: "hub".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "o1".to_owned(),
                provider: "o1".to_owned(),
                client_id: Some("ck-1".to_owned()),
                client_secret: Some(Secret::new("cs-1")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h
}

struct Reply {
    status: StatusCode,
    location: BTreeMap<String, String>,
    cookies: Vec<String>,
    body: String,
}

/// Sends a GET as a browser that holds `cookie` (a `Cookie` header value).
async fn get(h: &Harness, uri: &str, cookie: Option<&str>) -> Reply {
    let mut req = Request::builder().method("GET").uri(uri);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(query_of)
        .unwrap_or_default();
    let cookies = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        location,
        cookies,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

/// The `Cookie` header that a browser sends back for these `Set-Cookie`
/// values: the `name=value` part of each.
fn cookie_header(set: &[String]) -> String {
    set.iter()
        .filter_map(|c| c.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

async fn session_for(h: &Harness, id: &str) -> String {
    session_with(
        h,
        ConnectSessionInput {
            end_user: Some(EndUser {
                id: id.to_owned(),
                ..EndUser::default()
            }),
            ..ConnectSessionInput::default()
        },
    )
    .await
}

async fn connections_of(h: &Harness, end_user: &str) -> usize {
    connections_to(h, "hub", end_user).await
}

async fn connections_to(h: &Harness, key: &str, end_user: &str) -> usize {
    h.san
        .list_connections(
            "dev",
            &ConnectionFilter {
                provider_config_key: Some(key.to_owned()),
                end_user_id: Some(end_user.to_owned()),
                ..ConnectionFilter::default()
            },
        )
        .await
        .unwrap()
        .len()
}

#[tokio::test]
async fn a_callback_from_another_browser_gives_no_connection() {
    let h = harness().await;
    h.http.reply(
        "POST",
        TOKEN_URL,
        token_reply("at-SENTINEL-VICTIM", None, None),
    );

    // Mallory starts the flow in her own browser and keeps its cookies.
    let mallory = session_for(&h, "mallory").await;
    let start = get(
        &h,
        &format!("/oauth/connect/hub?connect_session_token={mallory}"),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    let state = start.location["state"].clone();

    // The victim opens the provider URL, agrees, and the provider sends the
    // browser of the victim (no cookie of the flow) to the callback.
    let victim = get(
        &h,
        &format!("/oauth/callback?code=code-of-victim&state={state}"),
        None,
    )
    .await;

    assert_ne!(
        victim.status,
        StatusCode::OK,
        "the callback accepted a browser that did not start the flow"
    );
    assert_eq!(
        connections_of(&h, "mallory").await,
        0,
        "Mallory got a connection with the tokens of the victim"
    );
    assert!(
        h.http.requests_to(TOKEN_URL).is_empty(),
        "the code of the victim went to the token endpoint"
    );
}

#[tokio::test]
async fn a_cookie_of_another_flow_does_not_open_a_flow() {
    let h = harness().await;
    h.http.reply(
        "POST",
        TOKEN_URL,
        token_reply("at-SENTINEL-VICTIM", None, None),
    );
    let mallory = session_for(&h, "mallory").await;

    // Mallory starts two flows. She gives the URL of the first to the
    // victim and keeps only the cookies of the second.
    let first = get(
        &h,
        &format!("/oauth/connect/hub?connect_session_token={mallory}"),
        None,
    )
    .await;
    let second = get(
        &h,
        &format!("/oauth/connect/hub?connect_session_token={mallory}"),
        None,
    )
    .await;
    let state = first.location["state"].clone();
    let other = cookie_header(&second.cookies);

    let r = get(
        &h,
        &format!("/oauth/callback?code=code-of-victim&state={state}"),
        Some(&other),
    )
    .await;
    assert_ne!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(connections_of(&h, "mallory").await, 0);
}

#[tokio::test]
async fn the_browser_that_started_the_flow_connects() {
    let h = harness().await;
    h.http
        .reply("POST", TOKEN_URL, token_reply("at-ok", None, None));
    let token = session_for(&h, "alice").await;
    let start = get(
        &h,
        &format!("/oauth/connect/hub?connect_session_token={token}"),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    let cookie = cookie_header(&start.cookies);
    let state = start.location["state"].clone();

    let done = get(
        &h,
        &format!("/oauth/callback?code=c1&state={state}"),
        Some(&cookie),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(connections_of(&h, "alice").await, 1);
    // The callback removes the cookie of the flow.
    assert!(
        done.cookies.iter().any(|c| c.contains("Max-Age=0")),
        "{:?}",
        done.cookies
    );
}

/// The same attack on an `OAuth1` flow: its callback has no `state`, and
/// the temporary token in the provider URL finds the flow.
#[tokio::test]
async fn an_oauth1_callback_from_another_browser_gives_no_connection() {
    let h = harness().await;
    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/request_token",
        san_mateo::transport::HttpResponse::new(
            200,
            "oauth_token=temp-1&oauth_token_secret=temp-secret&oauth_callback_confirmed=true",
        ),
    );
    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/access_token",
        san_mateo::transport::HttpResponse::new(200, "oauth_token=at-1&oauth_token_secret=ats-1"),
    );
    let mallory = session_for(&h, "mallory").await;
    let start = get(
        &h,
        &format!("/oauth/connect/o1?connect_session_token={mallory}"),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    assert_eq!(start.location["oauth_token"], "temp-1");
    let callback = "/oauth/callback?oauth_token=temp-1&oauth_verifier=ver-1";

    // The browser of the victim has no flow cookie.
    let victim = get(&h, callback, None).await;
    assert_ne!(victim.status, StatusCode::OK, "{}", victim.body);
    assert_eq!(connections_to(&h, "o1", "mallory").await, 0);
    assert!(
        h.http
            .requests_to("https://o1.example.com/oauth/access_token")
            .is_empty()
    );

    // The browser that started the flow still finishes it.
    let done = get(&h, callback, Some(&cookie_header(&start.cookies))).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(connections_to(&h, "o1", "mallory").await, 1);
}

/// X/Twitter sends the browser back from a denial with only `denied`. The
/// flow cookie guards that callback too: another browser cannot end the
/// flow, and the browser that started it gets the denial.
#[tokio::test]
async fn an_oauth1_denial_needs_the_browser_that_started_the_flow() {
    let h = harness().await;
    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/request_token",
        san_mateo::transport::HttpResponse::new(
            200,
            "oauth_token=temp-1&oauth_token_secret=temp-secret&oauth_callback_confirmed=true",
        ),
    );
    let token = session_for(&h, "alice").await;
    let start = get(
        &h,
        &format!("/oauth/connect/o1?connect_session_token={token}"),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::FOUND, "{}", start.body);
    let callback = "/oauth/callback?denied=temp-1";

    let other = get(&h, callback, None).await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST, "{}", other.body);

    let done = get(&h, callback, Some(&cookie_header(&start.cookies))).await;
    assert_eq!(done.status, StatusCode::BAD_GATEWAY, "{}", done.body);
    assert!(
        done.body.contains("authorization_denied"),
        "the page does not show the denial: {}",
        done.body
    );
    assert!(
        done.cookies.iter().any(|c| c.contains("Max-Age=0")),
        "{:?}",
        done.cookies
    );
    assert_eq!(connections_to(&h, "o1", "alice").await, 0);
}
