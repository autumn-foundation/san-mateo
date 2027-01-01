//! An end user holds the token of a connect session: it is in the connect
//! link. The session can hold a secret of the developer in its defaults,
//! for example the developer token of an ads API. San Mateo sends that
//! secret to the provider only. `GET /connect/session` must not give it to
//! the end user.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Harness, harness_with_catalog, random_secret, token_reply};
use san_mateo::store::ConnectionFilter;
use san_mateo::transport::HttpResponse;
use san_mateo::{NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

/// The secret key of the developer in the test environment.
const SECRET_KEY: &str = "Bearer sk_test_dev_0123456789";

/// The entry has the shape of `google-ads` in the Nango file format: the
/// field is `secret` and `automated`, so only the session defaults can set
/// it in a connect flow. `app_password` is `secret` only, and `app_key` is
/// `automated` only.
const CATALOG: &str = r"
ads:
    auth_mode: OAUTH2
    authorization_url: https://${connectionConfig.region}.ads.example.com/authorize
    token_url: https://auth.ads.example.com/token
    proxy:
        base_url: https://api.ads.example.com
        headers:
            developer-token: ${connectionConfig.developer_token}
    connection_config:
        developer_token: {type: string, title: '', secret: true, automated: true}
        app_password: {type: string, title: App password, secret: true, optional: true}
        app_key: {type: string, title: App key, automated: true}
        region: {type: string, title: Region, enum: [eu, us]}
";

/// The names of the config fields that hold a secret of the developer, or
/// that the catalog does not know.
const HIDDEN: [&str; 4] = ["developer_token", "app_password", "app_key", "not_declared"];

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    let new = NewIntegration {
        unique_key: "ads".to_owned(),
        provider: "ads".to_owned(),
        client_id: Some("client".to_owned()),
        client_secret: Some(Secret::new(random_secret())),
        ..NewIntegration::default()
    };
    h.san.create_integration("dev", new).await.unwrap();
    h
}

async fn send(h: &Harness, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    (parts.status, parts.headers, text)
}

/// The developer makes a session at `path`. Returns the session token.
async fn developer_session(h: &Harness, path: &str, mut body: Value, config: &Value) -> String {
    body["integrations_config_defaults"] = json!({"ads": {
        "user_scopes": "reports",
        "connection_config": config,
    }});
    let req = Request::post(path)
        .header("authorization", SECRET_KEY)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (status, _, text) = send(h, req).await;
    assert_eq!(status, StatusCode::CREATED);
    let v: Value = serde_json::from_str(&text).unwrap();
    v["data"]["token"].as_str().unwrap().to_owned()
}

/// The end user reads the session with the token of the connect link.
async fn end_user_reads(h: &Harness, token: &str) -> String {
    let req = Request::get("/connect/session")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, text) = send(h, req).await;
    assert_eq!(status, StatusCode::OK);
    text
}

/// One secret for each name of [`HIDDEN`], and a region.
fn config() -> Value {
    let mut config = json!({"region": "eu"});
    for name in HIDDEN {
        config[name] = json!(random_secret());
    }
    config
}

/// The names of the hidden fields whose value is in `text`. A failure must
/// not print a secret.
fn leaked(text: &str, config: &Value) -> Vec<&'static str> {
    HIDDEN
        .into_iter()
        .filter(|name| text.contains(config[*name].as_str().unwrap()))
        .collect()
}

/// Connects the end user, with the cookie of the browser. Returns the
/// connection id.
async fn connect(h: &Harness, token: &str) -> String {
    let start = Request::get(format!("/oauth/connect/ads?connect_session_token={token}"));
    let (status, headers, _) = send(h, start.body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers["location"].to_str().unwrap();
    assert!(location.starts_with("https://eu.ads.example.com/authorize?"));
    let state = common::query_of(location)["state"].clone();
    let cookie = headers["set-cookie"].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let back = Request::get(format!("/oauth/callback?code=c&state={state}"))
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(h, back).await.0, StatusCode::OK);
    let all = h
        .san
        .list_connections("dev", &ConnectionFilter::default())
        .await
        .unwrap();
    all[0].connection_id.clone()
}

#[tokio::test]
async fn an_end_user_does_not_read_a_secret_of_the_session_defaults() {
    let h = harness().await;
    let config = config();
    let token = developer_session(&h, "/connect/sessions", json!({}), &config).await;
    let text = end_user_reads(&h, &token).await;
    assert_eq!(leaked(&text, &config), [""; 0], "fields with their secret");
}

#[tokio::test]
async fn a_reconnect_session_does_not_show_a_secret_either() {
    let h = harness().await;
    let config = config();
    h.http.reply(
        "POST",
        "https://auth.ads.example.com/token",
        token_reply("access", None, None),
    );
    let first = developer_session(&h, "/connect/sessions", json!({}), &config).await;
    let id = connect(&h, &first).await;
    let body = json!({"connection_id": id, "integration_id": "ads"});
    let token = developer_session(&h, "/connect/sessions/reconnect", body, &config).await;
    let text = end_user_reads(&h, &token).await;
    assert_eq!(leaked(&text, &config), [""; 0], "fields with their secret");
}

/// A control: a frontend still sees which fields the developer set and the
/// values that a person can type, and the provider still gets the secret.
#[tokio::test]
async fn the_session_names_the_fields_and_the_flow_uses_the_values() {
    let h = harness().await;
    let config = config();
    let token = developer_session(&h, "/connect/sessions", json!({}), &config).await;
    let v: Value = serde_json::from_str(&end_user_reads(&h, &token).await).unwrap();
    let ads = &v["data"]["integrations_config_defaults"]["ads"];
    assert_eq!(ads["user_scopes"], "reports");
    assert_eq!(ads["connection_config"]["region"], "eu");
    for name in HIDDEN {
        assert!(ads["connection_config"][name].is_string(), "{name}");
    }

    let page = Request::get(format!("/connect?session_token={token}"));
    let (_, _, html) = send(&h, page.body(Body::empty()).unwrap()).await;
    assert_eq!(leaked(&html, &config), [""; 0], "fields on the page");

    h.http.reply(
        "POST",
        "https://auth.ads.example.com/token",
        token_reply("access", None, None),
    );
    let url = "https://api.ads.example.com/v1/me";
    h.http.reply("GET", url, HttpResponse::new(200, "{}"));
    let id = connect(&h, &token).await;
    let call = Request::get("/proxy/v1/me")
        .header("authorization", SECRET_KEY)
        .header("connection-id", id)
        .header("provider-config-key", "ads")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&h, call).await.0, StatusCode::OK);
    let sent = h.http.requests_to(url);
    let same = sent[0].header_value("developer-token") == config["developer_token"].as_str();
    assert!(same, "the provider gets the developer token");
}
