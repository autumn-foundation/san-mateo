//! An end user in a connect session must not bind a connection to an
//! account of another tenant through a connection config value that the
//! end user sends: the GitHub App `installation_id` of the callback, or a
//! value that routes inbound webhooks.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::LazyLock;

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::ConnectionFilter;
use san_mateo::transport::HttpResponse;
use san_mateo::{ConnectSessionInput, EndUser, NewIntegration, Registry, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");

const CATALOG: &str = r#"
ghapp:
    auth_mode: APP
    authorization_url: ${connectionConfig.appPublicLink}/installations/new
    token_url: https://api.gh.example.com/app/installations/${connectionConfig.installation_id}/access_tokens
    connection_config:
        installation_id: {type: string, pattern: "^[0-9]+$", automated: true}
    proxy:
        base_url: https://api.gh.example.com
hub:
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    inbound_webhook:
        signature:
            header: x-hub-signature-256
            prefix: sha256=
        routing:
            - pointer: /installation/id
              connection_config: installation_id
"#;

static HUB_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);
/// The installation of the victim tenant.
const VICTIM_INSTALLATION: &str = "77";
const TOKEN_URL: &str = "https://api.gh.example.com/app/installations/77/access_tokens";

async fn harness() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "ghapp".to_owned(),
                provider: "ghapp".to_owned(),
                client_id: Some("4242".to_owned()),
                client_secret: Some(Secret::new(PEM)),
                custom: BTreeMap::from([(
                    "app_link".to_owned(),
                    "https://github.example.com/apps/sm-test".to_owned(),
                )]),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "hub".to_owned(),
                provider: "hub".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                webhook_secret: Some(Secret::new(HUB_SECRET.as_str())),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    h
}

/// Sends a GET with an optional `Cookie` header. Gives the reply and the
/// `name=value` part of its `Set-Cookie` header.
async fn get_with(
    h: &Harness,
    uri: &str,
    cookie: Option<&str>,
) -> (
    (StatusCode, BTreeMap<String, String>, String),
    Option<String>,
) {
    let mut req = Request::builder().method("GET").uri(uri);
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    let req = req.body(Body::empty()).unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(query_of)
        .unwrap_or_default();
    let set_cookie = res
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        (
            status,
            location,
            String::from_utf8_lossy(&body).into_owned(),
        ),
        set_cookie,
    )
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

async fn connections_of(h: &Harness, key: &str, end_user: &str) -> Vec<String> {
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
        .into_iter()
        .map(|c| c.connection_id)
        .collect()
}

/// Runs a GitHub App connect for `end_user` and sends the callback with
/// `installation`. Returns the callback status.
async fn app_connect(h: &Harness, end_user: &str, installation: &str) -> StatusCode {
    let token = session_for(h, end_user).await;
    let ((status, install, body), cookie) = get_with(
        h,
        &format!("/oauth/connect/ghapp?connect_session_token={token}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let ((status, _, _), _) = get_with(
        h,
        &format!(
            "/oauth/callback?installation_id={installation}&setup_action=install&state={}",
            install["state"]
        ),
        cookie.as_deref(),
    )
    .await;
    status
}

/// Threat: an end user of the product (Mallory) starts a GitHub App connect
/// in her own connect session. She does not install the app. She opens the
/// OAuth callback by hand with the `installation_id` of another tenant,
/// which that tenant already connected. The app key can make a token for
/// each installation of the app, so Mallory must not get a connection to
/// that installation.
#[tokio::test]
async fn a_forged_installation_id_on_the_callback_gives_no_connection() {
    let h = harness().await;
    h.http.reply(
        "POST",
        TOKEN_URL,
        HttpResponse::json(
            201,
            &json!({"token": "ghs_SENTINEL_VICTIM", "expires_at": "2023-11-14T23:13:20Z"}),
        ),
    );
    // The victim installs the app and connects it.
    assert_eq!(
        app_connect(&h, "acme-admin", VICTIM_INSTALLATION).await,
        StatusCode::OK
    );
    assert_eq!(h.http.requests_to(TOKEN_URL).len(), 1);

    // Mallory never installs the app. She sends the callback herself.
    let status = app_connect(&h, "mallory", VICTIM_INSTALLATION).await;

    let minted = h.http.requests_to(TOKEN_URL).len() - 1;
    let bound = connections_of(&h, "ghapp", "mallory").await;
    assert!(
        bound.is_empty() && minted == 0,
        "a forged installation_id gave the end user a connection \
         (callback status {status}, token requests {minted}, connections {})",
        bound.len()
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The owner can connect the same installation again.
    assert_eq!(
        app_connect(&h, "acme-admin", VICTIM_INSTALLATION).await,
        StatusCode::OK
    );
    assert_eq!(connections_of(&h, "ghapp", "acme-admin").await.len(), 2);
}

/// Threat: Mallory connects the `hub` integration and sends
/// `params[installation_id]` with the installation of another tenant. The
/// provider then signs a webhook for that installation. The webhook must not
/// go to the connection of Mallory, because she, not the provider, set the
/// value.
#[tokio::test]
async fn an_end_user_value_does_not_route_webhooks_of_another_tenant() {
    let h = harness().await;
    let mallory = session_for(&h, "mallory").await;
    let ((status, auth, _), cookie) = get_with(
        &h,
        &format!(
            "/oauth/connect/hub?connect_session_token={mallory}&params[installation_id]={VICTIM_INSTALLATION}"
        ),
        None,
    )
    .await;
    if status == StatusCode::FOUND {
        // The flow started. Mallory finishes it with her own account.
        h.http.reply(
            "POST",
            "https://hub.example.com/token",
            token_reply("at-mallory", None, None),
        );
        let ((status, _, body), _) = get_with(
            &h,
            &format!("/oauth/callback?code=c1&state={}", auth["state"]),
            cookie.as_deref(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    // The provider signs a webhook for the installation of the victim.
    let payload =
        r#"{"action":"opened","installation":{"id":77},"secret":"SENTINEL_VICTIM_EVENT"}"#;
    let sig = format!(
        "sha256={}",
        san_mateo::webhook::sign(HUB_SECRET.as_str(), payload.as_bytes())
    );
    let req = Request::builder()
        .method("POST")
        .uri("/webhook/dev/hub")
        .header("x-hub-signature-256", sig)
        .header("content-type", "application/json")
        .body(Body::from(payload))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert!(res.status().is_success(), "{}", res.status());
    h.san.flush().await;

    let mallory_ids = connections_of(&h, "hub", "mallory").await;
    let leaked: Vec<Value> = webhooks_sent(&h)
        .into_iter()
        .filter(|w| w["type"] == "forward")
        .filter(|w| {
            w["connectionId"]
                .as_str()
                .is_some_and(|id| mallory_ids.iter().any(|m| m == id))
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "a webhook of another tenant went to {} connection(s) of the end user",
        leaked.len()
    );
}
