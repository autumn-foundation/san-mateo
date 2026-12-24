//! Cross-environment gate: an attacker who holds a valid credential of one
//! environment (a webhook signature, a grant token, a scoped API key or a
//! connect session) gets nothing of another environment. Each case goes
//! through the router, with sentinel values in the data of the victim
//! environment.
//!
//! The inbound webhook route and the grant holder routes take no API key.
//! The environment comes from the path or from the token row, so a store
//! query without the environment filter would let one environment reach
//! the connections, records or grants of another. These tests hold the
//! filter in place.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::LazyLock;

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Harness, PROD_SECRET, SECRET, harness_with_catalog};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{
    Credentials, EndUser, ImportConnection, NewIntegration, Registry, Result, Secret, SyncContext,
    SyncFunction, SyncSpec,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = r"
hub:
    display_name: Hub
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    proxy:
        base_url: https://hub.example.com
    inbound_webhook:
        signature:
            header: x-hub-signature-256
            prefix: sha256=
        routing:
            - pointer: /installation/id
              connection_config: installation_id
        event_type:
            header: x-hub-event
";

static DEV_HOOK_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);
static PROD_HOOK_SECRET: LazyLock<String> = LazyLock::new(common::random_secret);
/// The access token of the victim connection in `dev`. It must not come
/// back in any reply to a `prod` caller.
const DEV_SENTINEL: &str = "dev-sentinel-access-token";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// A sync that records the environment and the connection of each webhook
/// handler run, and saves one record.
struct Listener {
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait]
impl SyncFunction for Listener {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "listen".to_owned(),
            integration: "hub".to_owned(),
            models: vec!["Event".to_owned()],
            frequency: Duration::from_secs(3600),
            auto_start: false,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        Ok(())
    }

    fn webhook_subscriptions(&self) -> Vec<String> {
        vec!["push".to_owned()]
    }

    async fn on_webhook(&self, ctx: &SyncContext, payload: Value) -> Result<()> {
        self.seen.lock().unwrap().push((
            ctx.environment().to_owned(),
            ctx.connection().connection_id.clone(),
        ));
        ctx.batch_save(
            "Event",
            vec![json!({"id": "e1", "secret": DEV_SENTINEL, "payload": payload})],
        )
        .await?;
        Ok(())
    }
}

/// Two environments with the same integration key `hub` and the same
/// routing value 42, each with its own webhook secret. `devonly` exists only
/// in `dev`.
async fn two_environments() -> (Harness, Arc<Mutex<Vec<(String, String)>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let h = harness_with_catalog(
        Registry::new().sync(Listener { seen: seen.clone() }),
        CATALOG,
    );
    for (env, key, secret) in [
        ("dev", "hub", DEV_HOOK_SECRET.as_str()),
        ("dev", "devonly", DEV_HOOK_SECRET.as_str()),
        ("prod", "hub", PROD_HOOK_SECRET.as_str()),
    ] {
        h.san
            .create_integration(
                env,
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: "hub".to_owned(),
                    client_id: Some("id".to_owned()),
                    client_secret: Some(Secret::new("secret")),
                    webhook_secret: Some(Secret::new(secret)),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    for (env, id, token) in [("dev", "v1", DEV_SENTINEL), ("prod", "p1", "prod-at")] {
        let Value::Object(connection_config) = json!({"installation_id": "42"}) else {
            unreachable!()
        };
        h.san
            .import_connection(
                env,
                ImportConnection {
                    connection_id: Some(id.to_owned()),
                    provider_config_key: "hub".to_owned(),
                    credentials: Credentials::OAuth2(OAuth2Credentials {
                        access_token: token.into(),
                        refresh_token: None,
                        expires_at: None,
                        raw: json!({}),
                    }),
                    connection_config,
                    metadata: serde_json::Map::new(),
                    tags: BTreeMap::new(),
                    end_user: Some(EndUser {
                        id: "user-1".to_owned(),
                        ..EndUser::default()
                    }),
                    webhook_url_override: None,
                },
            )
            .await
            .unwrap();
    }
    (h, seen)
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> (StatusCode, String) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn sig(secret: &str, body: &str) -> String {
    format!(
        "sha256={}",
        san_mateo::webhook::sign(secret, body.as_bytes())
    )
}

async fn hook(h: &Harness, uri: &str, secret: &str, body: &str) -> StatusCode {
    let s = sig(secret, body);
    let (status, _) = call(
        h,
        "POST",
        uri,
        &[("x-hub-signature-256", s.as_str()), ("x-hub-event", "push")],
        Some(body.to_owned()),
    )
    .await;
    h.san.flush().await;
    status
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn a_webhook_for_one_environment_never_reaches_another() {
    let (h, seen) = two_environments().await;
    let body = r#"{"installation":{"id":42}}"#;

    // The signature of `dev` does not open the route of `prod`.
    let status = hook(&h, "/webhook/prod/hub", DEV_HOOK_SECRET.as_str(), body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A valid `prod` webhook cannot name the `dev` connection.
    let status = hook(
        &h,
        "/webhook/prod/hub?connectionId=v1",
        PROD_HOOK_SECRET.as_str(),
        body,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A `dev`-only integration key is unknown under `prod`.
    let status = hook(&h, "/webhook/prod/devonly", PROD_HOOK_SECRET.as_str(), body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(seen.lock().unwrap().is_empty(), "{:?}", seen.lock());

    // The routing value 42 of `prod` reaches only the `prod` connection.
    let status = hook(&h, "/webhook/prod/hub", PROD_HOOK_SECRET.as_str(), body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("prod".to_owned(), "p1".to_owned())]
    );

    // Control: the `dev` webhook reaches the `dev` connection.
    let status = hook(&h, "/webhook/dev/hub", DEV_HOOK_SECRET.as_str(), body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        seen.lock().unwrap().last(),
        Some(&("dev".to_owned(), "v1".to_owned()))
    );
}

#[tokio::test]
async fn a_grant_token_never_reaches_a_grant_of_another_environment() {
    let (h, _) = two_environments().await;
    let grant = |secret: &'static str| {
        let h = &h;
        async move {
            let auth = bearer(secret);
            let (status, r) = call(
                h,
                "POST",
                "/grants",
                &[("authorization", auth.as_str())],
                Some(
                    json!({
                        "display_name": "agent",
                        "end_user_id": "user-1",
                        "integrations": [{"key": "hub", "write": true}],
                        "expires_in_ms": DAY_MS,
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{r}");
            let r: Value = serde_json::from_str(&r).unwrap();
            (
                r["data"]["id"].as_str().unwrap().to_owned(),
                r["data"]["token"].as_str().unwrap().to_owned(),
            )
        }
    };
    let (dev_id, dev_token) = grant(SECRET).await;
    let (_, prod_token) = grant(PROD_SECRET).await;
    let prod_auth = bearer(&prod_token);
    let prod = [("authorization", prod_auth.as_str())];

    let (status, r) = call(
        &h,
        "GET",
        &format!("/grant/tree?grant_id={dev_id}"),
        &prod,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    // The same reply as an id that is no grant: no oracle.
    assert!(r.contains("unknown_grant"), "{r}");

    let (status, r) = call(
        &h,
        "POST",
        "/grant/release",
        &prod,
        Some(json!({"grant_id": dev_id}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    assert!(r.contains("unknown_grant"), "{r}");

    // The `dev` grant still stands.
    let dev_auth = bearer(&dev_token);
    let (status, r) = call(
        &h,
        "GET",
        "/grant",
        &[("authorization", dev_auth.as_str())],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let r: Value = serde_json::from_str(&r).unwrap();
    assert!(r["data"]["revoked_at"].is_null(), "{r}");

    // A grant call of `prod` uses the `prod` connection of the end user,
    // never the `dev` connection of the same end user.
    h.http.reply(
        "GET",
        "https://hub.example.com/me",
        san_mateo::transport::HttpResponse::new(200, "{}"),
    );
    let (status, r) = call(&h, "GET", "/grant/proxy/hub/me", &prod, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let sent = h.http.requests();
    let last = sent.last().unwrap();
    let auth = last
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str());
    assert_eq!(auth, Some("Bearer prod-at"));
}

#[tokio::test]
async fn a_key_or_session_of_one_environment_never_reaches_another() {
    let (h, seen) = two_environments().await;
    // Give the `dev` connection a record with the sentinel.
    let body = r#"{"installation":{"id":42}}"#;
    assert_eq!(
        hook(&h, "/webhook/dev/hub", DEV_HOOK_SECRET.as_str(), body).await,
        StatusCode::OK
    );
    assert_eq!(seen.lock().unwrap().len(), 1);

    let prod_auth = bearer(PROD_SECRET);
    let prod = [("authorization", prod_auth.as_str())];
    let mut replies = Vec::new();

    let (status, r) = call(
        &h,
        "GET",
        "/connections/v1?provider_config_key=hub",
        &prod,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    replies.push(r);

    let (status, r) = call(&h, "GET", "/connections", &prod, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(!r.contains("\"v1\""), "{r}");
    replies.push(r);

    let (status, r) = call(
        &h,
        "GET",
        "/records?model=Event",
        &[
            ("authorization", prod_auth.as_str()),
            ("connection-id", "v1"),
            ("provider-config-key", "hub"),
        ],
        None,
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{r}");
    replies.push(r);

    let (status, r) = call(
        &h,
        "POST",
        "/connect/sessions/reconnect",
        &prod,
        Some(json!({"connection_id": "v1", "integration_id": "hub"}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    replies.push(r);

    // A connect session of `prod` cannot start a flow for a `dev`-only
    // integration.
    let (status, r) = call(
        &h,
        "POST",
        "/connect/sessions",
        &prod,
        Some(json!({"end_user": {"id": "user-1"}}).to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r}");
    let session: Value = serde_json::from_str(&r).unwrap();
    let token = session["data"]["token"].as_str().unwrap();
    let (status, r) = call(
        &h,
        "GET",
        &format!("/oauth/connect/devonly?connect_session_token={token}"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    replies.push(r);

    for r in &replies {
        assert!(!r.contains(DEV_SENTINEL), "a prod reply has dev data");
    }
}
