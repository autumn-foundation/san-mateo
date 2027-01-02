//! The check of a stored connection: does the provider still accept its
//! credentials? ADR 0062.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Duration;
use common::*;
use san_mateo::credentials::{OAuth1Credentials, OAuth2Credentials};
use san_mateo::store::Store as _;
use san_mateo::transport::{HttpResponse, TransportError};
use san_mateo::{
    ConnectionCheck, ConnectionKey, CredentialVerdict, Credentials, Error, HealthQuery,
    ImportConnection, NewIntegration, Registry, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

const ME: &str = "https://api.keyed.example.com/v1/me";
const NOTES: &str = "https://api.notes.example.com/me";
const NOTES_TOKEN: &str = "https://auth.notes.example.com/token";

/// `notes` has tokens to refresh. `path` has a key in the endpoint and two
/// endpoints. `typed` names the type of its body. `signed` signs each call. `client` sends the client secret of
/// the integration.
const EXTRA: &str = r"
notes:
    display_name: Notes
    auth_mode: OAUTH2
    authorization_url: https://auth.notes.example.com/authorize
    token_url: https://auth.notes.example.com/token
    proxy:
        base_url: https://api.notes.example.com
        verification:
            endpoints: [/me]
path:
    display_name: Path
    auth_mode: API_KEY
    proxy:
        base_url: https://api.path.example.com
        verification:
            endpoints: ['/a/${apiKey}', /b]
typed:
    display_name: Typed
    auth_mode: API_KEY
    proxy:
        base_url: https://api.typed.example.com
        verification:
            method: POST
            endpoints: [/me]
            headers:
                content-type: application/vnd.api+json
            data: { page: 1 }
signed:
    display_name: Signed
    auth_mode: OAUTH1
    request_url: https://api.signed.example.com/request
    authorization_url: https://api.signed.example.com/authorize
    token_url: https://api.signed.example.com/access
    proxy:
        base_url: https://api.signed.example.com
        verification:
            endpoints: [/me]
client:
    display_name: Client
    auth_mode: OAUTH2
    authorization_url: https://auth.client.example.com/authorize
    token_url: https://auth.client.example.com/token
    proxy:
        base_url: https://api.client.example.com
        headers:
            x-client: ${clientSecret}
        verification:
            base_url_override: https://${connectionConfig.host}
            endpoints: [/me]
cloud:
    display_name: Cloud
    auth_mode: AWS_SIGV4
    proxy:
        base_url: https://api.cloud.example.com
        verification:
            endpoints: [/me]
proto:
    display_name: Proto
    auth_mode: ATPROTO_OAUTH2
    proxy:
        base_url: https://api.proto.example.com
        verification:
            endpoints: [/me]
";

async fn setup() -> Harness {
    let h = harness_with_catalog(Registry::new(), &format!("{CATALOG}{EXTRA}"));
    add_integrations(&h).await;
    for key in ["notes", "path", "typed", "signed", "client"] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some(format!("{key}-client")),
                    client_secret: Some(Secret::new(random_secret())),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
}

async fn import(h: &Harness, key: &str, credentials: Credentials) -> ConnectionKey {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some("c1".into()),
                provider_config_key: key.into(),
                credentials,
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    ConnectionKey::new(key, "c1")
}

fn api_key(secret: &str) -> Credentials {
    Credentials::ApiKey {
        api_key: Secret::new(secret),
    }
}

fn tokens(h: &Harness, expires_in: i64) -> Credentials {
    Credentials::OAuth2(OAuth2Credentials {
        access_token: "at-1".into(),
        refresh_token: Some("rt-1".into()),
        expires_at: Some(now(h) + Duration::seconds(expires_in)),
        raw: json!({}),
    })
}

/// The check of a new `keyed` connection when the provider gives `status`.
async fn check_keyed(status: u16) -> ConnectionCheck {
    let h = setup().await;
    let key = import(&h, "keyed", api_key("k-1")).await;
    h.http.reply("GET", ME, HttpResponse::new(status, ""));
    h.san.check_connection("dev", &key).await.unwrap()
}

fn statuses(c: &ConnectionCheck) -> Vec<Option<u16>> {
    c.calls.iter().map(|c| c.status).collect()
}

#[tokio::test]
async fn the_status_of_the_provider_gives_the_verdict() {
    for (status, verdict, step) in [
        (200, CredentialVerdict::Accepted, "none"),
        (204, CredentialVerdict::Accepted, "none"),
        (401, CredentialVerdict::Rejected, "reconnect"),
        (403, CredentialVerdict::Forbidden, "review"),
        (302, CredentialVerdict::Unknown, "retry"),
        (404, CredentialVerdict::Unknown, "retry"),
        (429, CredentialVerdict::Unknown, "retry"),
        (503, CredentialVerdict::Unknown, "retry"),
    ] {
        let c = check_keyed(status).await;
        assert_eq!(c.verdict, verdict, "{status}");
        assert_eq!(c.verdict.next_step(), step, "{status}");
        assert_eq!(statuses(&c), [Some(status)]);
    }
}

#[tokio::test]
async fn a_provider_with_no_reply_does_not_reject_the_credentials() {
    let h = setup().await;
    let key = import(&h, "keyed", api_key("k-1")).await;
    h.http.fail("GET", ME, TransportError::Timeout);
    let c = h.san.check_connection("dev", &key).await.unwrap();
    assert_eq!(c.verdict, CredentialVerdict::Unknown);
    assert_eq!(statuses(&c), [None]);
}

/// The reason for the check: the health report cannot see a revoked key.
#[tokio::test]
async fn a_revoked_key_is_healthy_in_the_report_and_rejected_in_the_check() {
    let h = setup().await;
    let key = import(&h, "keyed", api_key("k-1")).await;
    h.http.reply("GET", ME, HttpResponse::new(401, ""));
    let health = h
        .san
        .connection_health("dev", &HealthQuery::default())
        .await
        .unwrap();
    assert_eq!(health.counts.healthy, 1);
    let c = h.san.check_connection("dev", &key).await.unwrap();
    assert_eq!(c.verdict, CredentialVerdict::Rejected);
    let sent = &h.http.requests_to(ME)[0];
    assert!(sent.headers.contains(&("x-api-key".into(), "k-1".into())));
}

#[tokio::test]
async fn a_check_changes_nothing_in_the_store() {
    let h = setup().await;
    let key = import(&h, "keyed", api_key("k-1")).await;
    h.http.reply("GET", ME, HttpResponse::new(401, ""));
    let before = h.store.get_connection("dev", "keyed", "c1").await.unwrap();
    h.clock.advance(Duration::days(31));
    h.san.check_connection("dev", &key).await.unwrap();
    let after = h.store.get_connection("dev", "keyed", "c1").await.unwrap();
    assert_eq!(after, before);
    assert_eq!(after.unwrap().last_fetched_at, None, "still idle");
}

#[tokio::test]
async fn one_accepted_endpoint_is_enough_and_ends_the_check() {
    let a = "https://api.path.example.com/a/k-9";
    let b = "https://api.path.example.com/b";
    for (first, second, verdict) in [
        (401, 200, CredentialVerdict::Accepted),
        (500, 401, CredentialVerdict::Unknown),
        (401, 403, CredentialVerdict::Forbidden),
        (401, 401, CredentialVerdict::Rejected),
    ] {
        let h = setup().await;
        let key = import(&h, "path", api_key("k-9")).await;
        h.http.reply("GET", a, HttpResponse::new(first, ""));
        h.http.reply("GET", b, HttpResponse::new(second, ""));
        let c = h.san.check_connection("dev", &key).await.unwrap();
        assert_eq!(c.verdict, verdict);
        assert_eq!(statuses(&c), [Some(first), Some(second)]);
        // The endpoint shows the placeholder, not the key.
        assert_eq!(c.calls[0].endpoint, "/a/${apiKey}");
    }
    let h = setup().await;
    let key = import(&h, "path", api_key("k-9")).await;
    h.http.reply("GET", a, HttpResponse::new(200, ""));
    let c = h.san.check_connection("dev", &key).await.unwrap();
    assert_eq!(statuses(&c), [Some(200)]);
    assert!(h.http.requests_to(b).is_empty());
}

/// Seven providers of the Nango catalog have a check with a body and a
/// `content-type` header. RFC 9110, section 5.3, permits only one.
#[tokio::test]
async fn a_check_with_a_body_has_one_content_type() {
    let me = "https://api.typed.example.com/me";
    let h = setup().await;
    let key = import(&h, "typed", api_key("k-9")).await;
    h.http.reply("POST", me, HttpResponse::new(200, ""));
    h.san.check_connection("dev", &key).await.unwrap();
    let sent = &h.http.requests_to(me)[0];
    let types: Vec<_> = sent
        .headers
        .iter()
        .filter(|(name, _)| name == "content-type")
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(types, ["application/vnd.api+json"]);
}

#[tokio::test]
async fn a_provider_with_no_check_sends_nothing() {
    let h = setup().await;
    // `crm` has no check. The expired token shows that no refresh starts.
    let crm = import(&h, "crm", tokens(&h, -60)).await;
    let client = import(&h, "client", tokens(&h, -60)).await;
    for key in [crm, client] {
        let c = h.san.check_connection("dev", &key).await.unwrap();
        assert_eq!(c.verdict, CredentialVerdict::Unsupported);
        assert_eq!(c.verdict.next_step(), "none");
        assert!(c.calls.is_empty());
    }
    let sent = h.http.requests();
    assert!(sent.iter().all(|r| r.url == HOOK));
}

/// The proxy signs each call of these providers, and a check does not. Each
/// one would refuse it, and the verdict would ask for a needless reconnect.
#[tokio::test]
async fn a_provider_with_signed_calls_has_no_check() {
    let h = setup().await;
    let key = import(&h, "keyed", api_key("k-1")).await;
    for provider in ["cloud", "proto"] {
        let row = h.store.get_connection("dev", "keyed", "c1").await.unwrap();
        let mut row = row.unwrap();
        row.provider = provider.to_owned();
        h.store.update_connection(&row).await.unwrap().unwrap();
        let c = h.san.check_connection("dev", &key).await.unwrap();
        assert_eq!(c.verdict, CredentialVerdict::Unsupported, "{provider}");
        let url = format!("https://api.{provider}.example.com/me");
        assert!(h.http.requests_to(&url).is_empty());
    }
}

#[tokio::test]
async fn an_expired_token_is_refreshed_before_the_check() {
    let h = setup().await;
    let key = import(&h, "notes", tokens(&h, -60)).await;
    h.http
        .reply("POST", NOTES_TOKEN, token_reply("at-2", None, Some(3_600)));
    h.http.reply("GET", NOTES, HttpResponse::new(200, ""));
    let c = h.san.check_connection("dev", &key).await.unwrap();
    assert_eq!(c.verdict, CredentialVerdict::Accepted);
    let sent = h.http.requests_to(NOTES);
    assert_eq!(sent.len(), 1);
    let auth = ("authorization".into(), "Bearer at-2".into());
    assert!(sent[0].headers.contains(&auth));
}

#[tokio::test]
async fn a_refused_token_gets_one_refresh_and_one_more_check() {
    for (second, verdict) in [
        (200, CredentialVerdict::Accepted),
        (401, CredentialVerdict::Rejected),
    ] {
        let h = setup().await;
        let key = import(&h, "notes", tokens(&h, 36_000)).await;
        h.http
            .reply("POST", NOTES_TOKEN, token_reply("at-2", None, Some(3_600)));
        h.http.reply("GET", NOTES, HttpResponse::new(401, ""));
        h.http.reply("GET", NOTES, HttpResponse::new(second, ""));
        let c = h.san.check_connection("dev", &key).await.unwrap();
        assert_eq!(c.verdict, verdict);
        assert_eq!(statuses(&c), [Some(second)]);
        assert_eq!(h.http.requests_to(NOTES).len(), 2);
        assert_eq!(h.http.requests_to(NOTES_TOKEN).len(), 1);
    }
}

#[tokio::test]
async fn a_failed_refresh_is_an_error_unless_the_token_is_still_valid() {
    let h = setup().await;
    h.http
        .reply("POST", NOTES_TOKEN, HttpResponse::new(500, ""));
    h.http.reply("GET", NOTES, HttpResponse::new(200, ""));
    let key = import(&h, "notes", tokens(&h, -60)).await;
    let e = h.san.check_connection("dev", &key).await.unwrap_err();
    assert_eq!(e.code(), "refresh_failed");
    assert!(h.http.requests_to(NOTES).is_empty());

    let h = setup().await;
    h.http
        .reply("POST", NOTES_TOKEN, HttpResponse::new(500, ""));
    h.http.reply("GET", NOTES, HttpResponse::new(200, ""));
    let key = import(&h, "notes", tokens(&h, 60)).await;
    let c = h.san.check_connection("dev", &key).await.unwrap();
    assert_eq!(h.http.requests_to(NOTES_TOKEN).len(), 1);
    assert_eq!(c.verdict, CredentialVerdict::Accepted);
}

/// With no signature, each `OAUTH1` provider would refuse the check, and the
/// verdict would ask for a reconnect that nobody needs.
#[tokio::test]
async fn an_oauth1_check_has_a_signature() {
    let h = setup().await;
    let key = import(
        &h,
        "signed",
        Credentials::OAuth1(OAuth1Credentials {
            oauth_token: "ot-1".into(),
            oauth_token_secret: random_secret().into(),
            raw: json!({}),
        }),
    )
    .await;
    let url = "https://api.signed.example.com/me";
    h.http.reply("GET", url, HttpResponse::new(200, ""));
    let c = h.san.check_connection("dev", &key).await.unwrap();
    assert_eq!(c.verdict, CredentialVerdict::Accepted);
    let signed = h.http.requests_to(url)[0].headers.iter().any(|(k, v)| {
        k == "authorization" && v.starts_with("OAuth ") && v.contains("oauth_signature=")
    });
    assert!(signed);
}

#[tokio::test]
async fn an_unknown_connection_is_an_error() {
    let h = setup().await;
    let e = h
        .san
        .check_connection("dev", &ConnectionKey::new("keyed", "none"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::UnknownConnection(_)));
}

async fn post(h: &Harness, uri: &str, auth: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::post(uri)
        .header("authorization", format!("Bearer {auth}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn new_key(h: &Harness, name: &str, scopes: &[&str]) -> String {
    let body = json!({"display_name": name, "scopes": scopes});
    let (status, v) = post(h, "/environments/dev/api-keys", SECRET, &body).await;
    assert_eq!(status, StatusCode::OK);
    v["data"]["secret"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn the_route_and_the_tool_give_the_check_to_a_proxy_key() {
    let h = setup().await;
    import(&h, "keyed", api_key("k-1")).await;
    h.http.reply("GET", ME, HttpResponse::new(401, ""));
    let uri = "/connections/c1/check?provider_config_key=keyed";
    let proxy = new_key(&h, "p", &["environment:proxy", "environment:mcp"]).await;
    let (status, v) = post(&h, uri, &proxy, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let expected = json!({
        "connection_id": "c1",
        "provider_config_key": "keyed",
        "provider": "keyed",
        "checked_at": now(&h),
        "verdict": "rejected",
        "next_step": "reconnect",
        "calls": [{"method": "GET", "endpoint": "/v1/me", "status": 401}],
    });
    assert_eq!(v["data"], expected);

    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "connections_check",
        "arguments": {"integration_id": "keyed", "connection_id": "c1"},
    }});
    let (_, v) = post(&h, "/mcp", &proxy, &call).await;
    assert_eq!(v["result"]["isError"], false);
    let text = v["result"]["content"][0]["text"].as_str().unwrap();
    let reply: Value = serde_json::from_str(text).unwrap();
    assert_eq!(reply["data"], expected);

    // A key that can only list connections cannot use the credentials.
    let sent = h.http.requests_to(ME).len();
    let list = new_key(&h, "l", &["environment:connections:list"]).await;
    let (status, _) = post(&h, uri, &list, &Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, v) = post(&h, "/connections/c1/check", &proxy, &Value::Null).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "missing_field");
    let gone = "/connections/none/check?provider_config_key=keyed";
    let (status, _) = post(&h, gone, &proxy, &Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(h.http.requests_to(ME).len(), sent);
}
