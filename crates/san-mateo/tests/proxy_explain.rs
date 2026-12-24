//! Proxy explain: what a proxy call would send, with no send. ADR 0034.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use common::*;
use san_mateo::credentials::{OAuth1Credentials, OAuth2Credentials};
use san_mateo::model::ConnectionKey;
use san_mateo::store::Store as _;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    Credentials, Error, HeaderSource, ImportConnection, NewIntegration, ProxyExplain, ProxyRequest,
    Registry, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

const API: &str = "https://api.crm.example.com";

/// A catalog with providers that put the credentials in each place a
/// template can put them: the base URL path, a header with a function, the
/// query and the integration client.
const LEAKY: &str = r"
leaky:
    display_name: Leaky API
    auth_mode: OAUTH2
    authorization_url: https://auth.leaky.example.com/authorize
    token_url: https://auth.leaky.example.com/token
    proxy:
        base_url: https://api.leaky.example.com/bot${accessToken}
        headers:
            x-sig: ${base64(${accessToken})}
            x-client: ${clientSecret}
            x-static: v1
        query:
            key: ${accessToken}
            team: ${metadata.team}
    docs: https://leaky.example.com/docs
plain:
    display_name: Plain Basic
    auth_mode: BASIC
    proxy:
        base_url: https://api.plain.example.com
    docs: https://plain.example.com/docs
signed:
    display_name: Signed API
    auth_mode: OAUTH1
    request_url: https://api.signed.example.com/oauth/request_token
    authorization_url: https://api.signed.example.com/oauth/authorize
    token_url: https://api.signed.example.com/oauth/access_token
    proxy:
        base_url: https://api.signed.example.com
    docs: https://signed.example.com/docs
";

async fn crm(h: &Harness, expires_in: i64) -> ConnectionKey {
    connect_crm(h, "at-explain", Some("rt-explain"), Some(expires_in))
        .await
        .key()
}

fn header<'a>(e: &'a ProxyExplain, name: &str) -> (&'a str, HeaderSource) {
    let h = e
        .headers
        .iter()
        .find(|h| h.name == name)
        .unwrap_or_else(|| panic!("no header {name}"));
    (h.value.as_str(), h.source)
}

#[tokio::test]
async fn explain_gives_the_url_and_the_headers_of_the_real_send() {
    let h = ready().await;
    let key = crm(&h, 3_600).await;
    let req = ProxyRequest::get("/v3/contacts?limit=10")
        .header("accept", "application/json")
        .query("archived", "false");

    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert!(e.allowed, "{e:?}");
    assert!(e.refusal.is_none());
    assert_eq!(e.method, "GET");
    assert_eq!(e.host.as_deref(), Some("api.crm.example.com"));
    assert_eq!(
        header(&e, "authorization"),
        ("Bearer REDACTED", HeaderSource::Auth)
    );
    assert_eq!(
        header(&e, "x-crm-version"),
        ("2024-01", HeaderSource::Provider)
    );
    assert_eq!(
        header(&e, "accept"),
        ("application/json", HeaderSource::Caller)
    );
    assert!(e.idempotent);
    assert_eq!(e.max_attempts, 1);
    assert!(!e.refresh_first);
    assert!(e.refresh_on_401);
    assert_eq!(e.signature, None);
    assert_eq!(e.body_bytes, 0);

    // The real send goes to the same URL with the same header names.
    h.http.reply(
        "GET",
        &format!("{API}/v3/contacts"),
        HttpResponse::new(200, "{}"),
    );
    h.san.proxy("dev", &key, req).await.unwrap();
    let sent = &h.http.requests_to(&format!("{API}/v3/contacts"))[0];
    assert_eq!(e.url.as_deref(), Some(sent.url.as_str()));
    let mut explained: Vec<&str> = e.headers.iter().map(|h| h.name.as_str()).collect();
    let mut real: Vec<&str> = sent.headers.iter().map(|(k, _)| k.as_str()).collect();
    explained.sort_unstable();
    real.sort_unstable();
    assert_eq!(explained, real);
}

#[tokio::test]
async fn explain_sends_nothing_and_writes_nothing() {
    let h = ready().await;
    // The token expires in 10 s: inside the refresh buffer.
    let key = crm(&h, 10).await;
    let before = h
        .store
        .get_connection("dev", "crm", &key.connection_id)
        .await;
    let calls = h.http.requests().len();
    let e = h
        .san
        .explain_proxy("dev", &key, &ProxyRequest::get("/v3/me"))
        .await
        .unwrap();
    assert!(e.refresh_first, "the proxy refreshes this token first");
    assert_eq!(h.http.requests().len(), calls, "no provider call");
    let after = h
        .store
        .get_connection("dev", "crm", &key.connection_id)
        .await;
    assert_eq!(before.unwrap(), after.unwrap(), "no refresh, no read time");
}

#[tokio::test]
async fn retries_follow_the_method_and_the_caller() {
    let h = ready().await;
    let key = crm(&h, 3_600).await;
    let mut req = ProxyRequest::new("post", "/v3/contacts").json(&json!({"name": "Ann"}));
    req.retries = 3;
    req.retry_on = vec![409];
    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert_eq!(e.method, "POST");
    assert!(!e.idempotent);
    assert_eq!(e.max_attempts, 4);
    assert_eq!(e.retry_on, vec![409]);
    assert_eq!(e.body_bytes, br#"{"name":"Ann"}"#.len());
    assert_eq!(
        header(&e, "content-type"),
        ("application/json", HeaderSource::Caller)
    );

    req.retries = 50;
    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert_eq!(e.max_attempts, san_mateo::policy::MAX_ATTEMPTS);
}

#[tokio::test]
async fn a_refused_host_is_explained_and_not_called() {
    let h = ready().await;
    let key = crm(&h, 3_600).await;
    for (base, host) in [
        ("https://evil.example.net", "evil.example.net"),
        ("https://127.0.0.1", "127.0.0.1"),
    ] {
        let mut req = ProxyRequest::get("/steal");
        req.base_url_override = Some(base.to_owned());
        let calls = h.http.requests().len();
        let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
        assert!(!e.allowed, "{base}");
        let refusal = e.refusal.as_ref().unwrap();
        assert_eq!(refusal.code, "forbidden_host", "{base}");
        assert!(refusal.message.contains(host), "{}", refusal.message);
        assert_eq!(e.host.as_deref(), Some(host));
        assert_eq!(e.url, Some(format!("{base}/steal")));
        assert_eq!(h.http.requests().len(), calls);
        // The real call gets the same refusal.
        let err = h.san.proxy("dev", &key, req).await.unwrap_err();
        assert!(matches!(err, Error::ForbiddenHost(_)), "{err:?}");
    }
}

#[tokio::test]
async fn an_unknown_connection_is_an_error() {
    let h = ready().await;
    let err = h
        .san
        .explain_proxy(
            "dev",
            &ConnectionKey::new("crm", "nobody"),
            &ProxyRequest::get("/x"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UnknownConnection(_)), "{err:?}");
}

async fn leaky(api_key: &str) -> (Harness, ConnectionKey) {
    let h = harness_with_catalog(Registry::new(), LEAKY);
    for (key, client_secret) in [
        ("leaky", Some("client-secret-9")),
        ("plain", None),
        ("signed", Some("consumer-secret-9")),
    ] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: client_secret.map(|_| "client-id-9".to_owned()),
                    client_secret: client_secret.map(Secret::new),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    let conn = import(
        &h,
        "leaky",
        Credentials::OAuth2(OAuth2Credentials {
            access_token: api_key.into(),
            refresh_token: None,
            expires_at: None,
            raw: json!({}),
        }),
        Map::from_iter([("team".to_owned(), json!("blue"))]),
    )
    .await;
    (h, conn)
}

async fn import(
    h: &Harness,
    key: &str,
    credentials: Credentials,
    metadata: Map<String, Value>,
) -> ConnectionKey {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(format!("{key}-1")),
                provider_config_key: key.into(),
                credentials,
                connection_config: Map::new(),
                metadata,
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    ConnectionKey::new(key, format!("{key}-1"))
}

/// Returns the JSON of the explain: the library value and the REST reply.
async fn both_forms(h: &Harness, key: &ConnectionKey, req: &ProxyRequest) -> Vec<String> {
    let e = h.san.explain_proxy("dev", key, req).await.unwrap();
    let (status, body) = explain_route(
        h,
        "GET",
        "/explain/proxy/v1/me",
        SECRET,
        &[
            ("connection-id", key.connection_id.as_str()),
            ("provider-config-key", key.provider_config_key.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    vec![
        format!("{e:?}"),
        serde_json::to_string(&e).unwrap(),
        body.to_string(),
    ]
}

#[tokio::test]
async fn no_credential_value_is_in_the_explain() {
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    for api_key in ["k-0123456789", "sk_live_a/b?c=d&e", "with space"] {
        let (h, key) = leaky(api_key).await;
        let req = ProxyRequest::get("/v1/me");
        let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
        assert!(e.allowed, "{e:?}");
        assert_eq!(
            e.url.as_deref(),
            Some("https://api.leaky.example.com/botREDACTED/v1/me?key=REDACTED&team=blue")
        );
        assert_eq!(header(&e, "x-static"), ("v1", HeaderSource::Provider));
        assert_eq!(header(&e, "x-sig"), ("REDACTED", HeaderSource::Provider));
        assert_eq!(header(&e, "x-client"), ("REDACTED", HeaderSource::Provider));
        assert_eq!(
            header(&e, "authorization"),
            ("Bearer REDACTED", HeaderSource::Auth)
        );
        assert!(!e.refresh_on_401, "no refresh token");
        let encoded_key: String =
            url::form_urlencoded::byte_serialize(api_key.as_bytes()).collect();
        for text in both_forms(&h, &key, &req).await {
            for secret in [
                api_key.to_owned(),
                encoded_key.clone(),
                b64(api_key),
                "client-secret-9".to_owned(),
            ] {
                assert!(
                    !text.contains(&secret),
                    "the explain holds a secret ({} bytes)",
                    secret.len()
                );
            }
        }
        // The real send has the real values.
        let _ = h.san.proxy("dev", &key, req).await;
        let sent = h.http.requests();
        let sent = sent.last().unwrap();
        assert_eq!(sent.header_value("x-sig"), Some(b64(api_key).as_str()));
        assert_eq!(sent.header_value("x-client"), Some("client-secret-9"));
    }
}

#[tokio::test]
async fn basic_and_oauth1_auth_are_redacted() {
    let (h, _) = leaky("unused").await;
    let plain = import(
        &h,
        "plain",
        Credentials::Basic {
            username: "ann".into(),
            password: "pw-secret-9".into(),
        },
        Map::new(),
    )
    .await;
    let req = ProxyRequest::get("/v1/me");
    let e = h.san.explain_proxy("dev", &plain, &req).await.unwrap();
    assert_eq!(
        header(&e, "authorization"),
        ("Basic REDACTED", HeaderSource::Auth)
    );
    assert!(!e.refresh_first);
    assert!(!e.refresh_on_401, "basic auth has no refresh");
    let basic = base64::engine::general_purpose::STANDARD.encode("ann:pw-secret-9");
    for text in both_forms(&h, &plain, &req).await {
        assert!(!text.contains("pw-secret-9"));
        assert!(!text.contains(&basic));
    }

    let signed = import(
        &h,
        "signed",
        Credentials::OAuth1(OAuth1Credentials {
            oauth_token: "ot-secret-9".into(),
            oauth_token_secret: "ots-secret-9".into(),
            raw: json!({}),
        }),
        Map::new(),
    )
    .await;
    let e = h.san.explain_proxy("dev", &signed, &req).await.unwrap();
    assert_eq!(e.signature, Some("oauth1"));
    assert!(e.headers.iter().all(|h| h.name != "authorization"));
    for text in both_forms(&h, &signed, &req).await {
        assert!(!text.contains("secret-9"));
    }
}

async fn explain_route(
    h: &Harness,
    method: &str,
    uri: &str,
    key: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {key}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_route_takes_the_proxy_headers() {
    let h = ready().await;
    let key = crm(&h, 3_600).await;
    let calls = h.http.requests().len();
    let (status, body) = explain_route(
        &h,
        "DELETE",
        "/explain/proxy/v3/contacts/7?hard=true",
        SECRET,
        &[
            ("connection-id", key.connection_id.as_str()),
            ("provider-config-key", "crm"),
            ("san-mateo-proxy-x-trace", "t1"),
            ("retries", "2"),
            ("retry-on", "409, 423"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let data = &body["data"];
    assert_eq!(data["method"], "DELETE");
    assert_eq!(data["url"], format!("{API}/v3/contacts/7?hard=true"));
    assert_eq!(data["host"], "api.crm.example.com");
    assert_eq!(data["allowed"], true);
    assert_eq!(data["refusal"], Value::Null);
    assert_eq!(data["idempotent"], true);
    assert_eq!(data["max_attempts"], 3);
    assert_eq!(data["retry_on"], json!([409, 423]));
    assert_eq!(data["refresh_first"], false);
    assert_eq!(data["refresh_on_401"], true);
    let headers = data["headers"].as_array().unwrap();
    assert!(headers.contains(&json!({"name": "x-trace", "value": "t1", "source": "caller"})));
    assert!(
        headers.contains(
            &json!({"name": "authorization", "value": "Bearer REDACTED", "source": "auth"})
        )
    );
    assert!(!body.to_string().contains("at-explain"));
    assert_eq!(h.http.requests().len(), calls, "no provider call");

    let (status, body) = explain_route(
        &h,
        "GET",
        "/explain/proxy/v3/me",
        SECRET,
        &[
            ("connection-id", key.connection_id.as_str()),
            ("provider-config-key", "crm"),
            ("base-url-override", "https://evil.example.net"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["allowed"], false);
    assert_eq!(body["data"]["refusal"]["code"], "forbidden_host");

    let (status, _) = explain_route(
        &h,
        "GET",
        "/explain/proxy/v3/me",
        SECRET,
        &[("connection-id", "nobody"), ("provider-config-key", "crm")],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = explain_route(
        &h,
        "GET",
        "/explain/proxy/v3/me",
        SECRET,
        &[
            ("connection-id", key.connection_id.as_str()),
            ("provider-config-key", "crm"),
            ("retries", "many"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_route_needs_the_proxy_scope() {
    let h = ready().await;
    let key = crm(&h, 3_600).await;
    let conn = [
        ("connection-id", key.connection_id.as_str()),
        ("provider-config-key", "crm"),
    ];
    let lister = h
        .san
        .create_api_key(
            "dev",
            "lister",
            Some(vec!["environment:connections:list".into()]),
        )
        .await
        .unwrap();
    let (status, _) = explain_route(
        &h,
        "GET",
        "/explain/proxy/v3/me",
        lister.secret.expose(),
        &conn,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let proxier = h
        .san
        .create_api_key("dev", "proxier", Some(vec!["environment:proxy".into()]))
        .await
        .unwrap();
    let (status, body) = explain_route(
        &h,
        "GET",
        "/explain/proxy/v3/me",
        proxier.secret.expose(),
        &conn,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn the_mcp_tool_calls_the_route() {
    let h = ready().await;
    let key = crm(&h, 3_600).await;
    let calls = h.http.requests().len();
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "proxy_explain", "arguments": {
            "integration_id": "crm",
            "connection_id": key.connection_id,
            "method": "PATCH",
            "endpoint": "/v3/contacts/7?x=1",
            "query": {"y": "2"},
            "headers": {"X-Trace": "t1"},
            "retries": 9,
        }},
    });
    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("authorization", format!("Bearer {SECRET}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &v["result"];
    assert_eq!(result["isError"], false, "{v}");
    let data = &result["structuredContent"]["data"];
    assert_eq!(data["method"], "PATCH");
    assert_eq!(data["url"], format!("{API}/v3/contacts/7?x=1&y=2"));
    assert_eq!(data["max_attempts"], 6, "the tool caps retries at 5");
    assert_eq!(data["idempotent"], false);
    assert_eq!(h.http.requests().len(), calls, "no provider call");
}

#[tokio::test]
async fn the_connection_config_is_redacted_but_the_host_is_not() {
    let h = ready().await;
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some("z1".into()),
                provider_config_key: "zen".into(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "zat-secret".into(),
                    refresh_token: None,
                    expires_at: None,
                    raw: json!({}),
                }),
                connection_config: Map::from_iter([("subdomain".to_owned(), json!("acme"))]),
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    let e = h
        .san
        .explain_proxy(
            "dev",
            &ConnectionKey::new("zen", "z1"),
            &ProxyRequest::get("/tickets"),
        )
        .await
        .unwrap();
    assert!(e.allowed, "{e:?}");
    assert_eq!(
        e.url.as_deref(),
        Some("https://REDACTED.zen.example.com/api/tickets")
    );
    assert_eq!(e.host.as_deref(), Some("acme.zen.example.com"));
}

const TOKEN_URL: &str = "https://auth.crm.example.com/token";

/// Explains and sends the same call. Checks that the refusal of the explain
/// is the error of the proxy, and that the two have no token call.
async fn refused_by_both(h: &Harness, key: &ConnectionKey, req: &ProxyRequest) -> Error {
    let calls = h.http.requests().len();
    let e = h.san.explain_proxy("dev", key, req).await.unwrap();
    let err = h.san.proxy("dev", key, req.clone()).await.unwrap_err();
    assert_eq!(h.http.requests().len(), calls, "no provider call");
    assert!(!e.allowed, "the proxy gives {err:?}, the explain {e:?}");
    let refusal = e.refusal.as_ref().unwrap();
    assert_eq!(refusal.code, err.code());
    assert_eq!(refusal.message, err.to_string());
    assert!(!e.refresh_first, "the proxy does not refresh");
    assert!(!e.refresh_on_401, "the proxy does not refresh");
    err
}

#[tokio::test]
async fn a_closed_refresh_gate_refuses_an_expired_token() {
    let h = ready().await;
    let key = crm(&h, 60).await;
    let req = ProxyRequest::get("/v3/me");
    h.http.reply(
        "POST",
        TOKEN_URL,
        HttpResponse::json(400, &json!({"error": "invalid_grant"})),
    );
    h.clock.advance(chrono::Duration::minutes(5));
    // No failure yet: the proxy tries a refresh.
    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert!(e.allowed && e.refresh_first, "{e:?}");
    assert!(h.san.proxy("dev", &key, req.clone()).await.is_err());

    assert_eq!(
        refused_by_both(&h, &key, &req).await,
        Error::RefreshCooldown
    );
    // The URL, the host and the headers still show.
    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert_eq!(e.url, Some(format!("{API}/v3/me")));
    assert_eq!(e.host.as_deref(), Some("api.crm.example.com"));
    assert_eq!(header(&e, "authorization").0, "Bearer REDACTED");
    // The proxy reads the token before it checks the host.
    let mut evil = req.clone();
    evil.base_url_override = Some("https://evil.example.net".to_owned());
    assert_eq!(
        refused_by_both(&h, &key, &evil).await,
        Error::RefreshCooldown
    );
    let (status, body) = explain_route(
        &h,
        "GET",
        "/explain/proxy/v3/me",
        SECRET,
        &[
            ("connection-id", key.connection_id.as_str()),
            ("provider-config-key", "crm"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["allowed"], false);
    assert_eq!(
        body["data"]["refusal"]["code"],
        "connection_refresh_backoff"
    );

    // After the cooldown, the proxy tries a refresh again.
    h.clock.advance(chrono::Duration::seconds(30));
    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert!(e.allowed && e.refresh_first && e.refresh_on_401, "{e:?}");

    // Failures on four days exhaust the connection.
    for _ in 0..3 {
        h.clock.advance(chrono::Duration::days(1));
        assert!(h.san.proxy("dev", &key, req.clone()).await.is_err());
    }
    h.clock.advance(chrono::Duration::days(1));
    assert_eq!(
        refused_by_both(&h, &key, &req).await,
        Error::RefreshExhausted
    );
}

#[tokio::test]
async fn a_closed_refresh_gate_keeps_a_token_that_is_still_valid() {
    let h = ready().await;
    // The token expires in 60 s: inside the refresh buffer.
    let key = crm(&h, 60).await;
    let req = ProxyRequest::get("/v3/me");
    h.http.reply(
        "POST",
        TOKEN_URL,
        HttpResponse::json(400, &json!({"error": "invalid_grant"})),
    );
    h.http
        .reply("GET", &format!("{API}/v3/me"), HttpResponse::new(401, "{}"));
    // The refresh fails, and the proxy sends with the old token.
    h.san.proxy("dev", &key, req.clone()).await.unwrap();

    let e = h.san.explain_proxy("dev", &key, &req).await.unwrap();
    assert!(e.allowed, "{e:?}");
    assert!(!e.refresh_first, "the cooldown stops the refresh");
    assert!(!e.refresh_on_401, "the cooldown stops this refresh too");
    // The real call agrees: one send, no token call after the 401.
    let calls = h.http.requests().len();
    let reply = h.san.proxy("dev", &key, req).await.unwrap();
    assert_eq!(reply.status, 401);
    assert_eq!(h.http.requests().len(), calls + 1);
}
