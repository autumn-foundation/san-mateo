//! `MCP_OAUTH2`: an end user signs in to a remote MCP server (ADR 0064).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use san_mateo::transport::{HttpRequest, HttpResponse};
use san_mateo::{
    ConnectSessionInput, ConnectionKey, Credentials, EndUser, GetOptions, IntegrationDefaults,
    ProxyRequest, Registry,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = r"
notes:
    display_name: Notes
    auth_mode: MCP_OAUTH2
    proxy:
        base_url: https://mcp.notes.example.com/mcp
any:
    display_name: Any server
    auth_mode: MCP_OAUTH2
    connection_config:
        mcp_server_url:
            type: string
            title: MCP server URL
            pattern: '^https?://\S+$'
    proxy:
        base_url: ${connectionConfig.mcp_server_url}
plain:
    auth_mode: OAUTH2
    authorization_url: https://plain.example.com/authorize
    token_url: https://plain.example.com/token
    proxy:
        base_url: https://api.plain.example.com
";

const NOTES: &str = "https://mcp.notes.example.com/mcp";
const NOTES_PRM: &str = "https://mcp.notes.example.com/.well-known/oauth-protected-resource/mcp";
const NOTES_AS: &str = "https://auth.notes.example.com";
const NOTES_META: &str = "https://auth.notes.example.com/.well-known/oauth-authorization-server";
const NOTES_TOKEN: &str = "https://auth.notes.example.com/token";
const NOTES_REGISTER: &str = "https://auth.notes.example.com/register";

struct Reply {
    status: StatusCode,
    location: Option<String>,
    cookie: String,
    body: String,
}

impl Reply {
    fn query(&self) -> BTreeMap<String, String> {
        query_of(self.location.as_ref().expect("a redirect"))
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

async fn send(h: &Harness, req: Request<Body>) -> Reply {
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let text = |v: &header::HeaderValue| v.to_str().unwrap().to_owned();
    let location = res.headers().get(header::LOCATION).map(text);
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

async fn get(h: &Harness, uri: &str, cookie: &str) -> Reply {
    let req = Request::builder()
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    send(h, req).await
}

async fn api(h: &Harness, method: &str, uri: &str, body: &Value) -> Reply {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    send(h, req).await
}

async fn add(h: &Harness, key: &str, credentials: Value, custom: Value) {
    let body =
        json!({"unique_key": key, "provider": key, "credentials": credentials, "custom": custom});
    let r = api(h, "POST", "/integrations", &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

fn metadata(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "client_id_metadata_document_supported": true,
    })
}

/// Changes one field of a metadata document. `null` removes it.
fn with(mut doc: Value, field: &str, value: Value) -> Value {
    let map = doc.as_object_mut().unwrap();
    if value.is_null() {
        map.remove(field);
    } else {
        map.insert(field.to_owned(), value);
    }
    doc
}

fn ok(doc: &Value) -> HttpResponse {
    HttpResponse::json(200, doc)
}

/// The honest server: a 401 with a challenge, and both metadata documents.
fn notes_server(h: &Harness, meta: &Value) {
    h.http.reply(
        "POST",
        NOTES,
        HttpResponse::new(401, "").header(
            "www-authenticate",
            format!("Bearer resource_metadata=\"{NOTES_PRM}\", scope=\"notes.read notes.write\""),
        ),
    );
    h.http.reply(
        "GET",
        NOTES_PRM,
        ok(&json!({"resource": NOTES, "authorization_servers": [NOTES_AS], "scopes_supported": ["all"]})),
    );
    h.http.reply("GET", NOTES_META, ok(meta));
    h.http.reply(
        "POST",
        NOTES_TOKEN,
        token_reply("at-1", Some("rt-1"), Some(3600)),
    );
}

async fn notes(credentials: Value, custom: Value, meta: &Value) -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    notes_server(&h, meta);
    add(&h, "notes", credentials, custom).await;
    h
}

async fn start_in(h: &Harness, input: ConnectSessionInput, key: &str, extra: &str) -> Reply {
    let session = h.san.create_connect_session("dev", input).await.unwrap();
    let uri = format!(
        "/oauth/connect/{key}?connect_session_token={}{extra}",
        session.token.expose()
    );
    get(h, &uri, "").await
}

async fn start(h: &Harness, key: &str, extra: &str) -> Reply {
    start_in(h, ConnectSessionInput::default(), key, extra).await
}

async fn started(h: &Harness, key: &str, extra: &str) -> Reply {
    let r = start(h, key, extra).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
    r
}

fn callback_path(flow: &Reply) -> String {
    url::Url::parse(&flow.query()["redirect_uri"])
        .unwrap()
        .path()
        .to_owned()
}

async fn finish(h: &Harness, flow: &Reply, more: &str) -> Reply {
    let uri = format!(
        "{}?code=c1&state={}{more}",
        callback_path(flow),
        flow.query()["state"]
    );
    get(h, &uri, &flow.cookie).await
}

fn form(r: &HttpRequest) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&r.body).into_owned().collect()
}

fn last(h: &Harness, url: &str) -> HttpRequest {
    h.http.requests_to(url).pop().expect("a request")
}

async fn only_connection(h: &Harness) -> ConnectionKey {
    let list = h
        .san
        .list_connections("dev", &san_mateo::store::ConnectionFilter::default())
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    ConnectionKey::new(&list[0].provider_config_key, &list[0].connection_id)
}

async fn connect(h: &Harness, key: &str, extra: &str) -> ConnectionKey {
    let flow = started(h, key, extra).await;
    let done = finish(h, &flow, "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    only_connection(h).await
}

/// Compares secrets with no output of them in a failure.
fn same(a: &str, b: &str) -> bool {
    a == b
}

fn encoded(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

// ------------------------------------------------------- the client document

#[tokio::test]
async fn a_person_connects_with_the_published_client_document() {
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let flow = started(&h, "notes", "").await;
    let location = flow.location.clone().unwrap();
    assert!(
        location.starts_with("https://auth.notes.example.com/authorize?"),
        "{location}"
    );
    let q = flow.query();
    assert_eq!(q["resource"], NOTES);
    assert_eq!(q["scope"], "notes.read notes.write");
    assert_eq!(q["code_challenge_method"], "S256");

    // The client id is a document that San Mateo serves, with the redirect
    // URI of this flow.
    let client_id = q["client_id"].clone();
    let path = client_id.strip_prefix(SERVER).expect("our document");
    let doc = get(&h, path, "").await;
    assert_eq!(doc.status, StatusCode::OK, "{}", doc.body);
    let doc = doc.json();
    assert_eq!(doc["client_id"], client_id);
    assert_eq!(doc["client_name"], "San Mateo");
    assert_eq!(doc["redirect_uris"], json!([q["redirect_uri"]]));
    assert_eq!(doc["token_endpoint_auth_method"], "none");
    assert_eq!(doc["application_type"], "web");
    assert_eq!(
        doc["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );

    let done = finish(&h, &flow, "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let sent = last(&h, NOTES_TOKEN);
    let body = form(&sent);
    assert_eq!(body["resource"], NOTES);
    assert_eq!(body["client_id"], client_id);
    assert_eq!(body["redirect_uri"], q["redirect_uri"]);
    assert!(body.contains_key("code_verifier"));
    assert!(!body.contains_key("client_secret"));
    assert_eq!(sent.header_value("authorization"), None);

    let key = only_connection(&h).await;
    let c = h
        .san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap();
    assert_eq!(c.credentials.auth_mode().as_str(), "MCP_OAUTH2");
    assert_eq!(c.credentials.bearer_token(), Some("at-1"));
    // The probe and the discovery carry no secret.
    let probe = &h.http.requests_to(NOTES)[0];
    assert_eq!(probe.header_value("authorization"), None);
}

#[tokio::test]
async fn the_client_document_exists_only_for_an_mcp_integration() {
    let h = notes(
        json!({}),
        json!({"mcp_client_name": "Acme Agents"}),
        &metadata(NOTES_AS),
    )
    .await;
    add(&h, "plain", json!({"client_id": "c"}), json!({})).await;
    let tag = "0123456789abcdef0123456789abcdef";
    let r = get(&h, &format!("/oauth/client/dev/notes/{tag}"), "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["client_name"], "Acme Agents");
    for path in [
        format!("/oauth/client/dev/plain/{tag}"),
        format!("/oauth/client/dev/other/{tag}"),
        format!("/oauth/client/none/notes/{tag}"),
        "/oauth/client/dev/notes/short".to_owned(),
        "/oauth/client/dev/notes/0123456789ABCDEF0123456789abcdef".to_owned(),
    ] {
        let r = get(&h, &path, "").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {}", r.body);
    }
}

// ----------------------------------------------------- the registered client

#[tokio::test]
async fn a_registered_client_goes_only_to_its_issuer() {
    let secret = random_secret();
    let credentials = json!({"client_id": "app-1", "client_secret": secret});
    let h = notes(
        credentials.clone(),
        json!({"mcp_issuer": NOTES_AS}),
        &metadata(NOTES_AS),
    )
    .await;
    let flow = started(&h, "notes", "").await;
    assert_eq!(flow.query()["client_id"], "app-1");
    assert_eq!(
        flow.query()["redirect_uri"],
        format!("{SERVER}/oauth/callback")
    );
    let done = finish(&h, &flow, "").await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let sent = last(&h, NOTES_TOKEN);
    assert!(
        sent.header_value("authorization")
            .unwrap()
            .starts_with("Basic ")
    );
    assert!(!form(&sent).contains_key("client_secret"));
    // The connection does not copy the secret of the integration.
    let key = only_connection(&h).await;
    let c = h
        .san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap();
    let text = serde_json::to_string(&c.credentials).unwrap();
    assert!(!text.contains(&secret), "the connection has the secret");

    // No pin, or another pin: the flow stops before a redirect, and the error
    // names what to set.
    for custom in [
        json!({}),
        json!({"mcp_issuer": "https://other.example.com"}),
    ] {
        let h = notes(credentials.clone(), custom, &metadata(NOTES_AS)).await;
        let r = start(&h, "notes", "").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains("mcp_issuer"), "{}", r.body);
    }
}

#[tokio::test]
async fn the_auth_method_comes_from_the_server() {
    let meta = with(
        metadata(NOTES_AS),
        "token_endpoint_auth_methods_supported",
        json!(["client_secret_post"]),
    );
    let secret = random_secret();
    let h = notes(
        json!({"client_id": "app-1", "client_secret": secret}),
        json!({"mcp_issuer": NOTES_AS}),
        &meta,
    )
    .await;
    connect(&h, "notes", "").await;
    let sent = last(&h, NOTES_TOKEN);
    assert_eq!(sent.header_value("authorization"), None);
    assert!(form(&sent)["client_secret"] == secret, "the secret differs");
}

// -------------------------------------------------------- dynamic registration

fn registering() -> Value {
    with(
        with(
            metadata(NOTES_AS),
            "client_id_metadata_document_supported",
            Value::Null,
        ),
        "registration_endpoint",
        json!(NOTES_REGISTER),
    )
}

#[tokio::test]
async fn dynamic_registration_is_off_by_default() {
    for custom in [json!({}), json!({"mcp_dynamic_registration": "false"})] {
        let h = notes(json!({}), custom, &registering()).await;
        let r = start(&h, "notes", "").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains("mcp_dynamic_registration"), "{}", r.body);
        assert!(h.http.requests_to(NOTES_REGISTER).is_empty());
    }
}

#[tokio::test]
async fn dynamic_registration_makes_one_client_and_uses_it_again() {
    let h = notes(
        json!({}),
        json!({"mcp_dynamic_registration": "true"}),
        &registering(),
    )
    .await;
    let secret = random_secret();
    h.http.reply(
        "POST",
        NOTES_REGISTER,
        HttpResponse::json(
            201,
            &json!({"client_id": "dyn-1", "client_secret": secret, "token_endpoint_auth_method": "client_secret_post"}),
        ),
    );
    let key = connect(&h, "notes", "").await;
    let sent: Value = serde_json::from_slice(&last(&h, NOTES_REGISTER).body).unwrap();
    assert_eq!(sent["application_type"], "web");
    assert_eq!(sent["token_endpoint_auth_method"], "none");
    assert_eq!(sent["scope"], "notes.read notes.write");
    assert_eq!(sent.get("client_id"), None);
    assert!(same(
        &form(&last(&h, NOTES_TOKEN))["client_secret"],
        &secret
    ));

    // The second person uses the same client.
    started(&h, "notes", "").await;
    assert_eq!(h.http.requests_to(NOTES_REGISTER).len(), 1);

    // A refresh uses the client of the connection.
    h.san
        .get_connection(
            "dev",
            &key,
            GetOptions {
                force_refresh: true,
                ..GetOptions::default()
            },
        )
        .await
        .unwrap();
    let body = form(&last(&h, NOTES_TOKEN));
    assert_eq!(body["grant_type"], "refresh_token");
    assert_eq!(body["client_id"], "dyn-1");
    assert!(same(&body["client_secret"], &secret));

    // The API hides the client secret with the refresh token.
    let path = format!(
        "/connections/{}?provider_config_key=notes",
        key.connection_id
    );
    let r = api(&h, "GET", &path, &json!({})).await;
    assert_eq!(r.json()["credentials"]["client"]["client_id"], "dyn-1");
    assert!(!r.body.contains(&secret), "the reply has the secret");
    let r = api(&h, "GET", &format!("{path}&refresh_token=true"), &json!({})).await;
    assert!(r.body.contains(&secret), "the reply has no secret");
}

#[tokio::test]
async fn a_dead_registration_heals_at_the_next_connect() {
    let h = notes(
        json!({}),
        json!({"mcp_dynamic_registration": "true"}),
        &registering(),
    )
    .await;
    h.http.reply(
        "POST",
        NOTES_REGISTER,
        HttpResponse::json(201, &json!({"client_id": "dyn-1"})),
    );
    h.http.reply(
        "POST",
        NOTES_TOKEN,
        HttpResponse::json(401, &json!({"error": "invalid_client"})),
    );
    let flow = started(&h, "notes", "").await;
    // The first scripted token reply is a success: use it up.
    finish(&h, &flow, "").await;
    let flow = started(&h, "notes", "").await;
    assert_eq!(h.http.requests_to(NOTES_REGISTER).len(), 1);
    let r = finish(&h, &flow, "").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    started(&h, "notes", "").await;
    assert_eq!(h.http.requests_to(NOTES_REGISTER).len(), 2);
}

#[tokio::test]
async fn a_refused_registration_is_an_error() {
    for reply in [
        HttpResponse::json(400, &json!({"error": "invalid_redirect_uri"})),
        HttpResponse::json(201, &json!({"client_id": ""})),
        HttpResponse::json(
            201,
            &json!({"client_id": "d", "token_endpoint_auth_method": "private_key_jwt"}),
        ),
        HttpResponse::new(201, "no json"),
    ] {
        let h = notes(
            json!({}),
            json!({"mcp_dynamic_registration": "true"}),
            &registering(),
        )
        .await;
        h.http.reply("POST", NOTES_REGISTER, reply);
        let r = start(&h, "notes", "").await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
        assert!(r.body.contains("client_registration_failed"), "{}", r.body);
    }
}

#[tokio::test]
async fn wrong_custom_values_are_refused() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for custom in [
        json!({"mcp_dynamic_registration": "yes"}),
        json!({"mcp_issuer": "auth.example.com"}),
        json!({"mcp_issuer": "http://auth.example.com"}),
        json!({"mcp_issuer": "https://auth.example.com/?a=b"}),
    ] {
        let body = json!({"unique_key": "notes", "provider": "notes", "custom": custom});
        let r = api(&h, "POST", "/integrations", &body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
}

// ------------------------------------------------------------------ discovery

#[tokio::test]
async fn unsafe_metadata_stops_the_flow() {
    let base = || metadata(NOTES_AS);
    let cases = [
        (
            with(base(), "issuer", json!("https://evil.example.net")),
            "issuer",
        ),
        (
            with(base(), "code_challenge_methods_supported", Value::Null),
            "PKCE",
        ),
        (
            with(base(), "code_challenge_methods_supported", json!(["plain"])),
            "PKCE",
        ),
        (
            with(
                base(),
                "authorization_endpoint",
                json!("javascript:alert(1)"),
            ),
            "authorization_endpoint",
        ),
        (
            with(
                base(),
                "authorization_endpoint",
                json!("http://auth.notes.example.com/a"),
            ),
            "authorization_endpoint",
        ),
        (
            with(base(), "token_endpoint", json!("https://127.0.0.1/token")),
            "token_endpoint",
        ),
        (
            with(base(), "authorization_endpoint", Value::Null),
            "authorization_endpoint",
        ),
        (
            with(base(), "token_endpoint", Value::Null),
            "token_endpoint",
        ),
    ];
    for (meta, word) in cases {
        let h = notes(json!({}), json!({}), &meta).await;
        let r = start(&h, "notes", "").await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{word}: {}", r.body);
        assert!(r.body.contains("discovery_failed"), "{}", r.body);
        assert!(r.body.contains(word), "{word}: {}", r.body);
    }
}

#[tokio::test]
async fn a_server_cannot_ask_for_a_token_of_another_server() {
    for resource in [
        "https://api.bank.example.com/mcp",
        "https://mcp.notes.example.com/mc",
        "https://mcp.notes.example.com/mcp/admin",
        "http://mcp.notes.example.com/mcp",
        "https://mcp.notes.example.com:8443/mcp",
        "not a url",
    ] {
        let h = harness_with_catalog(Registry::new(), CATALOG);
        add(&h, "notes", json!({}), json!({})).await;
        h.http.reply("GET", NOTES_META, ok(&metadata(NOTES_AS)));
        h.http.reply(
            "GET",
            NOTES_PRM,
            ok(&json!({"resource": resource, "authorization_servers": [NOTES_AS]})),
        );
        let r = start(&h, "notes", "").await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{resource}: {}", r.body);
        assert!(r.body.contains("resource"), "{}", r.body);
    }
}

#[tokio::test]
async fn discovery_falls_back_to_the_well_known_urls() {
    // No challenge, the root document, a path issuer with OpenID metadata, and
    // the resource is the origin.
    let h = harness_with_catalog(Registry::new(), CATALOG);
    add(&h, "notes", json!({}), json!({})).await;
    h.http.reply(
        "GET",
        "https://mcp.notes.example.com/.well-known/oauth-protected-resource",
        ok(&json!({
            "resource": "https://mcp.notes.example.com",
            "authorization_servers": ["https://auth.notes.example.com/t1"],
        })),
    );
    h.http.reply(
        "GET",
        "https://auth.notes.example.com/t1/.well-known/openid-configuration",
        ok(&metadata("https://auth.notes.example.com/t1")),
    );
    let q = started(&h, "notes", "").await.query();
    assert_eq!(q["resource"], "https://mcp.notes.example.com");
    assert!(!q.contains_key("scope"), "no scope hint, no scope");
    let order: Vec<String> = h.http.requests().into_iter().map(|r| r.url).collect();
    let tail = &order[order.len() - 5..];
    assert_eq!(
        tail,
        [
            NOTES_PRM,
            "https://mcp.notes.example.com/.well-known/oauth-protected-resource",
            "https://auth.notes.example.com/.well-known/oauth-authorization-server/t1",
            "https://auth.notes.example.com/.well-known/openid-configuration/t1",
            "https://auth.notes.example.com/t1/.well-known/openid-configuration",
        ]
    );
}

#[tokio::test]
async fn a_server_with_no_resource_metadata_is_its_own_authorization_server() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    add(&h, "notes", json!({}), json!({})).await;
    h.http.reply(
        "GET",
        "https://mcp.notes.example.com/.well-known/oauth-authorization-server",
        ok(&metadata("https://mcp.notes.example.com")),
    );
    let q = started(&h, "notes", "").await.query();
    assert_eq!(q["resource"], NOTES);
}

#[tokio::test]
async fn a_server_with_no_sign_in_is_a_clear_error() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    add(&h, "notes", json!({}), json!({})).await;
    h.http.reply("POST", NOTES, HttpResponse::new(200, "{}"));
    let r = start(&h, "notes", "").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    assert!(r.body.contains("discovery_failed"), "{}", r.body);
}

#[tokio::test]
async fn the_pinned_issuer_selects_the_authorization_server() {
    let h = notes(
        json!({}),
        json!({"mcp_issuer": "https://second.example.com"}),
        &metadata(NOTES_AS),
    )
    .await;
    let r = start(&h, "notes", "").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("mcp_issuer"), "{}", r.body);
    h.http.reply(
        "GET",
        NOTES_PRM,
        ok(&json!({"resource": NOTES, "authorization_servers": [NOTES_AS, "https://second.example.com/"]})),
    );
    h.http.reply(
        "GET",
        "https://second.example.com/.well-known/oauth-authorization-server",
        ok(&metadata("https://second.example.com")),
    );
    let flow = started(&h, "notes", "").await;
    assert!(
        flow.location
            .unwrap()
            .starts_with("https://second.example.com/authorize")
    );
}

#[tokio::test]
async fn scopes_come_from_the_integration_first() {
    let meta = with(
        metadata(NOTES_AS),
        "scopes_supported",
        json!(["offline_access"]),
    );
    let h = notes(json!({"scopes": "notes.admin"}), json!({}), &meta).await;
    let flow = started(&h, "notes", "").await;
    assert_eq!(flow.query()["scope"], "notes.admin offline_access");
    // A step-up: the developer sets more scopes in the session.
    let mut defaults = IntegrationDefaults::default();
    defaults
        .authorization_params
        .insert("scope".to_owned(), "notes.admin notes.delete".to_owned());
    let input = ConnectSessionInput {
        integrations_config_defaults: [("notes".to_owned(), defaults)].into(),
        ..ConnectSessionInput::default()
    };
    let flow = start_in(&h, input, "notes", "").await;
    assert_eq!(flow.query()["scope"], "notes.admin notes.delete");
    // The person cannot set the resource.
    let r = start(
        &h,
        "notes",
        "&authorization_params[resource]=https://x.example.com",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
}

// -------------------------------------------------------------- the server URL

#[tokio::test]
async fn a_person_gives_the_server_url() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    notes_server(&h, &metadata(NOTES_AS));
    add(&h, "any", json!({}), json!({})).await;
    let session = h
        .san
        .create_connect_session("dev", ConnectSessionInput::default())
        .await
        .unwrap();
    let page = get(
        &h,
        &format!("/connect?session_token={}", session.token.expose()),
        "",
    )
    .await;
    assert!(
        page.body.contains("params[mcp_server_url]"),
        "{}",
        page.body
    );
    let key = connect(
        &h,
        "any",
        &format!("&params[mcp_server_url]={}", encoded(NOTES)),
    )
    .await;
    assert_eq!(key.provider_config_key, "any");
}

#[tokio::test]
async fn an_unsafe_server_url_is_refused_before_a_request() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    add(&h, "any", json!({}), json!({})).await;
    for url in [
        "http://mcp.example.com/mcp",
        "https://127.0.0.1/mcp",
        "https://169.254.169.254/latest",
        "https://localhost/mcp",
        "https://user:pw@mcp.example.com/mcp",
        "https://mcp.example.com/mcp#x",
    ] {
        let r = start(
            &h,
            "any",
            &format!("&params[mcp_server_url]={}", encoded(url)),
        )
        .await;
        assert!(r.status.is_client_error(), "{url}: {} {}", r.status, r.body);
        assert!(h.http.requests().is_empty(), "{url}");
    }
}

// ------------------------------------------------------------------ the callback

#[tokio::test]
async fn the_callback_checks_iss_before_all_else() {
    let promised = with(
        metadata(NOTES_AS),
        "authorization_response_iss_parameter_supported",
        json!(true),
    );
    let good = format!("&iss={}", encoded(NOTES_AS));
    let bad = format!("&iss={}", encoded("https://evil.example.net"));
    let near = format!("&iss={}", encoded("https://auth.notes.example.com/"));
    for (meta, more, accepted) in [
        (&promised, good.as_str(), true),
        (&promised, "", false),
        (&promised, bad.as_str(), false),
        (&metadata(NOTES_AS), good.as_str(), true),
        (&metadata(NOTES_AS), "", true),
        (&metadata(NOTES_AS), bad.as_str(), false),
        (&metadata(NOTES_AS), near.as_str(), false),
    ] {
        let h = notes(json!({}), json!({}), meta).await;
        let flow = started(&h, "notes", "").await;
        let r = finish(&h, &flow, more).await;
        assert_eq!(r.status == StatusCode::OK, accepted, "{more}: {}", r.body);
        assert_eq!(h.http.requests_to(NOTES_TOKEN).len(), usize::from(accepted));
    }
    // An error of another issuer is not shown to the person.
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let flow = started(&h, "notes", "").await;
    let uri = format!(
        "{}?error=access_denied&error_description=call-this-number&state={}{bad}",
        callback_path(&flow),
        flow.query()["state"]
    );
    let r = get(&h, &uri, &flow.cookie).await;
    assert!(r.body.contains("invalid_oauth_state"), "{}", r.body);
    assert!(!r.body.contains("call-this-number"), "{}", r.body);
}

/// The mix-up of RFC 9700, section 4.4, between two servers of one
/// integration. The honest server does not send `iss`.
#[tokio::test]
async fn a_hostile_server_does_not_get_the_code_of_another_server() {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    notes_server(&h, &metadata(NOTES_AS));
    add(&h, "any", json!({}), json!({})).await;
    h.http.reply(
        "GET",
        "https://evil.example.net/.well-known/oauth-authorization-server",
        ok(&metadata("https://evil.example.net")),
    );
    let honest = started(
        &h,
        "any",
        &format!("&params[mcp_server_url]={}", encoded(NOTES)),
    )
    .await;
    let victim = started(
        &h,
        "any",
        &format!(
            "&params[mcp_server_url]={}",
            encoded("https://evil.example.net/mcp")
        ),
    )
    .await;
    assert_ne!(callback_path(&honest), callback_path(&victim));
    // The honest server sends the code to its own redirect URI, with the state
    // of the flow with the hostile server.
    for path in [
        callback_path(&honest),
        "/oauth/callback".to_owned(),
        "/oauth/callback/any".to_owned(),
    ] {
        let victim = started(
            &h,
            "any",
            &format!(
                "&params[mcp_server_url]={}",
                encoded("https://evil.example.net/mcp")
            ),
        )
        .await;
        let uri = format!("{path}?code=victim&state={}", victim.query()["state"]);
        let r = get(&h, &uri, &victim.cookie).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}: {}", r.body);
    }
    assert!(
        h.http
            .requests_to("https://evil.example.net/token")
            .is_empty()
    );
}

#[tokio::test]
async fn a_dpop_token_is_refused() {
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let flow = started(&h, "notes", "").await;
    h.http.reply(
        "POST",
        NOTES_TOKEN,
        ok(&json!({"access_token": "at", "token_type": "DPoP"})),
    );
    // The first reply of the helper is a bearer token: use it up.
    finish(&h, &flow, "").await;
    let flow = started(&h, "notes", "").await;
    let r = finish(&h, &flow, "").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
}

// ---------------------------------------------------------- refresh and import

#[tokio::test]
async fn a_refresh_sends_the_resource_and_keeps_the_client() {
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let key = connect(&h, "notes", "").await;
    h.http
        .reply("POST", NOTES_TOKEN, token_reply("at-2", None, Some(3600)));
    h.clock.advance(chrono::Duration::hours(1));
    for _ in 0..2 {
        let c = h
            .san
            .get_connection(
                "dev",
                &key,
                GetOptions {
                    force_refresh: true,
                    ..GetOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c.credentials.bearer_token(), Some("at-2"));
        // A reply with no refresh token keeps the old one.
        assert_eq!(c.credentials.refresh_token(), Some("rt-1"));
    }
    let body = form(&last(&h, NOTES_TOKEN));
    assert_eq!(body["grant_type"], "refresh_token");
    assert_eq!(body["refresh_token"], "rt-1");
    assert_eq!(body["resource"], NOTES);
    assert!(body["client_id"].starts_with(SERVER));
}

#[tokio::test]
async fn an_import_cannot_send_the_client_secret_to_another_issuer() {
    let secret = random_secret();
    let h = notes(
        json!({"client_id": "app-1", "client_secret": secret}),
        json!({"mcp_issuer": NOTES_AS}),
        &metadata(NOTES_AS),
    )
    .await;
    let evil = "https://evil.example.net";
    h.http.reply(
        "GET",
        "https://evil.example.net/.well-known/oauth-authorization-server",
        ok(&metadata(evil)),
    );
    let import = |id: &str, issuer: &str| {
        json!({
            "provider_config_key": "notes",
            "connection_id": id,
            "credentials": {
                "type": "MCP_OAUTH2", "access_token": "at", "refresh_token": "rt",
                "client": {"registration": "registered", "issuer": issuer, "resource": NOTES, "client_id": "app-1"},
            },
        })
    };
    let refresh = GetOptions {
        force_refresh: true,
        ..GetOptions::default()
    };
    for (id, issuer, works) in [("good", NOTES_AS, true), ("bad", evil, false)] {
        let r = api(&h, "POST", "/connections", &import(id, issuer)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let r = h
            .san
            .get_connection("dev", &ConnectionKey::new("notes", id), refresh)
            .await;
        assert_eq!(r.is_ok(), works, "{id}");
    }
    assert!(
        h.http
            .requests_to("https://evil.example.net/token")
            .is_empty()
    );
}

/// An imported token with no client works until it expires.
#[tokio::test]
async fn an_import_with_no_client_does_not_refresh() {
    let c: Credentials = serde_json::from_value(
        json!({"type": "MCP_OAUTH2", "access_token": "at", "refresh_token": "rt"}),
    )
    .unwrap();
    assert_eq!(c.bearer_token(), Some("at"));
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let body = json!({"provider_config_key": "notes", "connection_id": "c", "credentials": c});
    let r = api(&h, "POST", "/connections", &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    h.http.reply("POST", NOTES, HttpResponse::new(401, ""));
    let r = h
        .san
        .proxy(
            "dev",
            &ConnectionKey::new("notes", "c"),
            ProxyRequest::new("POST", "/"),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 401);
    assert!(h.http.requests_to(NOTES_TOKEN).is_empty());
}

// -------------------------------------------------------------------- the proxy

#[tokio::test]
async fn the_proxy_root_is_the_exact_server_url() {
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let key = connect(&h, "notes", "").await;
    for (endpoint, url) in [
        ("", NOTES.to_owned()),
        ("/", NOTES.to_owned()),
        ("/?a=1", format!("{NOTES}?a=1")),
        ("/extra", format!("{NOTES}/extra")),
    ] {
        h.san
            .proxy("dev", &key, ProxyRequest::new("POST", endpoint))
            .await
            .unwrap();
        let sent = h.http.requests().pop().unwrap();
        // A 401 of the fake server makes one more send after a refresh.
        assert_eq!(sent.url, url, "{endpoint}");
        assert_eq!(sent.header_value("authorization"), Some("Bearer at-1"));
    }
}

#[tokio::test]
async fn scope_gaps_read_an_mcp_connection() {
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let flow = started(&h, "notes", "").await;
    finish(&h, &flow, "").await;
    let r = api(
        &h,
        "PATCH",
        "/integrations/notes",
        &json!({"credentials": {"scopes": "x"}}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = api(&h, "GET", "/integrations/notes/scope-gaps", &json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body.contains("unknown") || r.body.contains("missing"),
        "{}",
        r.body
    );
}

#[tokio::test]
async fn a_refusal_at_the_server_tells_the_app() {
    let h = notes(json!({}), json!({}), &metadata(NOTES_AS)).await;
    let input = ConnectSessionInput {
        end_user: Some(EndUser {
            id: "u1".to_owned(),
            ..EndUser::default()
        }),
        ..ConnectSessionInput::default()
    };
    let flow = start_in(&h, input, "notes", "").await;
    let uri = format!(
        "{}?error=access_denied&state={}",
        callback_path(&flow),
        flow.query()["state"]
    );
    let r = get(&h, &uri, &flow.cookie).await;
    assert!(r.body.contains("authorization_denied"), "{}", r.body);
    h.san.flush().await;
    let sent = webhooks_sent(&h);
    let event = sent.last().unwrap();
    assert_eq!(event["authMode"], "MCP_OAUTH2");
    assert_eq!(event["success"], false);
}
