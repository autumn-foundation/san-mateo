//! MCP sign-in (ADR 0018): discovery, the client metadata document, the
//! app approval and the token exchange.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CLIENT: &str = "https://client.example/oauth/meta.json";
const REDIRECT: &str = "http://127.0.0.1:33418/callback";
/// RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ISSUER: &str = "https://sm.example.com/oauth2/dev";
const HOUR_MS: u64 = 60 * 60 * 1000;

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn location(&self) -> &str {
        self.headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
}

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    content_type: &str,
    body: &str,
) -> Reply {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        req = req.header("authorization", format!("Bearer {token}"));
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
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply {
        status,
        headers,
        body,
    }
}

async fn get(h: &Harness, uri: &str, auth: Option<&str>) -> Reply {
    send(h, "GET", uri, auth, "", "").await
}

async fn post_json(h: &Harness, uri: &str, auth: &str, body: &Value) -> Reply {
    send(
        h,
        "POST",
        uri,
        Some(auth),
        "application/json",
        &body.to_string(),
    )
    .await
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn client_doc() -> Value {
    json!({
        "client_id": CLIENT,
        "client_name": "Example agent",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
}

fn serve_client(h: &Harness, doc: &Value) {
    h.http.reply("GET", CLIENT, HttpResponse::json(200, doc));
}

fn authorize_uri(resource: &str, extra: &[(&str, &str)]) -> String {
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("resource", resource),
        ("state", "st-1"),
        ("scope", "mcp"),
    ];
    for (k, v) in extra {
        pairs.retain(|(name, _)| name != k);
        if !v.is_empty() {
            pairs.push((k, v));
        }
    }
    format!("/oauth2/dev/authorize?{}", form(&pairs))
}

/// Runs the authorize step. Returns the request id.
async fn authorize(h: &Harness, resource: &str) -> String {
    let r = get(h, &authorize_uri(resource, &[]), None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let loc = r.location();
    assert!(loc.starts_with(LOGIN), "{loc}");
    let q = query_of(loc);
    assert_eq!(q.len(), 1, "{q:?}");
    q["request_id"].clone()
}

async fn approve(h: &Harness, id: &str, body: &Value) -> Reply {
    post_json(h, &format!("/oauth2/requests/{id}/approve"), SECRET, body).await
}

/// Approves and returns the code from the redirect.
async fn code_for(h: &Harness, id: &str, body: &Value) -> String {
    let r = approve(h, id, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let to = r.body["redirect_to"].as_str().unwrap();
    assert!(to.starts_with(REDIRECT), "{to}");
    let q = query_of(to);
    assert_eq!(q["state"], "st-1");
    assert_eq!(q["iss"], ISSUER);
    q["code"].clone()
}

async fn token(h: &Harness, pairs: &[(&str, &str)]) -> Reply {
    send(
        h,
        "POST",
        "/oauth2/dev/token",
        None,
        "application/x-www-form-urlencoded",
        &form(pairs),
    )
    .await
}

fn exchange<'a>(code: &'a str, resource: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("code_verifier", VERIFIER),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("resource", resource),
    ]
}

fn mcp_resource() -> String {
    format!("{SERVER}/mcp")
}

fn grant_resource() -> String {
    format!("{SERVER}/grant/mcp")
}

async fn tools_list(h: &Harness, path: &str, token: &str) -> Reply {
    send(
        h,
        "POST",
        path,
        Some(token),
        "application/json",
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
    )
    .await
}

#[tokio::test]
async fn discovery_names_the_server_of_each_endpoint() {
    let h = ready().await;
    for path in ["mcp", "grant/mcp"] {
        let r = get(
            &h,
            &format!("/.well-known/oauth-protected-resource/{path}"),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body["resource"], format!("{SERVER}/{path}"));
        assert_eq!(r.body["authorization_servers"], json!([ISSUER]));
        assert_eq!(r.body["bearer_methods_supported"], json!(["header"]));
    }
    let r = get(
        &h,
        "/.well-known/oauth-authorization-server/oauth2/dev",
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let m = &r.body;
    assert_eq!(m["issuer"], ISSUER);
    assert_eq!(m["authorization_endpoint"], format!("{ISSUER}/authorize"));
    assert_eq!(m["token_endpoint"], format!("{ISSUER}/token"));
    assert_eq!(m["response_types_supported"], json!(["code"]));
    assert_eq!(
        m["grant_types_supported"],
        json!([
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:token-exchange"
        ])
    );
    assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(m["token_endpoint_auth_methods_supported"], json!(["none"]));
    assert_eq!(m["client_id_metadata_document_supported"], true);
    assert_eq!(m["authorization_response_iss_parameter_supported"], true);

    // `prod` has no login page, so it has no sign-in.
    let r = get(
        &h,
        "/.well-known/oauth-authorization-server/oauth2/prod",
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = get(
        &h,
        &authorize_uri(&mcp_resource(), &[]).replace("/dev/", "/prod/"),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_mcp_call_with_no_token_points_to_the_metadata() {
    let h = ready().await;
    for path in ["mcp", "grant/mcp"] {
        let r = send(
            &h,
            "POST",
            &format!("/{path}"),
            None,
            "application/json",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string(),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let www = r.headers["www-authenticate"].to_str().unwrap();
        assert_eq!(
            www,
            format!(
                "Bearer resource_metadata=\"{SERVER}/.well-known/oauth-protected-resource/{path}\""
            )
        );
        // A wrong token gets the same header.
        let r = tools_list(&h, &format!("/{path}"), "smk_wrong").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(r.headers.contains_key("www-authenticate"));
    }
}

#[tokio::test]
async fn a_client_signs_in_to_the_management_endpoint() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let id = authorize(&h, &mcp_resource()).await;

    // The app reads the request to show the consent.
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(SECRET)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["client_id"], CLIENT);
    assert_eq!(r.body["client_name"], "Example agent");
    assert_eq!(r.body["redirect_host"], "127.0.0.1");
    assert_eq!(r.body["resource"], mcp_resource());
    assert_eq!(r.body["kind"], "mcp");
    assert_eq!(r.body["scope"], "mcp");
    assert_eq!(r.body["status"], "pending");
    // Another environment does not see it.
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(PROD_SECRET)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let code = code_for(
        &h,
        &id,
        &json!({
            "scopes": ["environment:mcp", "environment:integrations:list"],
            "expires_in_ms": HOUR_MS,
        }),
    )
    .await;
    assert!(code.starts_with("smc_"), "{code}");
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(SECRET)).await;
    assert_eq!(r.body["status"], "approved");

    let resource = mcp_resource();
    let r = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.body["token_type"], "Bearer");
    assert_eq!(r.body["expires_in"], 3600);
    assert_eq!(
        r.body["scope"],
        "environment:mcp environment:integrations:list"
    );
    assert!(r.body.get("refresh_token").is_none());
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    assert!(access.starts_with("smk_"));

    // The token is an API key with the approved scopes and an expiry.
    let r = tools_list(&h, "/mcp", &access).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["result"]["tools"].as_array().is_some());
    let keys = h.san.list_api_keys("dev").await.unwrap();
    let key = keys.iter().find(|k| k.scopes.len() == 2).unwrap();
    assert!(
        key.display_name.contains("Example agent"),
        "{}",
        key.display_name
    );
    assert_eq!(
        key.expires_at,
        Some(now(&h) + chrono::Duration::milliseconds(i64::try_from(HOUR_MS).unwrap()))
    );
    let r = get(&h, "/connection", Some(&access)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // A code works one time.
    let r = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");

    // The key stops at its expiry.
    h.clock.advance(chrono::Duration::hours(1));
    let r = tools_list(&h, "/mcp", &access).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_client_signs_in_to_the_grant_endpoint() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let id = authorize(&h, &grant_resource()).await;
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(SECRET)).await;
    assert_eq!(r.body["kind"], "grant");
    let code = code_for(
        &h,
        &id,
        &json!({
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": HOUR_MS,
        }),
    )
    .await;
    let resource = grant_resource();
    let r = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["expires_in"], 3600);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    assert!(access.starts_with("smg_"));

    let r = get(&h, "/grant", Some(&access)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["data"]["end_user_id"], end_user().id);
    assert_eq!(r.body["data"]["display_name"], "Example agent");
    let r = tools_list(&h, "/grant/mcp", &access).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // A grant token is not an API key.
    let r = tools_list(&h, "/mcp", &access).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_grant_approval_can_require_a_purpose_across_refreshes() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let id = authorize(&h, &grant_resource()).await;
    let code = code_for(
        &h,
        &id,
        &json!({
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": HOUR_MS,
            "refresh_for_ms": 24 * HOUR_MS,
            "require_purpose": true,
        }),
    )
    .await;
    let resource = grant_resource();
    let first = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let r = get(&h, "/grant", Some(&s(&first.body, "access_token"))).await;
    assert_eq!(r.body["data"]["require_purpose"], true, "{}", r.body);

    // The grant of a rotation keeps the rule.
    let r = refresh(&h, &s(&first.body, "refresh_token"), CLIENT).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = get(&h, "/grant", Some(&s(&r.body, "access_token"))).await;
    assert_eq!(r.body["data"]["require_purpose"], true, "{}", r.body);

    // With no value, the grant asks for no purpose.
    serve_client(&h, &client_doc());
    let id = authorize(&h, &grant_resource()).await;
    let code = code_for(
        &h,
        &id,
        &json!({
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": HOUR_MS,
        }),
    )
    .await;
    let r = token(&h, &exchange(&code, &resource)).await;
    let r = get(&h, "/grant", Some(&s(&r.body, "access_token"))).await;
    assert_eq!(r.body["data"]["require_purpose"], false, "{}", r.body);
}

#[tokio::test]
async fn the_client_document_must_match() {
    let h = ready().await;
    let resource = mcp_resource();

    // The document names another client id.
    let mut doc = client_doc();
    doc["client_id"] = json!("https://client.example/other.json");
    serve_client(&h, &doc);
    let r = get(&h, &authorize_uri(&resource, &[]), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(r.location(), "");

    // The redirect URI is not in the document.
    let h = ready().await;
    serve_client(&h, &client_doc());
    let r = get(
        &h,
        &authorize_uri(&resource, &[("redirect_uri", "https://evil.example/cb")]),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.location(), "");

    // No name, or a body that is not JSON.
    let h = ready().await;
    let mut doc = client_doc();
    doc.as_object_mut().unwrap().remove("client_name");
    serve_client(&h, &doc);
    let r = get(&h, &authorize_uri(&resource, &[]), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let h = ready().await;
    h.http
        .reply("GET", CLIENT, HttpResponse::new(200, "not json"));
    let r = get(&h, &authorize_uri(&resource, &[]), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // A redirect is not followed.
    let h = ready().await;
    h.http.reply(
        "GET",
        CLIENT,
        HttpResponse::new(302, "").header("location", "https://client.example/x"),
    );
    let r = get(&h, &authorize_uri(&resource, &[]), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(h.http.requests_to("https://client.example/x").len(), 0);

    // A large document is refused.
    let h = ready().await;
    let mut doc = client_doc();
    doc["padding"] = json!("x".repeat(70 * 1024));
    serve_client(&h, &doc);
    let r = get(&h, &authorize_uri(&resource, &[]), None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_client_id_must_be_a_public_https_url_with_a_path() {
    let h = ready().await;
    let resource = mcp_resource();
    for bad in [
        "http://client.example/meta.json",
        "https://client.example",
        "https://client.example/",
        "https://127.0.0.1/meta.json",
        "https://localhost/meta.json",
        "https://user@client.example/meta.json",
        "https://client.example/meta.json#x",
        "https://client.example/a/../meta.json",
        "my-client",
    ] {
        let r = get(&h, &authorize_uri(&resource, &[("client_id", bad)]), None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(r.location(), "", "{bad}");
    }
    // No fetch went out.
    assert!(
        h.http.requests().iter().all(|r| r.method != "GET"),
        "{:?}",
        h.http.requests()
    );
}

#[tokio::test]
async fn the_client_document_is_cached() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    authorize(&h, &mcp_resource()).await;
    authorize(&h, &grant_resource()).await;
    assert_eq!(h.http.requests_to(CLIENT).len(), 1);
    h.clock.advance(chrono::Duration::minutes(10));
    authorize(&h, &mcp_resource()).await;
    assert_eq!(h.http.requests_to(CLIENT).len(), 2);
}

#[tokio::test]
async fn a_bad_request_goes_back_to_the_client_with_an_error() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let resource = mcp_resource();
    for (extra, error) in [
        (
            vec![("response_type", "token")],
            "unsupported_response_type",
        ),
        (vec![("code_challenge", "")], "invalid_request"),
        (vec![("code_challenge_method", "plain")], "invalid_request"),
        (vec![("code_challenge_method", "")], "invalid_request"),
        (vec![("code_challenge", "short")], "invalid_request"),
        (vec![("resource", "")], "invalid_target"),
        (
            vec![("resource", "https://other.example/mcp")],
            "invalid_target",
        ),
        (
            vec![("resource", "https://sm.example.com/connection")],
            "invalid_target",
        ),
    ] {
        let r = get(&h, &authorize_uri(&resource, &extra), None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{extra:?}");
        let loc = r.location();
        assert!(loc.starts_with(REDIRECT), "{loc}");
        let q = query_of(loc);
        assert_eq!(q["error"], error, "{extra:?}");
        assert_eq!(q["state"], "st-1");
        assert_eq!(q["iss"], ISSUER);
        assert!(!q.contains_key("code"));
    }
}

#[tokio::test]
async fn the_app_can_deny() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let id = authorize(&h, &mcp_resource()).await;
    let r = post_json(
        &h,
        &format!("/oauth2/requests/{id}/deny"),
        SECRET,
        &json!({}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let q = query_of(r.body["redirect_to"].as_str().unwrap());
    assert_eq!(q["error"], "access_denied");
    assert_eq!(q["state"], "st-1");
    assert_eq!(q["iss"], ISSUER);
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(SECRET)).await;
    assert_eq!(r.body["status"], "denied");
    // One decision only.
    let r = approve(
        &h,
        &id,
        &json!({"scopes": ["environment:mcp"], "expires_in_ms": HOUR_MS}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
}

#[tokio::test]
async fn an_approval_needs_valid_input_and_the_scopes_of_the_approver() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let id = authorize(&h, &mcp_resource()).await;
    for body in [
        json!({"scopes": ["environment:mcp"]}),
        json!({"scopes": ["environment:mcp"], "expires_in_ms": 0}),
        json!({"scopes": [], "expires_in_ms": HOUR_MS}),
        json!({"scopes": ["environment:nope"], "expires_in_ms": HOUR_MS}),
        // The key could not call `/mcp`.
        json!({"scopes": ["environment:integrations:list"], "expires_in_ms": HOUR_MS}),
        // A grant body for an `/mcp` request.
        json!({"end_user_id": "u", "integrations": [{"key": "crm"}], "expires_in_ms": HOUR_MS}),
    ] {
        let r = approve(&h, &id, &body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}");
    }

    // A key with fewer scopes cannot approve more.
    let small = h
        .san
        .create_api_key(
            "dev",
            "login backend",
            Some(vec![
                "environment:mcp_sign_ins:read".to_owned(),
                "environment:mcp_sign_ins:write".to_owned(),
                "environment:mcp".to_owned(),
            ]),
        )
        .await
        .unwrap();
    let small = small.secret.expose().to_owned();
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(&small)).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = post_json(
        &h,
        &format!("/oauth2/requests/{id}/approve"),
        &small,
        &json!({"scopes": ["environment:*"], "expires_in_ms": HOUR_MS}),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = post_json(
        &h,
        &format!("/oauth2/requests/{id}/approve"),
        &small,
        &json!({"scopes": ["environment:mcp"], "expires_in_ms": HOUR_MS}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // A grant approval needs a known integration.
    let id = authorize(&h, &grant_resource()).await;
    let r = approve(
        &h,
        &id,
        &json!({
            "end_user_id": "u1",
            "integrations": [{"key": "nope", "write": true}],
            "expires_in_ms": HOUR_MS,
        }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    // And the scope to make grants.
    let r = post_json(
        &h,
        &format!("/oauth2/requests/{id}/approve"),
        &small,
        &json!({
            "end_user_id": "u1",
            "integrations": [{"key": "crm", "write": true}],
            "expires_in_ms": HOUR_MS,
        }),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

#[tokio::test]
async fn a_request_and_a_code_expire() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let late = authorize(&h, &mcp_resource()).await;
    h.clock.advance(chrono::Duration::minutes(10));
    let r = approve(
        &h,
        &late,
        &json!({"scopes": ["environment:mcp"], "expires_in_ms": HOUR_MS}),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    let r = get(&h, &format!("/oauth2/requests/{late}"), Some(SECRET)).await;
    assert_eq!(r.body["status"], "expired");

    let id = authorize(&h, &mcp_resource()).await;
    let code = code_for(
        &h,
        &id,
        &json!({"scopes": ["environment:mcp"], "expires_in_ms": HOUR_MS}),
    )
    .await;
    h.clock.advance(chrono::Duration::seconds(60));
    let resource = mcp_resource();
    let r = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
}

#[tokio::test]
async fn the_token_request_must_match_the_code() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let resource = mcp_resource();
    let grant = grant_resource();
    let approval = json!({"scopes": ["environment:mcp"], "expires_in_ms": HOUR_MS});
    for (name, value, error) in [
        ("code_verifier", "x".repeat(43), "invalid_grant"),
        ("code_verifier", String::new(), "invalid_request"),
        (
            "client_id",
            "https://client.example/b.json".to_owned(),
            "invalid_grant",
        ),
        (
            "redirect_uri",
            "http://127.0.0.1:1/cb".to_owned(),
            "invalid_grant",
        ),
        ("resource", grant.clone(), "invalid_target"),
        (
            "grant_type",
            "client_credentials".to_owned(),
            "unsupported_grant_type",
        ),
    ] {
        let id = authorize(&h, &resource).await;
        let code = code_for(&h, &id, &approval).await;
        let mut pairs = exchange(&code, &resource);
        pairs.retain(|(k, _)| *k != name);
        if !value.is_empty() {
            pairs.push((name, &value));
        }
        let r = token(&h, &pairs).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(r.body["error"], error, "{name}");
        assert_eq!(r.headers["cache-control"], "no-store");
    }
    // A code from another environment does not work here.
    let id = authorize(&h, &resource).await;
    let code = code_for(&h, &id, &approval).await;
    let r = send(
        &h,
        "POST",
        "/oauth2/prod/token",
        None,
        "application/x-www-form-urlencoded",
        &form(&exchange(&code, &resource)),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[test]
fn the_login_page_must_be_a_valid_url_and_the_id_free() {
    use san_mateo::{EnvironmentConfig, MemoryStore, MemoryTransport, Registry};
    use std::sync::Arc;
    let make = |env: EnvironmentConfig| {
        builder(
            Arc::new(MemoryStore::new()),
            Arc::new(MemoryTransport::new()),
            Arc::new(san_mateo::clock::ManualClock::new(start())),
            Registry::new(),
        )
        .environment(env)
        .build()
    };
    let mut bad = EnvironmentConfig::new("staging", "sk_test_staging_0123456789");
    bad.oauth_login_url = Some("not a url".to_owned());
    assert!(make(bad).is_err());
    let mut fragment = EnvironmentConfig::new("staging", "sk_test_staging_0123456789");
    fragment.oauth_login_url = Some("https://app.example.com/login#x".to_owned());
    assert!(make(fragment).is_err());
    for id in ["auth", "requests"] {
        let mut env = EnvironmentConfig::new(id, "sk_test_staging_0123456789");
        env.oauth_login_url = Some(LOGIN.to_owned());
        assert!(make(env).is_err(), "{id}");
        // With no sign-in, the id is fine.
        assert!(make(EnvironmentConfig::new(id, "sk_test_staging_0123456789")).is_ok());
    }
}

// ------------------------------------------------------------ refresh tokens

const DAY_MS: u64 = 24 * HOUR_MS;

/// A client document that lists the refresh token grant.
fn refresh_doc() -> Value {
    let mut doc = client_doc();
    doc["grant_types"] = json!(["authorization_code", "refresh_token"]);
    doc
}

fn mcp_approval(refresh_for_ms: Option<u64>) -> Value {
    let mut v = json!({"scopes": ["environment:mcp"], "expires_in_ms": HOUR_MS});
    if let Some(ms) = refresh_for_ms {
        v["refresh_for_ms"] = json!(ms);
    }
    v
}

/// Signs in to `/mcp` and returns the token reply.
async fn sign_in(h: &Harness, extra: &[(&str, &str)], approval: &Value) -> Value {
    let r = get(h, &authorize_uri(&mcp_resource(), extra), None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let id = query_of(r.location())["request_id"].clone();
    let code = code_for(h, &id, approval).await;
    let resource = mcp_resource();
    let r = token(h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.body
}

async fn refresh(h: &Harness, refresh_token: &str, client_id: &str) -> Reply {
    token(
        h,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
    )
    .await
}

fn s(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn the_server_metadata_lists_refresh_and_revocation() {
    let h = ready().await;
    let r = get(
        &h,
        "/.well-known/oauth-authorization-server/oauth2/dev",
        None,
    )
    .await;
    assert_eq!(
        r.body["grant_types_supported"],
        json!([
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:token-exchange"
        ])
    );
    assert_eq!(r.body["revocation_endpoint"], format!("{ISSUER}/revoke"));
    assert_eq!(
        r.body["revocation_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    assert_eq!(r.body["scopes_supported"], json!(["offline_access"]));
    // The resource does not ask for `offline_access` (SEP-2207).
    let r = get(&h, "/.well-known/oauth-protected-resource/mcp", None).await;
    assert!(r.body.get("scopes_supported").is_none());
}

#[tokio::test]
async fn a_refresh_rotates_both_tokens() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let id = authorize(&h, &mcp_resource()).await;
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(SECRET)).await;
    assert_eq!(r.body["refresh"], true);
    let code = code_for(&h, &id, &mcp_approval(Some(DAY_MS))).await;
    let resource = mcp_resource();
    let first = token(&h, &exchange(&code, &resource)).await.body;
    let access1 = s(&first, "access_token");
    let refresh1 = s(&first, "refresh_token");
    assert!(refresh1.starts_with("smr_"), "{first}");
    assert_eq!(first["expires_in"], 3600);

    h.clock.advance(chrono::Duration::minutes(30));
    let r = refresh(&h, &refresh1, CLIENT).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.body["token_type"], "Bearer");
    assert_eq!(r.body["expires_in"], 3600);
    assert_eq!(r.body["scope"], "environment:mcp");
    let access2 = s(&r.body, "access_token");
    let refresh2 = s(&r.body, "refresh_token");
    assert!(access2.starts_with("smk_"));
    assert_ne!(access2, access1);
    assert_ne!(refresh2, refresh1);

    // The old access token is gone, the new one works.
    assert_eq!(
        tools_list(&h, "/mcp", &access1).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        tools_list(&h, "/mcp", &access2).await.status,
        StatusCode::OK
    );
    // Only one key of the sign-in is left.
    let keys = h.san.list_api_keys("dev").await.unwrap();
    assert_eq!(
        keys.iter()
            .filter(|k| k.display_name.starts_with("MCP sign-in"))
            .count(),
        1
    );

    let r = refresh(&h, &refresh2, CLIENT).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let access3 = s(&r.body, "access_token");
    let refresh3 = s(&r.body, "refresh_token");

    // A second use of an old refresh token revokes the sign-in.
    let r = refresh(&h, &refresh1, CLIENT).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
    assert_eq!(
        tools_list(&h, "/mcp", &access3).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = refresh(&h, &refresh3, CLIENT).await;
    assert_eq!(r.body["error"], "invalid_grant");
}

#[tokio::test]
async fn an_access_token_never_outlives_the_sign_in() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let body = sign_in(&h, &[], &mcp_approval(Some(90 * 60 * 1000))).await;
    h.clock.advance(chrono::Duration::minutes(50));
    let r = refresh(&h, &s(&body, "refresh_token"), CLIENT).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["expires_in"], 40 * 60);
    let access = s(&r.body, "access_token");
    let next = s(&r.body, "refresh_token");
    h.clock.advance(chrono::Duration::minutes(40));
    assert_eq!(
        tools_list(&h, "/mcp", &access).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = refresh(&h, &next, CLIENT).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
}

#[tokio::test]
async fn a_refresh_token_needs_the_app_and_the_client() {
    // The app gives no refresh life.
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let body = sign_in(&h, &[], &mcp_approval(None)).await;
    assert!(body.get("refresh_token").is_none(), "{body}");

    // The client lists no refresh grant and does not ask for one.
    let h = ready().await;
    serve_client(&h, &client_doc());
    let id = authorize(&h, &mcp_resource()).await;
    let r = get(&h, &format!("/oauth2/requests/{id}"), Some(SECRET)).await;
    assert_eq!(r.body["refresh"], false);
    let body = sign_in(&h, &[], &mcp_approval(Some(DAY_MS))).await;
    assert!(body.get("refresh_token").is_none(), "{body}");

    // `offline_access` asks for one.
    let body = sign_in(
        &h,
        &[("scope", "mcp offline_access")],
        &mcp_approval(Some(DAY_MS)),
    )
    .await;
    assert!(s(&body, "refresh_token").starts_with("smr_"), "{body}");

    // A bad refresh life is refused.
    serve_client(&h, &refresh_doc());
    let id = authorize(&h, &mcp_resource()).await;
    for ms in [json!(0), json!(400 * DAY_MS), json!("x")] {
        let mut a = mcp_approval(None);
        a["refresh_for_ms"] = ms.clone();
        let r = approve(&h, &id, &a).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{ms}");
    }
}

#[tokio::test]
async fn a_refresh_from_another_client_revokes_the_sign_in() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let body = sign_in(&h, &[], &mcp_approval(Some(DAY_MS))).await;
    let access = s(&body, "access_token");
    let r = refresh(
        &h,
        &s(&body, "refresh_token"),
        "https://client.example/other.json",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
    assert_eq!(
        tools_list(&h, "/mcp", &access).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Missing parameters do not touch the token.
    let body = sign_in(&h, &[], &mcp_approval(Some(DAY_MS))).await;
    let rt = s(&body, "refresh_token");
    for pairs in [
        vec![("grant_type", "refresh_token"), ("client_id", CLIENT)],
        vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", rt.as_str()),
        ],
    ] {
        let r = token(&h, &pairs).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.body["error"], "invalid_request");
    }
    assert_eq!(refresh(&h, &rt, CLIENT).await.status, StatusCode::OK);
    // A refresh token of another environment is unknown here.
    let r = send(
        &h,
        "POST",
        "/oauth2/dev/token",
        None,
        "application/x-www-form-urlencoded",
        &form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "smr_unknown"),
            ("client_id", CLIENT),
        ]),
    )
    .await;
    assert_eq!(r.body["error"], "invalid_grant");
}

#[tokio::test]
async fn a_grant_sign_in_refreshes_to_a_new_grant() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let id = authorize(&h, &grant_resource()).await;
    let code = code_for(
        &h,
        &id,
        &json!({
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": HOUR_MS,
            "refresh_for_ms": DAY_MS,
        }),
    )
    .await;
    let resource = grant_resource();
    let body = token(&h, &exchange(&code, &resource)).await.body;
    let old = s(&body, "access_token");
    let r = refresh(&h, &s(&body, "refresh_token"), CLIENT).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.get("scope").is_none());
    let new = s(&r.body, "access_token");
    assert!(new.starts_with("smg_"));
    // The old grant is revoked, so the proxy refuses it.
    let r = get(&h, "/grant", Some(&old)).await;
    assert!(r.body["data"]["revoked_at"].is_string(), "{}", r.body);
    let r = get(&h, "/grant", Some(&new)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["data"]["end_user_id"], end_user().id);
    assert!(r.body["data"]["revoked_at"].is_null());
}

/// A revoked current grant ends its sign-in. Before ADR 0044 the owner
/// revoked the grant of a sign-in, and the client refreshed to a new one.
/// A security event revokes grants the same way, so it must end the
/// sign-in too.
#[tokio::test]
async fn a_revoked_grant_ends_its_sign_in() {
    for by_holder in [false, true] {
        let h = ready().await;
        serve_client(&h, &refresh_doc());
        let id = authorize(&h, &grant_resource()).await;
        let code = code_for(
            &h,
            &id,
            &json!({
                "end_user_id": end_user().id,
                "integrations": [{"key": "crm", "write": false}],
                "expires_in_ms": HOUR_MS,
                "refresh_for_ms": DAY_MS,
            }),
        )
        .await;
        let resource = grant_resource();
        let body = token(&h, &exchange(&code, &resource)).await.body;
        let access = s(&body, "access_token");
        let r = get(&h, "/grant", Some(&access)).await;
        let grant_id = s(&r.body["data"], "id");
        if by_holder {
            let r = send(
                &h,
                "POST",
                "/grant/release",
                Some(&access),
                "application/json",
                "",
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        } else {
            let r = send(
                &h,
                "DELETE",
                &format!("/grants/{grant_id}"),
                Some(SECRET),
                "",
                "",
            )
            .await;
            assert!(r.status.is_success(), "{} {}", r.status, r.body);
        }
        let r = refresh(&h, &s(&body, "refresh_token"), CLIENT).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(r.body["error"], "invalid_grant");
        assert_eq!(
            r.body["error_description"],
            "the grant of the sign-in is revoked"
        );
        // The sign-in is revoked: its next refresh token fails too, and no
        // new grant exists.
        let r = refresh(&h, &s(&body, "refresh_token"), CLIENT).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        let grants = h.san.list_grants("dev").await.unwrap();
        assert_eq!(grants.len(), 1, "no grant after the revocation");
    }
}

/// Warden: an agent with a grant sign-in that allows 2 calls must not get
/// more calls with a refresh. Before the fix, each refresh made a new root
/// grant with the full `max_uses` of the approval, so the agent got 2 more
/// calls each time it refreshed, until the end of the sign-in.
#[tokio::test]
async fn a_refresh_does_not_reset_the_call_limit_of_a_grant_sign_in() {
    const NOTES: &str = "https://api.crm.example.com/v3/notes";
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    serve_client(&h, &refresh_doc());
    let id = authorize(&h, &grant_resource()).await;
    let code = code_for(
        &h,
        &id,
        &json!({
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": HOUR_MS,
            "refresh_for_ms": DAY_MS,
            "max_uses": 2,
        }),
    )
    .await;
    let resource = grant_resource();
    let body = token(&h, &exchange(&code, &resource)).await.body;
    let mut access = s(&body, "access_token");
    let mut refresh_token = s(&body, "refresh_token");
    let mut allowed = 0;
    // Three rounds: one call, then a refresh. The approval allows 2 calls.
    for _ in 0..3 {
        let r = get(&h, "/grant/proxy/crm/v3/notes", Some(&access)).await;
        if r.status == StatusCode::OK {
            allowed += 1;
        } else {
            assert_eq!(r.body["error"]["code"], "grant_exhausted", "{}", r.body);
        }
        let r = refresh(&h, &refresh_token, CLIENT).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        access = s(&r.body, "access_token");
        refresh_token = s(&r.body, "refresh_token");
    }
    assert_eq!(allowed, 2, "a refresh gave the agent more calls");
    assert_eq!(h.http.requests_to(NOTES).len(), 2);
    // The last access token shows no call left.
    let r = get(&h, "/grant", Some(&access)).await;
    assert_eq!(r.body["data"]["max_uses"], 0, "{}", r.body);
}

#[tokio::test]
async fn the_client_can_revoke_its_sign_in() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let body = sign_in(&h, &[], &mcp_approval(Some(DAY_MS))).await;
    let revoke = |pairs: Vec<(&'static str, String)>| {
        let h = &h;
        async move {
            let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            send(
                h,
                "POST",
                "/oauth2/dev/revoke",
                None,
                "application/x-www-form-urlencoded",
                &form(&pairs),
            )
            .await
        }
    };
    // An unknown token gets 200 too (RFC 7009).
    let r = revoke(vec![("token", "smr_unknown".to_owned())]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = revoke(vec![]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_request");

    let r = revoke(vec![
        ("token", s(&body, "refresh_token")),
        ("token_type_hint", "refresh_token".to_owned()),
        ("client_id", CLIENT.to_owned()),
    ])
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        tools_list(&h, "/mcp", &s(&body, "access_token"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let r = refresh(&h, &s(&body, "refresh_token"), CLIENT).await;
    assert_eq!(r.body["error"], "invalid_grant");
    // `prod` has no sign-in.
    let r = send(
        &h,
        "POST",
        "/oauth2/prod/revoke",
        None,
        "application/x-www-form-urlencoded",
        "token=x",
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

// ------------------------------------------- what a sign-in token can make

/// Signs in to `/mcp` with `scopes` for one hour, with no refresh. Returns
/// the access token: an API key that expires in one hour.
async fn hour_token(h: &Harness, scopes: &[&str]) -> String {
    let body = sign_in(h, &[], &json!({"scopes": scopes, "expires_in_ms": HOUR_MS})).await;
    assert_eq!(body["expires_in"], 3600, "{body}");
    s(&body, "access_token")
}

/// Approves the request `id` as `auth`. Returns the code.
async fn code_as(h: &Harness, id: &str, auth: &str, body: &Value) -> String {
    let r = post_json(h, &format!("/oauth2/requests/{id}/approve"), auth, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    query_of(r.body["redirect_to"].as_str().unwrap())["code"].clone()
}

/// Returns `true` when the grant of `token` has expired: `GET /grant`
/// shows the grant, and the proxy refuses it after `expires_at`.
async fn grant_ended(h: &Harness, token: &str) -> bool {
    let r = get(h, "/grant", Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let end = chrono::DateTime::parse_from_rfc3339(r.body["data"]["expires_at"].as_str().unwrap())
        .unwrap();
    end <= now(h)
}

/// Moves the clock past the end of the one-hour token.
fn after_the_hour(h: &Harness) {
    h.clock.advance(chrono::Duration::minutes(61));
}

#[tokio::test]
async fn a_sign_in_token_cannot_make_an_api_key_that_outlives_it() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let access = hour_token(&h, &["environment:*"]).await;
    let r = post_json(
        &h,
        "/environments/dev/api-keys",
        &access,
        &json!({"display_name": "child"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let child = r.body["data"]["secret"].as_str().unwrap().to_owned();
    let r = get(&h, "/environments/dev/api-keys", Some(&child)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    after_the_hour(&h);
    assert_eq!(
        get(&h, "/environments/dev/api-keys", Some(&access))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let r = get(&h, "/environments/dev/api-keys", Some(&child)).await;
    assert_eq!(
        r.status,
        StatusCode::UNAUTHORIZED,
        "a key made by a one-hour token works after that hour"
    );
}

#[tokio::test]
async fn a_sign_in_token_cannot_make_a_grant_that_outlives_it() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let access = hour_token(&h, &["environment:mcp", "environment:grants:create"]).await;
    let r = post_json(
        &h,
        "/grants",
        &access,
        &json!({
            "display_name": "child",
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 30 * DAY_MS,
        }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let grant = r.body["data"]["token"].as_str().unwrap().to_owned();
    assert_eq!(get(&h, "/grant", Some(&grant)).await.status, StatusCode::OK);

    after_the_hour(&h);
    assert!(
        grant_ended(&h, &grant).await,
        "a grant made by a one-hour token works after that hour"
    );
}

#[tokio::test]
async fn a_sign_in_token_cannot_approve_a_sign_in_that_outlives_it() {
    let h = ready().await;
    serve_client(&h, &refresh_doc());
    let access = hour_token(
        &h,
        &[
            "environment:mcp",
            "environment:mcp_sign_ins:read",
            "environment:mcp_sign_ins:write",
            "environment:grants:create",
        ],
    )
    .await;

    // The token approves a new `/mcp` sign-in for one day, with a refresh
    // life of 30 days.
    let id = authorize(&h, &mcp_resource()).await;
    let code = code_as(
        &h,
        &id,
        &access,
        &json!({
            "scopes": ["environment:mcp"],
            "expires_in_ms": DAY_MS,
            "refresh_for_ms": 30 * DAY_MS,
        }),
    )
    .await;
    let resource = mcp_resource();
    let r = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let next = s(&r.body, "access_token");
    let next_refresh = s(&r.body, "refresh_token");

    // And a grant sign-in for 30 days.
    let id = authorize(&h, &grant_resource()).await;
    let code = code_as(
        &h,
        &id,
        &access,
        &json!({
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 30 * DAY_MS,
        }),
    )
    .await;
    let resource = grant_resource();
    let r = token(&h, &exchange(&code, &resource)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let grant = s(&r.body, "access_token");

    after_the_hour(&h);
    assert_eq!(
        tools_list(&h, "/mcp", &next).await.status,
        StatusCode::UNAUTHORIZED,
        "an access token approved by a one-hour token works after that hour"
    );
    let r = refresh(&h, &next_refresh, CLIENT).await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "a refresh token approved by a one-hour token works after that hour"
    );
    assert!(
        grant_ended(&h, &grant).await,
        "a grant approved by a one-hour token works after that hour"
    );
}

#[tokio::test]
async fn a_key_with_no_expiry_still_makes_long_lived_access() {
    let h = ready().await;
    serve_client(&h, &client_doc());
    let r = post_json(
        &h,
        "/grants",
        SECRET,
        &json!({
            "display_name": "backend grant",
            "end_user_id": end_user().id,
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 30 * DAY_MS,
        }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let grant = r.body["data"]["token"].as_str().unwrap().to_owned();
    let r = post_json(
        &h,
        "/environments/dev/api-keys",
        SECRET,
        &json!({"display_name": "backend key"}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["data"]["expires_at"].is_null(), "{}", r.body);
    let key = r.body["data"]["secret"].as_str().unwrap().to_owned();

    h.clock.advance(chrono::Duration::days(29));
    assert_eq!(get(&h, "/grant", Some(&grant)).await.status, StatusCode::OK);
    assert_eq!(
        get(&h, "/environments/dev/api-keys", Some(&key))
            .await
            .status,
        StatusCode::OK
    );
}
