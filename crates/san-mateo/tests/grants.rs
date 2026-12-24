//! Grants over HTTP: create, narrow, revoke, the grant proxy and the call
//! log.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

struct Reply {
    status: StatusCode,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }
    fn code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Reply {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Reply { status, body }
}

fn bearer(token: &str) -> (&'static str, String) {
    ("authorization", format!("Bearer {token}"))
}

/// Creates a grant over HTTP and returns `(id, token)`.
async fn new_grant(h: &Harness, body: Value) -> (String, String) {
    let r = call(h, "POST", "/grants", &[AUTH], Some(body)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let d = &r.json()["data"];
    assert!(d["token"].as_str().unwrap().starts_with("smg_"));
    (
        d["id"].as_str().unwrap().to_owned(),
        d["token"].as_str().unwrap().to_owned(),
    )
}

fn crm_grant(end_user: &str, write: bool) -> Value {
    json!({
        "display_name": "agent-1",
        "end_user_id": end_user,
        "integrations": [{"key": "crm", "write": write}],
        "expires_in_ms": DAY_MS,
    })
}

async fn proxy(h: &Harness, method: &str, token: &str, extra: &[(&str, &str)]) -> Reply {
    let auth = bearer(token);
    let mut headers = vec![(auth.0, auth.1.as_str())];
    headers.extend_from_slice(extra);
    call(
        h,
        method,
        "/grant/proxy/crm/v3/notes?limit=5",
        &headers,
        None,
    )
    .await
}

async fn calls(h: &Harness, id: &str) -> Vec<Value> {
    let r = call(h, "GET", &format!("/grants/{id}/calls"), &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::OK);
    r.json()["data"].as_array().unwrap().clone()
}

#[tokio::test]
async fn a_read_grant_reads_the_newest_connection_and_never_writes() {
    let h = ready().await;
    connect_crm(&h, "at-old", None, None).await;
    h.clock.advance(chrono::Duration::seconds(1));
    connect_crm(&h, "at-new", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (id, token) = new_grant(&h, crm_grant("user-1", false)).await;

    let r = proxy(
        &h,
        "GET",
        &token,
        &[("base-url-override", "https://evil.example.com")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let sent = h.http.requests_to(NOTES);
    assert_eq!(sent.len(), 1, "the override is dropped");
    assert_eq!(sent[0].url, format!("{NOTES}?limit=5"));
    assert_eq!(sent[0].header_value("authorization"), Some("Bearer at-new"));

    let r = proxy(&h, "POST", &token, &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.code(), "grant_read_only");
    assert_eq!(h.http.requests_to(NOTES).len(), 1, "no write went out");

    let log = calls(&h, &id).await;
    assert_eq!(log.len(), 2);
    assert_eq!(log[0]["method"], "POST");
    assert_eq!(log[0]["verdict"], "read_only");
    assert_eq!(log[0]["status"], Value::Null);
    assert_eq!(log[1]["verdict"], "allow");
    assert_eq!(log[1]["status"], 200);
    assert_eq!(log[1]["path"], "/v3/notes", "no query string in the log");

    let r = call(&h, "GET", &format!("/grants/{id}"), &[AUTH], None).await;
    assert_eq!(r.json()["data"]["uses"], 1, "a refused call is not charged");
    assert!(r.json()["data"].get("token").is_none());
}

#[tokio::test]
async fn another_end_user_and_another_integration_look_the_same() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token) = new_grant(&h, crm_grant("user-2", true)).await;
    let other = proxy(&h, "GET", &token, &[]).await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);

    let (_, crm_only) = new_grant(&h, crm_grant("user-1", true)).await;
    let auth = bearer(&crm_only);
    let missing = call(
        &h,
        "GET",
        "/grant/proxy/hubspot/v3/notes",
        &[(auth.0, auth.1.as_str())],
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(other.json(), missing.json(), "a caller learns nothing");
    assert!(h.http.requests_to(NOTES).is_empty());
    assert_eq!(calls(&h, &id).await[0]["verdict"], "other_end_user");
}

#[tokio::test]
async fn a_narrowed_grant_stays_inside_its_parent() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({})));
    let (parent_id, parent) = new_grant(&h, crm_grant("user-1", false)).await;
    let auth = bearer(&parent);

    // The child asks for write access and more integrations. It gets
    // neither, and it gets one call.
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &[(auth.0, auth.1.as_str())],
        Some(json!({
            "display_name": "sub-agent",
            "integrations": [{"key": "crm", "write": true}, {"key": "hubspot", "write": true}],
            "expires_in_ms": 30 * DAY_MS,
            "max_uses": 1,
        })),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let child = r.json()["data"].clone();
    assert_eq!(child["parent_id"], parent_id);
    assert_eq!(child["end_user_id"], "user-1");
    assert_eq!(
        child["integrations"],
        json!([{"key": "crm", "write": false}])
    );
    let parent_row = call(&h, "GET", &format!("/grants/{parent_id}"), &[AUTH], None).await;
    assert_eq!(child["expires_at"], parent_row.json()["data"]["expires_at"]);
    let child_token = child["token"].as_str().unwrap();

    assert_eq!(
        proxy(&h, "POST", child_token, &[]).await.code(),
        "grant_read_only"
    );
    assert_eq!(
        proxy(&h, "GET", child_token, &[]).await.status,
        StatusCode::OK
    );
    let r = proxy(&h, "GET", child_token, &[]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.code(), "grant_exhausted");
    let parent_row = call(&h, "GET", &format!("/grants/{parent_id}"), &[AUTH], None).await;
    assert_eq!(
        parent_row.json()["data"]["uses"],
        1,
        "a child call charges its parent"
    );

    // A revoked parent stops each child.
    let (_, second) = {
        let r = call(
            &h,
            "POST",
            "/grants/narrow",
            &[(auth.0, auth.1.as_str())],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = r.json()["data"].clone();
        (d["id"].clone(), d["token"].as_str().unwrap().to_owned())
    };
    assert_eq!(proxy(&h, "GET", &second, &[]).await.status, StatusCode::OK);
    let r = call(&h, "DELETE", &format!("/grants/{parent_id}"), &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = proxy(&h, "GET", &second, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "grant_revoked");
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &[(auth.0, auth.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r.code(), "grant_revoked", "a revoked grant cannot narrow");
}

#[tokio::test]
async fn a_grant_expires() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (_, token) = new_grant(&h, crm_grant("user-1", false)).await;
    assert_eq!(proxy(&h, "GET", &token, &[]).await.status, StatusCode::OK);
    h.clock.advance(chrono::Duration::days(1));
    let r = proxy(&h, "GET", &token, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "grant_expired");
}

#[tokio::test]
async fn tokens_and_keys_do_not_cross() {
    let h = ready().await;
    let (_, token) = new_grant(&h, crm_grant("user-1", true)).await;

    // No token, a secret key, and a made-up token are refused.
    let r = call(&h, "GET", "/grant/proxy/crm/v3/notes", &[], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        proxy(&h, "GET", "sk_test_dev_0123456789", &[]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        proxy(&h, "GET", "smg_made_up", &[]).await.status,
        StatusCode::UNAUTHORIZED
    );

    // A grant token is not a secret key.
    let auth = bearer(&token);
    for (m, p) in [
        ("GET", "/grants"),
        ("GET", "/connections"),
        ("GET", "/proxy/x"),
    ] {
        let r = call(&h, m, p, &[(auth.0, auth.1.as_str())], None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p}");
    }

    // The list never shows a token.
    let r = call(&h, "GET", "/grants", &[AUTH], None).await;
    let list = r.json()["data"].as_array().unwrap().clone();
    assert_eq!(list.len(), 1);
    assert!(list[0].get("token").is_none());
}

#[tokio::test]
async fn bad_grant_requests() {
    let h = ready().await;
    for (body, why) in [
        (
            json!({"display_name": "a", "end_user_id": "u", "integrations": [], "expires_in_ms": DAY_MS}),
            "no integration",
        ),
        (
            json!({"display_name": "a", "end_user_id": "", "integrations": [{"key": "crm", "write": false}], "expires_in_ms": DAY_MS}),
            "no end user",
        ),
        (
            json!({"display_name": "a", "end_user_id": "u", "integrations": [{"key": "crm", "write": false}], "expires_in_ms": 0}),
            "no life",
        ),
        (
            json!({"display_name": "a", "end_user_id": "u", "integrations": [{"key": "crm", "write": false}], "expires_in_ms": 400 * DAY_MS}),
            "too long",
        ),
        (
            json!({"display_name": "a", "end_user_id": "u", "integrations": [{"key": "crm", "write": false}], "expires_in_ms": DAY_MS, "scopes": []}),
            "unknown field",
        ),
    ] {
        let r = call(&h, "POST", "/grants", &[AUTH], Some(body)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{why}: {}", r.json());
    }
    let r = call(
        &h,
        "POST",
        "/grants",
        &[AUTH],
        Some(json!({"display_name": "a", "end_user_id": "u", "integrations": [{"key": "nope", "write": false}], "expires_in_ms": DAY_MS})),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    for p in [
        "/grants/not-a-uuid",
        "/grants/00000000-0000-0000-0000-000000000000",
    ] {
        assert_eq!(
            call(&h, "GET", p, &[AUTH], None).await.code(),
            "unknown_grant"
        );
        assert_eq!(
            call(&h, "DELETE", p, &[AUTH], None).await.code(),
            "unknown_grant"
        );
    }
}

#[tokio::test]
async fn grant_scopes_open_only_their_routes() {
    let h = ready().await;
    let r = call(
        &h,
        "POST",
        "/environments/dev/api-keys",
        &[AUTH],
        Some(json!({"display_name": "reader", "scopes": ["environment:grants:list", "environment:grants:read"]})),
    )
    .await;
    let secret = r.json()["data"]["secret"].as_str().unwrap().to_owned();
    let key = bearer(&secret);
    let key = (key.0, key.1.as_str());
    assert_eq!(
        call(&h, "GET", "/grants", &[key], None).await.status,
        StatusCode::OK
    );
    let r = call(
        &h,
        "POST",
        "/grants",
        &[key],
        Some(crm_grant("user-1", false)),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let (id, _) = new_grant(&h, crm_grant("user-1", false)).await;
    let r = call(&h, "DELETE", &format!("/grants/{id}"), &[key], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&h, "GET", &format!("/grants/{id}/calls"), &[key], None).await;
    assert_eq!(r.status, StatusCode::OK);
}

async fn fit(h: &Harness, id: &str) -> Value {
    let r = call(h, "GET", &format!("/grants/{id}/fit"), &[AUTH], None).await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    r.json()["data"].clone()
}

#[tokio::test]
async fn fit_drops_what_the_agent_never_used_and_keeps_each_past_call() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (id, token) = new_grant(
        &h,
        json!({
            "display_name": "agent-1",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": true}, {"key": "zen", "write": false}],
            "expires_in_ms": DAY_MS,
        }),
    )
    .await;
    assert_eq!(proxy(&h, "GET", &token, &[]).await.status, StatusCode::OK);
    assert_eq!(proxy(&h, "GET", &token, &[]).await.status, StatusCode::OK);
    let auth = bearer(&token);
    let r = call(
        &h,
        "GET",
        "/grant/proxy/hubspot/v3/notes",
        &[(auth.0, auth.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let f = fit(&h, &id).await;
    assert_eq!(f["grant_id"], id);
    assert_eq!(f["change"], "narrow");
    assert_eq!(f["grants"], 1);
    assert_eq!(f["calls_read"], 3);
    assert_eq!(f["complete"], true);
    assert!(f["since"].is_string());
    assert_eq!(
        f["integrations"],
        json!([
            {"key": "crm", "write": true, "calls": 2, "writes": 0, "fit": "read",
             "methods": null, "fit_methods": null, "tools": null, "fit_tools": null},
            {"key": "zen", "write": false, "calls": 0, "writes": 0, "fit": "drop",
             "methods": null, "fit_methods": null, "tools": null, "fit_tools": null},
        ])
    );
    assert_eq!(
        f["narrow"],
        json!({"integrations": [{"key": "crm", "write": false}]})
    );
    // With no connection, the verdict is `other_end_user`.
    assert_eq!(f["refused"], json!({"other_end_user": 1}));
    assert_eq!(f["not_granted"], json!(["hubspot"]));

    // The suggestion is a body for `POST /grants/narrow`. The child keeps
    // each past call and refuses a write.
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &[(auth.0, auth.1.as_str())],
        Some(f["narrow"].clone()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let child = r.json()["data"]["token"].as_str().unwrap().to_owned();
    assert_eq!(proxy(&h, "GET", &child, &[]).await.status, StatusCode::OK);
    assert_eq!(
        proxy(&h, "POST", &child, &[]).await.code(),
        "grant_read_only"
    );
    // The fit of the parent now counts the call of the child, and the
    // refusal of the child.
    let f = fit(&h, &id).await;
    assert_eq!(f["grants"], 2);
    assert_eq!(f["integrations"][0]["calls"], 3);
    assert_eq!(f["refused"], json!({"other_end_user": 1, "read_only": 1}));
}

#[tokio::test]
async fn fit_keeps_write_after_a_write_by_a_child() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({})));
    let (id, token) = new_grant(&h, crm_grant("user-1", true)).await;
    let auth = bearer(&token);
    let r = call(
        &h,
        "POST",
        "/grants/narrow",
        &[(auth.0, auth.1.as_str())],
        None,
    )
    .await;
    let child = r.json()["data"]["token"].as_str().unwrap().to_owned();
    assert_eq!(
        proxy(&h, "POST", &child, &[]).await.status,
        StatusCode::CREATED
    );

    let f = fit(&h, &id).await;
    assert_eq!(f["change"], "none");
    assert_eq!(
        f["integrations"],
        json!([{"key": "crm", "write": true, "calls": 1, "writes": 1, "fit": "write",
                "methods": null, "fit_methods": null, "tools": null, "fit_tools": null}])
    );
    assert_eq!(
        f["narrow"],
        json!({"integrations": [{"key": "crm", "write": true}]})
    );
    assert_eq!(f["refused"], json!({}));
    assert_eq!(f["not_granted"], json!([]));
}

#[tokio::test]
async fn fit_of_an_unused_grant_and_bad_requests() {
    let h = ready().await;
    let (id, _) = new_grant(&h, crm_grant("user-1", false)).await;
    let f = fit(&h, &id).await;
    assert_eq!(f["change"], "unused");
    assert_eq!(f["calls_read"], 0);
    assert_eq!(f["since"], Value::Null);
    assert_eq!(f["narrow"], json!({"integrations": []}));
    assert_eq!(f["integrations"][0]["fit"], "drop");

    let r = call(
        &h,
        "GET",
        &format!("/grants/{}/fit", uuid::Uuid::nil()),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = call(&h, "GET", "/grants/not-a-uuid/fit", &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = call(
        &h,
        "POST",
        "/environments/dev/api-keys",
        &[AUTH],
        Some(json!({"display_name": "lister", "scopes": ["environment:grants:list"]})),
    )
    .await;
    let secret = r.json()["data"]["secret"].as_str().unwrap().to_owned();
    let key = bearer(&secret);
    let r = call(
        &h,
        "GET",
        &format!("/grants/{id}/fit"),
        &[(key.0, key.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn fit_is_not_complete_only_past_the_read_limit() {
    use san_mateo::store::{GrantCallRow, Store as _};
    let h = ready().await;
    let (id, _) = new_grant(&h, crm_grant("user-1", false)).await;
    let grant = uuid::Uuid::parse_str(&id).unwrap();
    let start = now(&h);
    let row = |n: u32| GrantCallRow {
        id: uuid::Uuid::from_u128(u128::from(n) + 1),
        environment: "dev".to_owned(),
        grant_id: grant,
        integration: "crm".to_owned(),
        connection_id: None,
        method: "GET".to_owned(),
        path: "/v3/notes".to_owned(),
        status: Some(200),
        verdict: 0,
        at: start + chrono::Duration::milliseconds(i64::from(n)),
        goal: None,
        intent: None,
    };
    let max = san_mateo::service::MAX_GRANT_CALLS;
    for n in 0..max {
        h.store.insert_grant_call(row(n)).await.unwrap();
    }
    let f = fit(&h, &id).await;
    assert_eq!(f["complete"], true, "the fit read each entry");
    assert_eq!(f["calls_read"], 1000);
    assert_eq!(f["integrations"][0]["calls"], 1000);
    h.store.insert_grant_call(row(max)).await.unwrap();
    let f = fit(&h, &id).await;
    assert_eq!(
        f["complete"], false,
        "the fit did not read the oldest entry"
    );
    assert_eq!(f["calls_read"], 1000);
    assert_eq!(
        san_mateo::clock::parse_instant(&f["since"]),
        Some(start + chrono::Duration::milliseconds(1)),
        "the oldest entry that the fit read"
    );
    assert_eq!(f["integrations"][0]["calls"], 1000);
    assert_eq!(f["change"], "none");
}

async fn tree(h: &Harness, id: &str) -> Value {
    let r = call(h, "GET", &format!("/grants/{id}/tree"), &[AUTH], None).await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    r.json()["data"].clone()
}

/// Narrows the grant of `token` and returns `(id, token)` of the child.
async fn narrow(h: &Harness, token: &str, body: Value) -> (String, String) {
    let auth = bearer(token);
    let r = call(
        h,
        "POST",
        "/grants/narrow",
        &[(auth.0, auth.1.as_str())],
        Some(body),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let d = &r.json()["data"];
    (
        d["id"].as_str().unwrap().to_owned(),
        d["token"].as_str().unwrap().to_owned(),
    )
}

/// The node of `id` in a tree reply.
fn node<'a>(t: &'a Value, id: &str) -> &'a Value {
    t["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|nd| nd["id"] == id)
        .unwrap_or_else(|| panic!("no node {id} in {t}"))
}

/// The property names of a schema of the API reference, `allOf` and
/// `$ref` included.
fn documented(spec: &Value, schema: &Value) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Some(r) = schema["$ref"].as_str() {
        names.extend(documented(
            spec,
            spec.pointer(r.trim_start_matches('#')).unwrap(),
        ));
    }
    for part in schema["allOf"].as_array().into_iter().flatten() {
        names.extend(documented(spec, part));
    }
    names.extend(
        schema["properties"]
            .as_object()
            .into_iter()
            .flat_map(|p| p.keys().cloned()),
    );
    names
}

#[tokio::test]
async fn tree_holds_what_the_grant_read_holds_for_each_grant() {
    let h = ready().await;
    let (root, root_token) = new_grant(&h, crm_grant("user-1", false)).await;
    let (strict, _) = narrow(
        &h,
        &root_token,
        json!({"display_name": "strict", "require_purpose": true}),
    )
    .await;
    let (gone, _) = narrow(&h, &root_token, json!({"display_name": "gone"})).await;
    let r = call(&h, "DELETE", &format!("/grants/{gone}"), &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());

    let t = tree(&h, &root).await;
    for id in [&root, &strict, &gone] {
        let r = call(&h, "GET", &format!("/grants/{id}"), &[AUTH], None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let grant = r.json()["data"].clone();
        let nd = node(&t, id);
        for (key, value) in grant.as_object().unwrap() {
            assert_eq!(nd.get(key), Some(value), "{key} of {id}");
        }
    }
    assert_eq!(node(&t, &root)["end_user_id"], "user-1");
    assert_eq!(node(&t, &root)["require_purpose"], false);
    assert_eq!(node(&t, &root)["revoked_at"], Value::Null);
    assert_eq!(node(&t, &strict)["require_purpose"], true);
    assert!(node(&t, &gone)["revoked_at"].is_string());

    // The API reference lists each field of a node, and no other.
    let spec: Value = serde_norway::from_str(include_str!("../openapi.yaml")).unwrap();
    let schema = spec
        .pointer("/components/schemas/GrantTree/properties/data/properties/nodes/items")
        .unwrap();
    let sent: BTreeSet<String> = node(&t, &root)
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(documented(&spec, schema), sent);
}

#[tokio::test]
async fn tree_shows_each_delegation_and_the_budget_that_the_children_share() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let mut body = crm_grant("user-1", false);
    body["max_uses"] = json!(5);
    let (root, root_token) = new_grant(&h, body).await;
    let (ann, ann_token) =
        narrow(&h, &root_token, json!({"display_name": "a", "max_uses": 4})).await;
    let (bob, bob_token) =
        narrow(&h, &root_token, json!({"display_name": "b", "max_uses": 4})).await;
    let (gus, _) = narrow(&h, &ann_token, json!({"display_name": "g", "max_uses": 2})).await;
    for _ in 0..2 {
        assert_eq!(
            proxy(&h, "GET", &ann_token, &[]).await.status,
            StatusCode::OK
        );
    }

    let t = tree(&h, &root).await;
    assert_eq!(t["root_id"], root);
    assert_eq!(t["grants"], 4);
    assert_eq!(t["live"], 4);
    assert_eq!(t["oversubscribed"], 1);
    // Depth first, each level by creation time.
    let order: Vec<&str> = t["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|nd| nd["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        [root.as_str(), ann.as_str(), gus.as_str(), bob.as_str()]
    );
    let depths: Vec<u64> = t["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|nd| nd["depth"].as_u64().unwrap())
        .collect();
    assert_eq!(depths, [0, 1, 2, 1]);

    let r = node(&t, &root);
    assert_eq!(r["parent_id"], Value::Null);
    assert_eq!(r["display_name"], "agent-1");
    assert_eq!(r["integrations"], json!([{"key": "crm", "write": false}]));
    assert_eq!(r["uses"], 2);
    assert_eq!(r["max_uses"], 5);
    assert_eq!(r["calls_left"], 3);
    assert_eq!(r["standing"], "live");
    assert_eq!(r["effective_standing"], "live");
    assert_eq!(r["effective_calls_left"], 3);
    assert_eq!(r["children"], 2);
    // `ann` has 2 left and `bob` has 4 left: 6 promised, 3 there.
    assert_eq!(r["promised"], 6);
    assert_eq!(r["oversubscribed"], true);
    assert!(r["expires_at"].is_string());
    assert!(r["last_used_at"].is_string());

    let nd = node(&t, &ann);
    assert_eq!(nd["parent_id"], root);
    assert_eq!(nd["calls_left"], 2);
    assert_eq!(nd["effective_calls_left"], 2);
    assert_eq!(nd["promised"], 2);
    assert_eq!(nd["oversubscribed"], false);
    // `bob` says 4, but its parent has only 3 left.
    let nd = node(&t, &bob);
    assert_eq!(nd["calls_left"], 4);
    assert_eq!(nd["effective_calls_left"], 3);
    assert_eq!(nd["children"], 0);
    assert_eq!(nd["promised"], 0);
    assert_eq!(nd["last_used_at"], Value::Null);
    let nd = node(&t, &gus);
    assert_eq!(nd["depth"], 2);
    assert_eq!(nd["effective_calls_left"], 2);

    // The tree holds no token.
    let text = t.to_string();
    for tok in [&root_token, &ann_token, &bob_token] {
        assert!(!text.contains(tok.as_str()));
    }

    // `bob` uses the last 3 calls of the root. Each grant of the tree now
    // refuses each call, also `ann` and `gus`, which have calls left.
    for _ in 0..3 {
        assert_eq!(
            proxy(&h, "GET", &bob_token, &[]).await.status,
            StatusCode::OK
        );
    }
    let t = tree(&h, &root).await;
    assert_eq!(t["live"], 0);
    assert_eq!(t["oversubscribed"], 0);
    assert_eq!(node(&t, &root)["standing"], "exhausted");
    assert_eq!(node(&t, &root)["promised"], 0);
    let nd = node(&t, &ann);
    assert_eq!(nd["standing"], "live");
    assert_eq!(nd["calls_left"], 2);
    assert_eq!(nd["effective_standing"], "exhausted");
    assert_eq!(nd["effective_calls_left"], 0);
    assert_eq!(
        proxy(&h, "GET", &ann_token, &[]).await.code(),
        "grant_exhausted"
    );

    // The tree of ann child shows only its subtree, but its ancestors still
    // count.
    let t = tree(&h, &ann).await;
    assert_eq!(t["root_id"], ann);
    assert_eq!(t["grants"], 2);
    assert_eq!(node(&t, &ann)["depth"], 0);
    assert_eq!(node(&t, &ann)["effective_standing"], "exhausted");
    assert_eq!(node(&t, &gus)["effective_standing"], "exhausted");
}

#[tokio::test]
async fn tree_shows_a_revoked_branch_and_then_the_expiry() {
    let h = ready().await;
    let (root, root_token) = new_grant(&h, crm_grant("user-1", false)).await;
    let (ann, ann_token) = narrow(&h, &root_token, json!({"display_name": "a"})).await;
    let (gus, _) = narrow(&h, &ann_token, json!({"display_name": "g"})).await;
    let (bob, _) = narrow(&h, &root_token, json!({"display_name": "b"})).await;

    let t = tree(&h, &root).await;
    assert_eq!(t["live"], 4);
    let r = node(&t, &root);
    assert_eq!(r["max_uses"], Value::Null);
    assert_eq!(r["calls_left"], Value::Null);
    assert_eq!(r["effective_calls_left"], Value::Null);
    assert_eq!(r["promised"], 0);
    assert_eq!(r["oversubscribed"], false);

    let r = call(&h, "DELETE", &format!("/grants/{ann}"), &[AUTH], None).await;
    assert!(r.status.is_success(), "{}", r.status);
    let t = tree(&h, &root).await;
    assert_eq!(t["live"], 2);
    assert_eq!(node(&t, &ann)["standing"], "revoked");
    assert_eq!(node(&t, &gus)["effective_standing"], "revoked");
    assert_eq!(node(&t, &bob)["effective_standing"], "live");

    h.clock.advance(chrono::Duration::milliseconds(
        i64::try_from(DAY_MS).unwrap(),
    ));
    let t = tree(&h, &root).await;
    assert_eq!(t["live"], 0);
    assert_eq!(node(&t, &root)["standing"], "expired");
    // Revoked comes first, as in the grant proxy.
    assert_eq!(node(&t, &ann)["standing"], "revoked");
    assert_eq!(node(&t, &bob)["effective_standing"], "expired");
}

/// A grant with no limit has no limit after a call too. Its calls left
/// stay `null`, and its children cannot oversubscribe it.
#[tokio::test]
async fn tree_of_used_grants_with_no_limit_shows_no_limit() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (root, root_token) = new_grant(&h, crm_grant("user-1", false)).await;
    let (ann, ann_token) = narrow(&h, &root_token, json!({"display_name": "a"})).await;
    for token in [&root_token, &ann_token] {
        assert_eq!(proxy(&h, "GET", token, &[]).await.status, StatusCode::OK);
    }

    let t = tree(&h, &root).await;
    assert_eq!(t["live"], 2);
    assert_eq!(t["oversubscribed"], 0);
    for (id, uses) in [(&root, 2), (&ann, 1)] {
        let nd = node(&t, id);
        assert_eq!(nd["uses"], uses);
        assert_eq!(nd["max_uses"], Value::Null);
        assert_eq!(nd["calls_left"], Value::Null, "{nd}");
        assert_eq!(nd["effective_calls_left"], Value::Null, "{nd}");
        assert_eq!(nd["promised"], 0, "{nd}");
        assert_eq!(nd["oversubscribed"], false, "{nd}");
    }
}

#[tokio::test]
async fn tree_of_an_unknown_grant_and_the_scope() {
    let h = ready().await;
    let (id, _) = new_grant(&h, crm_grant("user-1", false)).await;
    let r = call(
        &h,
        "GET",
        &format!("/grants/{}/tree", uuid::Uuid::nil()),
        &[AUTH],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.code(), "unknown_grant");
    let r = call(&h, "GET", "/grants/not-ann-uuid/tree", &[AUTH], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = call(
        &h,
        "POST",
        "/environments/dev/api-keys",
        &[AUTH],
        Some(json!({"display_name": "lister", "scopes": ["environment:grants:list"]})),
    )
    .await;
    let secret = r.json()["data"]["secret"].as_str().unwrap().to_owned();
    let key = bearer(&secret);
    let r = call(
        &h,
        "GET",
        &format!("/grants/{id}/tree"),
        &[(key.0, key.1.as_str())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&h, "GET", &format!("/grants/{id}/tree"), &[], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}
