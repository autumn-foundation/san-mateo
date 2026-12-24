//! The path fit of a grant (ADR 0055): the path rules that its call log
//! shows, through the REST route. The fitted grant allows each past call,
//! and no call that the grant refuses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::{GrantCallRow, Store as _};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth);
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    };
    let res = app.oneshot(req.unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A grant of `user-1`: its id and its token.
async fn new_grant(h: &Harness, integrations: Value) -> (String, String) {
    let body = json!({
        "display_name": "agent-1",
        "end_user_id": "user-1",
        "integrations": integrations,
        "expires_in_ms": DAY_MS,
    });
    let (status, r) = call(h, "POST", "/grants", AUTH.1, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let text = |k: &str| r["data"][k].as_str().unwrap().to_owned();
    (text("id"), text("token"))
}

/// Narrows the grant of `token` with `body`: the token of the child.
async fn narrow(h: &Harness, token: &str, body: Value) -> String {
    let (status, r) = call(
        h,
        "POST",
        "/grants/narrow",
        &format!("Bearer {token}"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["token"].as_str().unwrap().to_owned()
}

/// Asks the preflight about a call: `None` when the grant allows it, else
/// the refusal.
async fn refusal(h: &Harness, token: &str, method: &str, path: &str) -> Option<String> {
    let (status, r) = call(
        h,
        "POST",
        "/grant/check",
        &format!("Bearer {token}"),
        Some(json!({"integration": "crm", "method": method, "path": path})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"]["refusal"].as_str().map(str::to_owned)
}

/// Sends a call through the grant proxy. The provider has no reply for it,
/// so only the call log matters.
async fn send(h: &Harness, token: &str, method: &str, path: &str) {
    let uri = format!("/grant/proxy/crm{path}");
    call(h, method, &uri, &format!("Bearer {token}"), None).await;
}

/// Adds an entry to the call log of the grant `id`.
async fn log(h: &Harness, id: &str, method: &str, path: &str, verdict: u8) {
    h.store
        .insert_grant_call(GrantCallRow {
            id: uuid::Uuid::new_v4(),
            environment: "dev".to_owned(),
            grant_id: uuid::Uuid::parse_str(id).unwrap(),
            integration: "crm".to_owned(),
            connection_id: None,
            method: method.to_owned(),
            path: path.to_owned(),
            status: Some(200),
            verdict,
            at: now(h),
            goal: None,
            intent: None,
        })
        .await
        .unwrap();
}

async fn path_fit(h: &Harness, id: &str) -> Value {
    let uri = format!("/grants/{id}/fit/paths");
    let (status, r) = call(h, "GET", &uri, AUTH.1, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    r["data"].clone()
}

#[tokio::test]
async fn the_fit_learns_the_paths_and_a_child_keeps_only_them() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let past = [
        ("GET", "/repos/acme/web/issues/12?state=open"),
        ("GET", "/repos/acme/web/issues/7"),
        ("POST", "/repos/acme/web/issues/12/comments"),
        ("GET", "/user"),
        ("GET", "/user"),
    ];
    for (method, path) in past {
        send(&h, &token, method, path).await;
    }

    let f = path_fit(&h, &id).await;
    assert_eq!(f["change"], "narrow");
    assert_eq!(f["calls_read"], 5);
    assert_eq!(f["complete"], true);
    assert_eq!(
        f["integrations"],
        json!([{
            "key": "crm",
            "calls": 5,
            "distinct_paths": 4,
            "paths": null,
            "fit_paths": [
                {"path": "/repos/acme/web/issues/*", "calls": 2, "distinct_paths": 2},
                {"path": "/repos/acme/web/issues/*/comments", "calls": 1, "distinct_paths": 1},
                {"path": "/user", "calls": 2, "distinct_paths": 1},
            ],
            "kept_because": null,
        }])
    );
    assert_eq!(
        f["narrow"],
        json!({"integrations": [{
            "key": "crm",
            "write": true,
            "paths": ["/repos/acme/web/issues/*", "/repos/acme/web/issues/*/comments", "/user"],
        }]})
    );

    // The body goes to the narrowing as it is. The child makes each past
    // call, also for the next issue, and no call elsewhere.
    let child = narrow(&h, &token, f["narrow"].clone()).await;
    for (method, path) in past {
        let path = path.split('?').next().unwrap();
        assert_eq!(refusal(&h, &child, method, path).await, None, "{path}");
    }
    assert_eq!(
        refusal(&h, &child, "GET", "/repos/acme/web/issues/13").await,
        None
    );
    for path in ["/repos/acme/api/issues/12", "/repos/acme/web", "/orgs/acme"] {
        assert_eq!(refusal(&h, &token, "GET", path).await, None, "{path}");
        assert_eq!(
            refusal(&h, &child, "GET", path).await.as_deref(),
            Some("grant_path"),
            "{path}"
        );
    }
}

#[tokio::test]
async fn the_fit_reads_children_and_skips_refused_calls_and_tools() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token) = new_grant(
        &h,
        json!([{"key": "crm", "write": true, "tools": ["echo"]}]),
    )
    .await;
    let child = narrow(
        &h,
        &token,
        json!({"integrations": [{"key": "crm", "write": false}]}),
    )
    .await;
    send(&h, &child, "GET", "/v3/notes").await;
    // The child is read only, so its DELETE is refused.
    send(&h, &child, "DELETE", "/v3/contacts").await;
    log(&h, &id, "TOOL", "echo", 0).await;

    let f = path_fit(&h, &id).await;
    assert_eq!(f["grants"], 2);
    assert_eq!(f["integrations"][0]["calls"], 1);
    assert_eq!(
        f["narrow"]["integrations"],
        json!([{"key": "crm", "write": true, "tools": ["echo"], "paths": ["/v3/notes"]}])
    );
}

#[tokio::test]
async fn the_fit_stays_in_the_paths_of_the_grant() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    // The grant names contact 12 only, so the fit cannot say `*` there.
    let (id, token) = new_grant(
        &h,
        json!([{"key": "crm", "write": false, "paths": ["/contacts/12", "/notes/**"]}]),
    )
    .await;
    for path in ["/contacts/12", "/notes/1", "/notes/2"] {
        send(&h, &token, "GET", path).await;
    }
    let f = path_fit(&h, &id).await;
    let fitted = json!(["/contacts/12", "/notes/*"]);
    assert_eq!(f["narrow"]["integrations"][0]["paths"], fitted);
    assert_eq!(f["change"], "narrow");

    // A grant that has the fitted paths is already the narrowest.
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": false, "paths": fitted}])).await;
    for path in ["/contacts/12", "/notes/1"] {
        send(&h, &token, "GET", path).await;
    }
    assert_eq!(path_fit(&h, &id).await["change"], "none");
}

#[tokio::test]
async fn an_unused_grant_has_nothing_to_learn() {
    let h = ready().await;
    let (id, _) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let f = path_fit(&h, &id).await;
    assert_eq!(f["change"], "unused");
    assert_eq!(f["since"], Value::Null);
    assert_eq!(f["narrow"], json!({"integrations": []}));
    assert_eq!(f["integrations"][0]["fit_paths"], json!([]));
}

#[tokio::test]
async fn a_path_that_no_pattern_can_match_keeps_the_paths_of_the_grant() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": false}])).await;
    // A grant with no path list allows an encoded slash. A pattern never
    // matches one, so a path list would refuse this past call.
    send(&h, &token, "GET", "/files/a%2Fb").await;
    send(&h, &token, "GET", "/user").await;
    let f = path_fit(&h, &id).await;
    assert_eq!(f["integrations"][0]["fit_paths"], Value::Null);
    assert_eq!(f["integrations"][0]["kept_because"], "not_plain");
    assert_eq!(
        f["narrow"]["integrations"],
        json!([{"key": "crm", "write": false}])
    );
    assert_eq!(f["change"], "none");
}

#[tokio::test]
async fn many_names_in_one_place_become_one_pattern() {
    let h = ready().await;
    let (id, _) = new_grant(&h, json!([{"key": "crm", "write": false}])).await;
    for n in 0..40 {
        let name = char::from(b'a' + n % 26);
        log(
            &h,
            &id,
            "GET",
            &format!("/users/{name}{name}-{}x/repos", n / 26),
            0,
        )
        .await;
    }
    log(&h, &id, "GET", "/user", 0).await;
    let f = path_fit(&h, &id).await;
    assert_eq!(
        f["integrations"][0]["fit_paths"],
        json!([
            {"path": "/user", "calls": 1, "distinct_paths": 1},
            {"path": "/users/*/repos", "calls": 40, "distinct_paths": 40},
        ])
    );
}

#[tokio::test]
async fn the_route_needs_a_known_grant_and_the_read_scope() {
    let h = ready().await;
    let (id, token) = new_grant(&h, json!([{"key": "crm", "write": true}])).await;
    let unknown = format!("/grants/{}/fit/paths", uuid::Uuid::nil());
    let (status, r) = call(&h, "GET", &unknown, AUTH.1, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    // The token of the grant is not an API key.
    let uri = format!("/grants/{id}/fit/paths");
    let (status, _) = call(&h, "GET", &uri, &format!("Bearer {token}"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
