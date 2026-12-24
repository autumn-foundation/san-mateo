//! The grant preflight, `POST /grant/check`: the holder of a grant asks
//! whether a call would go through, before it makes the call. The check
//! sends nothing upstream, charges no call and writes no call log entry.
//! Its answer is the answer of `/grant/proxy` at the same time.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn new_grant(h: &Harness, body: Value) -> (String, String) {
    let (status, r) = call(h, "POST", "/grants", &[AUTH], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        r["data"]["token"].as_str().unwrap().to_owned(),
    )
}

fn grant_body(end_user: &str, integrations: &[(&str, bool)]) -> Value {
    let integrations: Vec<Value> = integrations
        .iter()
        .map(|(k, w)| json!({"key": k, "write": w}))
        .collect();
    json!({
        "display_name": "agent-1",
        "end_user_id": end_user,
        "integrations": integrations,
        "expires_in_ms": DAY_MS,
    })
}

async fn check(h: &Harness, token: &str, body: Value) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        "POST",
        "/grant/check",
        &[("authorization", auth.as_str())],
        Some(body),
    )
    .await
}

async fn proxy(h: &Harness, token: &str, method: &str, integration: &str) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    call(
        h,
        method,
        &format!("/grant/proxy/{integration}/v3/notes"),
        &[
            ("authorization", auth.as_str()),
            ("san-mateo-goal", "Plan%20the%20week"),
            ("san-mateo-intent", "Read%20the%20notes"),
        ],
        None,
    )
    .await
}

async fn uses(h: &Harness, id: &str) -> u64 {
    let (_, r) = call(h, "GET", &format!("/grants/{id}"), &[AUTH], None).await;
    r["data"]["uses"].as_u64().unwrap()
}

async fn log_len(h: &Harness, id: &str) -> usize {
    let (_, r) = call(h, "GET", &format!("/grants/{id}/calls"), &[AUTH], None).await;
    r["data"].as_array().unwrap().len()
}

#[tokio::test]
async fn a_check_says_yes_or_no_and_touches_nothing() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let mut body = grant_body("user-1", &[("crm", false)]);
    body["max_uses"] = json!(3);
    let (id, token) = new_grant(&h, body).await;
    let sent_before = h.http.requests().len();

    let (status, r) = check(&h, &token, json!({"integration": "crm"})).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(
        r["data"],
        json!({
            "allowed": true,
            "refusal": null,
            "connected": true,
            "calls_left": 3,
            "window_calls_left": null,
            "needs_approval": false,
        })
    );

    let (_, r) = check(
        &h,
        &token,
        json!({"integration": "crm", "method": "DELETE"}),
    )
    .await;
    assert_eq!(r["data"]["allowed"], false);
    assert_eq!(r["data"]["refusal"], "grant_read_only");

    assert_eq!(h.http.requests().len(), sent_before, "nothing went out");
    assert_eq!(uses(&h, &id).await, 0, "a check is not charged");
    assert_eq!(log_len(&h, &id).await, 0, "a check is not a call");
}

#[tokio::test]
async fn a_check_hides_what_the_proxy_hides() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    // The end user has a crm connection, but crm is not in this grant.
    let (_, outside) = new_grant(&h, grant_body("user-1", &[("zen", true)])).await;
    let (_, r_outside) = check(&h, &outside, json!({"integration": "crm"})).await;
    assert_eq!(r_outside["data"]["allowed"], false);
    assert_eq!(r_outside["data"]["refusal"], "unknown_provider_config");
    assert_eq!(
        r_outside["data"]["connected"],
        Value::Null,
        "no word about a connection outside the grant"
    );

    // Another end user with no connection gets the same refusal.
    let (_, other) = new_grant(&h, grant_body("user-2", &[("crm", true)])).await;
    let (_, r_other) = check(&h, &other, json!({"integration": "crm"})).await;
    assert_eq!(r_other["data"]["refusal"], "unknown_provider_config");
    assert_eq!(r_other["data"]["connected"], false);
}

#[tokio::test]
async fn a_check_needs_a_grant_token_and_a_valid_body() {
    let h = ready().await;
    let (_, token) = new_grant(&h, grant_body("user-1", &[("crm", false)])).await;
    let (status, _) = check(&h, "smg_wrong", json!({"integration": "crm"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &h,
        "POST",
        "/grant/check",
        &[AUTH],
        Some(json!({"integration": "crm"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a secret key is no grant");
    for bad in [
        json!({}),
        json!({"integration": "crm", "extra": 1}),
        json!({"integration": "crm", "method": "GE T"}),
        json!({"integration": "crm", "goal": "x".repeat(10_000)}),
        json!({"integration": "crm", "intent": "a\u{7}b"}),
    ] {
        let (status, r) = check(&h, &token, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {r}");
    }
}

/// One case of the agreement test: a grant, a call, and what the end user
/// has connected.
struct Case {
    name: &'static str,
    end_user: &'static str,
    integrations: &'static [(&'static str, bool)],
    max_uses: Option<u64>,
    require_purpose: bool,
    revoke: bool,
    method: &'static str,
    integration: &'static str,
    purpose: bool,
}

const BASE: Case = Case {
    name: "",
    end_user: "user-1",
    integrations: &[("crm", true)],
    max_uses: None,
    require_purpose: false,
    revoke: false,
    method: "GET",
    integration: "crm",
    purpose: true,
};

#[tokio::test]
async fn a_check_agrees_with_the_proxy() {
    let cases = [
        Case {
            name: "read",
            ..BASE
        },
        Case {
            name: "write",
            method: "POST",
            ..BASE
        },
        Case {
            name: "write on a read grant",
            integrations: &[("crm", false)],
            method: "POST",
            ..BASE
        },
        Case {
            name: "another end user",
            end_user: "user-2",
            ..BASE
        },
        Case {
            name: "an integration outside the grant",
            integration: "hubspot",
            ..BASE
        },
        Case {
            name: "no calls left",
            max_uses: Some(0),
            ..BASE
        },
        Case {
            name: "revoked",
            revoke: true,
            ..BASE
        },
        Case {
            name: "no purpose",
            require_purpose: true,
            purpose: false,
            ..BASE
        },
        Case {
            name: "a purpose",
            require_purpose: true,
            ..BASE
        },
    ];
    for c in cases {
        let h = ready().await;
        connect_crm(&h, "at-1", None, None).await;
        h.http
            .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
        h.http
            .reply("POST", NOTES, HttpResponse::json(201, &json!({})));
        let mut body = grant_body(c.end_user, c.integrations);
        body["max_uses"] = json!(c.max_uses);
        body["require_purpose"] = json!(c.require_purpose);
        let (id, token) = new_grant(&h, body).await;
        if c.revoke {
            call(&h, "DELETE", &format!("/grants/{id}"), &[AUTH], None).await;
        }
        let mut ask = json!({"integration": c.integration, "method": c.method});
        if c.purpose {
            ask["goal"] = json!("Plan the week");
            ask["intent"] = json!("Read the notes");
        }
        let (status, r) = check(&h, &token, ask).await;
        assert_eq!(status, StatusCode::OK, "{}: {r}", c.name);
        let (p_status, p) = if c.purpose {
            proxy(&h, &token, c.method, c.integration).await
        } else {
            let auth = format!("Bearer {token}");
            call(
                &h,
                c.method,
                &format!("/grant/proxy/{}/v3/notes", c.integration),
                &[("authorization", auth.as_str())],
                None,
            )
            .await
        };
        assert_eq!(
            r["data"]["allowed"],
            p_status.is_success(),
            "{}: {r} / {p}",
            c.name
        );
        let code = p["error"]["code"].as_str().map(str::to_owned);
        assert_eq!(
            r["data"]["refusal"].as_str().map(str::to_owned),
            code,
            "{}",
            c.name
        );
    }
}

#[tokio::test]
async fn a_child_check_sees_the_chain() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let mut body = grant_body("user-1", &[("crm", true)]);
    body["max_uses"] = json!(5);
    let (parent_id, parent) = new_grant(&h, body).await;
    let auth = format!("Bearer {parent}");
    let (status, r) = call(
        &h,
        "POST",
        "/grants/narrow",
        &[("authorization", auth.as_str())],
        Some(json!({"max_uses": 9})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let child = r["data"]["token"].as_str().unwrap().to_owned();
    let (_, r) = check(&h, &child, json!({"integration": "crm"})).await;
    assert_eq!(r["data"]["calls_left"], 5, "the fewest calls of the chain");

    call(&h, "DELETE", &format!("/grants/{parent_id}"), &[AUTH], None).await;
    let (_, r) = check(&h, &child, json!({"integration": "crm"})).await;
    assert_eq!(r["data"]["allowed"], false);
    assert_eq!(r["data"]["refusal"], "grant_revoked");
}
