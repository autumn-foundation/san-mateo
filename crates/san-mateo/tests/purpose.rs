//! The goal and the intent of grant calls (ADR 0023): over HTTP, in the
//! process, through a remote client and the grant MCP server, in the call
//! log and in the OCSF export.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::caller::{GrantCaller, ProviderCaller, RemoteClient};
use san_mateo::purpose::{GOAL_HEADER, INTENT_HEADER};
use san_mateo::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use san_mateo::{CallPurpose, Error, NarrowSpec, ProxyRequest, Secret, policy};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const REMOTE: &str = "https://sm.example.com/base";
const GOAL: &str = "Résumé der Woche: 週報 100% fertig";
const INTENT: &str = "read the open notes";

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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A crm connection of `user-1` and a read grant on it. Returns the grant
/// id and its token.
async fn with_grant(h: &Harness, require_purpose: bool) -> (String, String) {
    connect_crm(h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (status, body) = call(
        h,
        "POST",
        "/grants",
        &[("authorization", AUTH)],
        Some(json!({
            "display_name": "support-agent",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 86_400_000,
            "require_purpose": require_purpose,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["require_purpose"], require_purpose);
    (
        body["data"]["id"].as_str().unwrap().to_owned(),
        body["data"]["token"].as_str().unwrap().to_owned(),
    )
}

async fn calls(h: &Harness, id: &str) -> Vec<Value> {
    let (status, body) = call(
        h,
        "GET",
        &format!("/grants/{id}/calls"),
        &[("authorization", AUTH)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"].as_array().unwrap().clone()
}

fn told() -> CallPurpose {
    CallPurpose::new(GOAL, INTENT)
}

#[tokio::test]
async fn the_headers_reach_the_log_and_the_export_but_not_the_provider() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let headers = told().headers();
    let bearer = format!("Bearer {token}");
    let (status, body) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[
            ("authorization", bearer.as_str()),
            (headers[0].0.as_str(), headers[0].1.as_str()),
            (headers[1].0.as_str(), headers[1].1.as_str()),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The provider sees neither text.
    let upstream = h.http.requests_to(NOTES);
    assert_eq!(upstream.len(), 1);
    for (k, v) in &upstream[0].headers {
        assert!(!k.contains("goal") && !k.contains("intent"), "{k}");
        assert!(!v.contains("fertig") && !v.contains(INTENT), "{k}");
    }
    let log = calls(&h, &id).await;
    assert_eq!(log[0]["goal"], GOAL);
    assert_eq!(log[0]["intent"], INTENT);
    let (_, page) = call(&h, "GET", "/audit/ocsf", &[("authorization", AUTH)], None).await;
    let data = &page["data"][0]["api"]["request"]["data"];
    assert_eq!(data["goal"], GOAL);
    assert_eq!(data["intent"], INTENT);
}

#[tokio::test]
async fn a_grant_that_requires_a_purpose_refuses_a_bare_call() {
    let h = ready().await;
    let (id, token) = with_grant(&h, true).await;
    let bearer = format!("Bearer {token}");
    let (status, body) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[
            ("authorization", bearer.as_str()),
            (GOAL_HEADER, "only a goal"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "grant_no_purpose");
    assert!(h.http.requests_to(NOTES).is_empty());
    // The refusal is in the log, with the text that came.
    let log = calls(&h, &id).await;
    assert_eq!(log[0]["verdict"], "no_purpose");
    assert_eq!(log[0]["goal"], "only a goal");
    assert!(log[0]["intent"].is_null());
    // A refused call is not charged.
    let (_, grant) = call(
        &h,
        "GET",
        &format!("/grants/{id}"),
        &[("authorization", AUTH)],
        None,
    )
    .await;
    assert_eq!(grant["data"]["uses"], 0);

    let caller = GrantCaller::new(h.san.clone(), Secret::new(token));
    let reply = caller
        .call("crm", ProxyRequest::get("/v3/notes").purpose(GOAL, INTENT))
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    let e = caller
        .call("crm", ProxyRequest::get("/v3/notes").purpose("  ", INTENT))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_NO_PURPOSE)),
        "{e:?}"
    );
}

#[tokio::test]
async fn a_child_keeps_the_purpose_rule_of_its_parent() {
    let h = ready().await;
    let (_, token) = with_grant(&h, true).await;
    let parent = GrantCaller::new(h.san.clone(), Secret::new(token));
    let child = parent
        .narrow(NarrowSpec {
            display_name: "sub-agent".into(),
            require_purpose: false,
            ..NarrowSpec::default()
        })
        .await
        .unwrap();
    let view = h.san.grant_view(child.token().expose()).await.unwrap();
    assert!(view.grant.require_purpose);
    let e = child
        .call("crm", ProxyRequest::get("/v3/notes"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_NO_PURPOSE)),
        "{e:?}"
    );
    assert_eq!(
        child
            .call("crm", ProxyRequest::get("/v3/notes").purpose(GOAL, INTENT))
            .await
            .unwrap()
            .status,
        200
    );

    // A free parent can have a strict child.
    let h = ready().await;
    let (_, token) = with_grant(&h, false).await;
    let strict = GrantCaller::new(h.san.clone(), Secret::new(token))
        .narrow(NarrowSpec {
            require_purpose: true,
            ..NarrowSpec::default()
        })
        .await
        .unwrap();
    assert!(
        strict
            .call("crm", ProxyRequest::get("/v3/notes"))
            .await
            .is_err()
    );
}

/// The log rows with no id and no time, newest first.
async fn refused(h: &Harness, id: &str) -> Vec<Value> {
    calls(h, id)
        .await
        .iter()
        .map(|c| {
            json!([
                c["verdict"],
                c["method"],
                c["path"],
                c["goal"],
                c["intent"],
                c["status"]
            ])
        })
        .collect()
}

#[tokio::test]
async fn a_call_with_a_bad_text_or_header_is_in_the_log() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let bearer = format!("Bearer {token}");
    let long_goal = "g".repeat(501);
    let long_intent = "i".repeat(256);
    // The good text of a refused call stays. The bad text does not.
    for (headers, goal, intent) in [
        (vec![(GOAL_HEADER, "a%0Afake line")], None, None),
        (vec![(GOAL_HEADER, "a%00b")], None, None),
        (
            vec![(GOAL_HEADER, long_goal.as_str()), (INTENT_HEADER, INTENT)],
            None,
            Some(INTENT),
        ),
        (
            vec![(GOAL_HEADER, "a goal"), (INTENT_HEADER, "%FF%FE")],
            Some("a goal"),
            None,
        ),
        (vec![(INTENT_HEADER, long_intent.as_str())], None, None),
        (
            vec![("retries", "abc"), (GOAL_HEADER, "a goal")],
            Some("a goal"),
            None,
        ),
        (vec![("retry-on", "5xx")], None, None),
    ] {
        let before = calls(&h, &id).await.len();
        let mut sent = vec![("authorization", bearer.as_str())];
        sent.extend(headers.iter().copied());
        let (status, body) =
            call(&h, "GET", "/grant/proxy/crm/v3/notes?q=secret", &sent, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{headers:?}: {body}");
        assert_eq!(body["error"]["code"], "invalid_body", "{body}");
        let log = refused(&h, &id).await;
        assert_eq!(log.len(), before + 1, "{headers:?}");
        assert!(
            log.contains(&json!([
                "invalid_request",
                "GET",
                "/v3/notes",
                goal,
                intent,
                null
            ])),
            "{headers:?}: {log:?}"
        );
    }
    assert!(h.http.requests_to(NOTES).is_empty());
    // A refused call is not charged.
    let auth = [("authorization", AUTH)];
    let (_, grant) = call(&h, "GET", &format!("/grants/{id}"), &auth, None).await;
    assert_eq!(grant["data"]["uses"], 0);
    // The export has one failure for each of them.
    let (_, page) = call(&h, "GET", "/audit/ocsf", &auth, None).await;
    let events = page["data"].as_array().unwrap();
    assert_eq!(events.len(), 7);
    for e in events {
        assert_eq!(e["status"], "Failure", "{e}");
        assert_eq!(e["severity"], "Medium", "{e}");
        assert_eq!(e["status_detail"], "invalid_request", "{e}");
    }
    // The fit counts them as refusals, not as use.
    let (_, fit) = call(&h, "GET", &format!("/grants/{id}/fit"), &auth, None).await;
    assert_eq!(fit["data"]["refused"]["invalid_request"], 7, "{fit}");
}

#[tokio::test]
async fn a_body_that_is_too_large_is_in_the_log() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let bearer = format!("Bearer {token}");
    let (status, _) = call(
        &h,
        "POST",
        "/grant/proxy/crm/v3/notes",
        &[("authorization", bearer.as_str()), (GOAL_HEADER, "a goal")],
        Some(Value::String("x".repeat(3 * 1024 * 1024))),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        refused(&h, &id).await,
        [json!([
            "invalid_request",
            "POST",
            "/v3/notes",
            "a goal",
            null,
            null
        ])]
    );
}

#[tokio::test]
async fn a_bad_call_with_an_unknown_token_is_unauthorized() {
    let h = ready().await;
    let (id, _) = with_grant(&h, false).await;
    let (status, _) = call(
        &h,
        "GET",
        "/grant/proxy/crm/v3/notes",
        &[
            ("authorization", "Bearer smg_unknown"),
            (GOAL_HEADER, "a%0Ab"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(calls(&h, &id).await.is_empty());
}

#[tokio::test]
async fn a_bad_tool_call_is_in_the_log() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let bearer = format!("Bearer {token}");
    for (headers, body) in [
        (vec![(GOAL_HEADER, "a%0Ab")], json!({"input": {}})),
        (vec![], json!({"inputs": {}})),
    ] {
        let mut sent = vec![("authorization", bearer.as_str())];
        sent.extend(headers);
        let (status, body) = call(
            &h,
            "POST",
            "/grant/tools/crm/create-note",
            &sent,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let row = json!(["invalid_request", "TOOL", "create-note", null, null, null]);
    assert_eq!(refused(&h, &id).await, [row.clone(), row]);
}

#[tokio::test]
async fn an_embedded_call_with_a_bad_text_is_in_the_log() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let e = GrantCaller::new(h.san.clone(), Secret::new(token.clone()))
        .call(
            "crm",
            ProxyRequest::get("/v3/notes?q=1").purpose("a\nb", INTENT),
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    let e = h
        .san
        .grant_tool(
            &token,
            "crm",
            "create-note",
            Value::Null,
            CallPurpose::new(GOAL, "a\tb"),
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    let log = refused(&h, &id).await;
    assert_eq!(log.len(), 2);
    for row in [
        json!(["invalid_request", "GET", "/v3/notes", null, INTENT, null]),
        json!(["invalid_request", "TOOL", "create-note", GOAL, null, null]),
    ] {
        assert!(log.contains(&row), "{log:?}");
    }
}

#[tokio::test]
async fn a_grant_mcp_call_with_a_bad_text_is_in_the_log() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let bearer = format!("Bearer {token}");
    for goal in ["a\nb".to_owned(), "g".repeat(501)] {
        let (status, body) = call(
            &h,
            "POST",
            "/grant/mcp",
            &[("authorization", bearer.as_str())],
            Some(
                json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "proxy",
                    "arguments": {"integration": "crm", "endpoint": "/v3/notes", "goal": goal},
                }}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["result"]["isError"], true, "{body}");
    }
    let row = json!(["invalid_request", "GET", "/v3/notes", null, null, null]);
    assert_eq!(refused(&h, &id).await, [row.clone(), row]);
}

/// Sends each request to the San Mateo router in this process, and keeps
/// the requests.
struct InProcess {
    app: axum::Router,
    seen: std::sync::Mutex<Vec<HttpRequest>>,
}

#[async_trait]
impl HttpTransport for InProcess {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.seen.lock().unwrap().push(request.clone());
        let path = request
            .url
            .strip_prefix(REMOTE)
            .ok_or_else(|| TransportError::Invalid(request.url.clone()))?;
        let mut req = Request::builder().method(request.method.as_str()).uri(path);
        for (k, v) in &request.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let res = self
            .app
            .clone()
            .oneshot(req.body(Body::from(request.body)).unwrap())
            .await
            .unwrap();
        let status = res.status().as_u16();
        let headers = res
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
            .collect();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[tokio::test]
async fn a_remote_client_sends_the_purpose_and_its_child_rule() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let net = Arc::new(InProcess {
        app: san_mateo::api::router(h.san.clone()),
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let client = RemoteClient::new(REMOTE, Secret::new(token), net.clone()).unwrap();
    let reply = client
        .call("crm", ProxyRequest::get("/v3/notes").purpose(GOAL, INTENT))
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    let sent = net.seen.lock().unwrap()[0].clone();
    assert!(sent.headers.iter().all(|(_, v)| v.is_ascii()));
    let log = calls(&h, &id).await;
    assert_eq!(log[0]["goal"], GOAL);
    assert_eq!(log[0]["intent"], INTENT);

    let child = client
        .narrow(NarrowSpec {
            require_purpose: true,
            ..NarrowSpec::default()
        })
        .await
        .unwrap();
    let e = child
        .call("crm", ProxyRequest::get("/v3/notes"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_NO_PURPOSE)),
        "{e:?}"
    );
}

#[tokio::test]
async fn the_grant_mcp_proxy_tool_asks_for_and_sends_the_purpose() {
    let h = ready().await;
    let (id, token) = with_grant(&h, true).await;
    let bearer = format!("Bearer {token}");
    let rpc = |method: &'static str, params: Value| {
        let h = &h;
        let bearer = bearer.clone();
        async move {
            let (status, body) = call(
                h,
                "POST",
                "/grant/mcp",
                &[("authorization", bearer.as_str())],
                Some(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let list = rpc("tools/list", json!({})).await;
    let proxy = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "proxy")
        .unwrap()
        .clone();
    let required = &proxy["inputSchema"]["required"];
    assert!(
        required.as_array().unwrap().contains(&json!("goal")),
        "{proxy}"
    );
    assert!(
        required.as_array().unwrap().contains(&json!("intent")),
        "{proxy}"
    );

    let r = rpc(
        "tools/call",
        json!({"name": "proxy", "arguments": {"integration": "crm", "endpoint": "/v3/notes"}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    let r = rpc(
        "tools/call",
        json!({"name": "proxy", "arguments": {
            "integration": "crm", "endpoint": "/v3/notes", "goal": GOAL, "intent": INTENT,
        }}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let log = calls(&h, &id).await;
    assert_eq!(log[0]["verdict"], "allow");
    assert_eq!(log[0]["goal"], GOAL);
    assert_eq!(log[1]["verdict"], "no_purpose");
}

/// The agent selects the integration and the path. The log keeps the call
/// when they have U+0000, which no store takes (issue 222).
#[tokio::test]
async fn a_call_with_nul_is_in_the_log() {
    let h = ready().await;
    let (id, token) = with_grant(&h, false).await;
    let refused = h
        .san
        .grant_proxy(&token, "crm\0", ProxyRequest::get("/v3/a\0b"))
        .await;
    assert!(matches!(refused, Err(Error::GrantRefused(_))));
    let id = id.parse().unwrap();
    let log = h.san.grant_calls("dev", id, 10).await.unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].integration, "crm\u{fffd}");
    assert!(!log[0].path.contains('\0'), "{:?}", log[0].path);
}
