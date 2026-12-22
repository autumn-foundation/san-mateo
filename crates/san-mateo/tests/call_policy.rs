//! The call policy hook (ADR 0049): an outside policy engine that can refuse
//! a grant call. Over AuthZEN and with an engine of the app, in the proxy,
//! in the preflight check and over HTTP.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::call_policy::{AuthzenConfig, CallPolicy, PolicyCall, PolicyDecision, PolicyError};
use san_mateo::caller::{GrantCaller, ProviderCaller};
use san_mateo::clock::ManualClock;
use san_mateo::functions::Registry;
use san_mateo::service::{GrantSpec, SanMateoBuilder};
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::transport::{HttpResponse, HttpTransport, MemoryTransport};
use san_mateo::{CallPurpose, Error, MemoryStore, ProxyRequest, policy};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const PDP: &str = "https://pdp.example.com/access/v1/evaluation";
const PDP_TOKEN: &str = "pdp-token-0123";
const NOTES: &str = "https://api.crm.example.com/v3/notes";

/// A harness whose builder gets `hook`, with a crm connection of `user-1`.
async fn hooked(hook: impl FnOnce(SanMateoBuilder) -> SanMateoBuilder) -> Harness {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    http.reply("POST", NOTES, HttpResponse::json(201, &json!({})));
    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = hook(builder(
        memory.clone(),
        Arc::new(http.clone()) as Arc<dyn HttpTransport>,
        clock.clone(),
        Registry::new(),
    ))
    .build()
    .unwrap();
    let h = Harness {
        san,
        http,
        clock,
        store: memory,
        keys: keys(),
    };
    add_integrations(&h).await;
    connect_crm(&h, "at-1", None, None).await;
    h
}

fn authzen(b: SanMateoBuilder) -> SanMateoBuilder {
    b.authzen(AuthzenConfig::new(PDP).with_token(PDP_TOKEN))
}

/// A grant on crm for `user-1`, with up to 5 calls.
async fn grant(h: &Harness, write: bool) -> (uuid::Uuid, String) {
    grant_with(h, write, ApprovalMode::None).await
}

/// As [`grant`], with the approval mode `approval` (ADR 0050).
async fn grant_with(h: &Harness, write: bool, approval: ApprovalMode) -> (uuid::Uuid, String) {
    let created = h
        .san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "support-agent".to_owned(),
                end_user_id: "user-1".to_owned(),
                integrations: vec![GrantIntegration::new("crm", write)],
                expires_in_ms: 86_400_000,
                max_uses: Some(5),
                require_purpose: false,
                approval,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    (created.grant.id, created.token.expose().to_owned())
}

fn pdp_says(h: &Harness, decision: bool) {
    h.http.reply(
        "POST",
        PDP,
        HttpResponse::json(200, &json!({ "decision": decision })),
    );
}

fn pdp_bodies(h: &Harness) -> Vec<Value> {
    h.http
        .requests_to(PDP)
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

async fn uses(h: &Harness, id: uuid::Uuid) -> u64 {
    h.san.get_grant("dev", id).await.unwrap().uses
}

#[tokio::test]
async fn a_permit_lets_the_call_through_and_the_pdp_sees_the_call() {
    let h = hooked(authzen).await;
    pdp_says(&h, true);
    let (id, token) = grant(&h, false).await;
    let mut req = ProxyRequest::new("GET", "/v3/notes?secret=1");
    req.purpose = CallPurpose::new("weekly report", "read the open notes");
    let res = h.san.grant_proxy(&token, "crm", req).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(h.http.requests_to(NOTES).len(), 1);
    let sent = h.http.requests_to(PDP);
    assert_eq!(sent.len(), 1);
    let header = |name: &str| {
        sent[0]
            .headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        header("authorization").as_deref(),
        Some(format!("Bearer {PDP_TOKEN}").as_str())
    );
    assert_eq!(header("content-type").as_deref(), Some("application/json"));
    let log = h.san.grant_calls("dev", id, 10).await.unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].verdict, policy::GRANT_ALLOW);
    // The request id ties the PDP decision to the call log entry.
    assert_eq!(header("x-request-id"), Some(log[0].id.to_string()));
    let body = &pdp_bodies(&h)[0];
    assert_eq!(body["subject"]["type"], "san_mateo_grant");
    assert_eq!(body["subject"]["id"], id.to_string());
    assert_eq!(body["subject"]["properties"]["end_user_id"], "user-1");
    assert_eq!(body["subject"]["properties"]["environment"], "dev");
    assert_eq!(
        body["subject"]["properties"]["display_name"],
        "support-agent"
    );
    assert_eq!(
        body["subject"]["properties"]["chain"],
        json!([id.to_string()])
    );
    assert_eq!(body["action"]["name"], "read");
    assert_eq!(body["action"]["properties"]["method"], "GET");
    assert_eq!(body["resource"]["type"], "san_mateo_integration");
    assert_eq!(body["resource"]["id"], "crm");
    // The query string never reaches the PDP.
    assert_eq!(body["resource"]["properties"]["path"], "/v3/notes");
    assert!(!body.to_string().contains("secret=1"));
    assert_eq!(body["context"]["goal"], "weekly report");
    assert_eq!(body["context"]["intent"], "read the open notes");
    assert!(body["context"]["time"].as_str().unwrap().ends_with('Z'));
    assert_eq!(uses(&h, id).await, 1);
}

#[tokio::test]
async fn a_deny_refuses_the_call_before_the_charge_and_the_upstream() {
    let h = hooked(authzen).await;
    pdp_says(&h, false);
    let (id, token) = grant(&h, true).await;
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("POST", "/v3/notes"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_POLICY_DENIED)),
        "{e:?}"
    );
    assert_eq!(e.code(), "grant_policy_denied");
    assert_eq!(e.status(), 403);
    assert!(!e.is_retryable());
    assert!(h.http.requests_to(NOTES).is_empty());
    assert_eq!(uses(&h, id).await, 0);
    assert_eq!(pdp_bodies(&h)[0]["action"]["name"], "write");
    let log = h.san.grant_calls("dev", id, 10).await.unwrap();
    assert_eq!(log[0].verdict, policy::GRANT_POLICY_DENIED);
}

/// The hook decides before the approval step (ADR 0050). A person never
/// decides a call that the hook refuses, and a refusal wastes no approval.
#[tokio::test]
async fn the_hook_refuses_before_a_person_is_asked() {
    let h = hooked(authzen).await;
    pdp_says(&h, false);
    let (id, token) = grant_with(&h, true, ApprovalMode::Writes).await;
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("POST", "/v3/notes"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_POLICY_DENIED)),
        "{e:?}"
    );
    assert!(
        h.san
            .list_grant_approvals("dev", None, 10)
            .await
            .unwrap()
            .is_empty(),
        "no person is asked"
    );

    // With a permit, the call waits for the person. The approved call asks
    // the hook again, and goes through once.
    pdp_says(&h, true);
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("POST", "/v3/notes"))
        .await
        .unwrap_err();
    let Error::ApprovalPending(ticket) = e else {
        panic!("{e:?}");
    };
    h.san
        .decide_grant_approval("dev", ticket.id, true)
        .await
        .unwrap();
    let res = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("POST", "/v3/notes"))
        .await
        .unwrap();
    assert_eq!(res.status, 201);
    assert_eq!(pdp_bodies(&h).len(), 3);
    assert_eq!(uses(&h, id).await, 1);
}

#[tokio::test]
async fn a_failing_pdp_refuses_the_call() {
    for reply in [
        HttpResponse::new(500, "boom"),
        HttpResponse::new(302, ""),
        HttpResponse::new(401, "who"),
        HttpResponse::json(200, &json!({ "decision": "yes" })),
        HttpResponse::new(200, "<html>"),
    ] {
        let h = hooked(authzen).await;
        h.http.reply("POST", PDP, reply);
        let (id, token) = grant(&h, false).await;
        let e = h
            .san
            .grant_proxy(&token, "crm", ProxyRequest::new("GET", "/v3/notes"))
            .await
            .unwrap_err();
        assert!(
            matches!(e, Error::GrantRefused(policy::GRANT_POLICY_UNAVAILABLE)),
            "{e:?}"
        );
        assert_eq!(e.status(), 503);
        assert!(e.is_retryable());
        assert!(h.http.requests_to(NOTES).is_empty());
        assert_eq!(uses(&h, id).await, 0);
        let log = h.san.grant_calls("dev", id, 10).await.unwrap();
        assert_eq!(log[0].verdict, policy::GRANT_POLICY_UNAVAILABLE);
    }
}

#[tokio::test]
async fn a_pdp_with_no_route_refuses_the_call() {
    // The fake answers 404 for a URL with no reply: the PDP is not there.
    let h = hooked(authzen).await;
    let (_, token) = grant(&h, false).await;
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("GET", "/v3/notes"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "grant_policy_unavailable");
}

#[tokio::test]
async fn the_pdp_is_not_asked_when_the_grant_refuses() {
    let h = hooked(authzen).await;
    pdp_says(&h, true);
    let (_, token) = grant(&h, false).await;
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("DELETE", "/v3/notes"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_READ_ONLY)),
        "{e:?}"
    );
    let e = h
        .san
        .grant_proxy(&token, "slack", ProxyRequest::new("GET", "/x"))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::GrantRefused(_)), "{e:?}");
    assert!(h.http.requests_to(PDP).is_empty());
}

/// An engine of the app that counts its calls and answers after `delay`.
struct Slow {
    delay: Duration,
    decision: Result<PolicyDecision, PolicyError>,
    asked: AtomicUsize,
    seen: std::sync::Mutex<Vec<PolicyCall>>,
}

impl Slow {
    fn new(delay: Duration, decision: Result<PolicyDecision, PolicyError>) -> Arc<Self> {
        Arc::new(Self {
            delay,
            decision,
            asked: AtomicUsize::new(0),
            seen: std::sync::Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl CallPolicy for Slow {
    async fn decide(&self, call: &PolicyCall) -> Result<PolicyDecision, PolicyError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().unwrap().push(call.clone());
        tokio::time::sleep(self.delay).await;
        self.decision.clone()
    }
}

#[tokio::test]
async fn an_engine_of_the_app_decides_through_the_same_seam() {
    let engine = Slow::new(Duration::ZERO, Ok(PolicyDecision::Deny));
    let e2 = engine.clone();
    let h = hooked(move |b| b.call_policy(e2)).await;
    let (id, token) = grant(&h, false).await;
    // The in-process caller of an agent gets the same refusal.
    let caller = GrantCaller::new(h.san.clone(), token.as_str().into());
    let e = caller
        .call("crm", ProxyRequest::new("GET", "/v3/notes"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "grant_policy_denied");
    assert_eq!(engine.asked.load(Ordering::SeqCst), 1);
    let seen = engine.seen.lock().unwrap()[0].clone();
    assert_eq!(seen.grant_id, id);
    assert_eq!(seen.integration, "crm");
    assert_eq!(seen.path.as_deref(), Some("/v3/notes"));
    assert!(!seen.write);
}

#[tokio::test]
async fn an_engine_error_refuses_the_call() {
    let engine = Slow::new(Duration::ZERO, Err(PolicyError("down".to_owned())));
    let h = hooked(move |b| b.call_policy(engine)).await;
    let (_, token) = grant(&h, false).await;
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("GET", "/v3/notes"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "grant_policy_unavailable");
}

#[tokio::test]
async fn a_slow_engine_times_out_and_the_call_is_refused() {
    let engine = Slow::new(Duration::from_secs(30), Ok(PolicyDecision::Permit));
    let h = hooked(move |b| {
        b.call_policy(engine)
            .call_policy_timeout(Duration::from_millis(20))
    })
    .await;
    let (id, token) = grant(&h, false).await;
    let e = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("GET", "/v3/notes"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "grant_policy_unavailable");
    assert!(h.http.requests_to(NOTES).is_empty());
    assert_eq!(uses(&h, id).await, 0);
}

#[tokio::test]
async fn the_preflight_asks_the_hook_with_no_path() {
    let h = hooked(authzen).await;
    pdp_says(&h, false);
    let (id, token) = grant(&h, true).await;
    let check = h
        .san
        .grant_preflight(&token, "crm", "post", CallPurpose::default())
        .await
        .unwrap();
    assert_eq!(check.verdict, policy::GRANT_POLICY_DENIED);
    let body = &pdp_bodies(&h)[0];
    assert_eq!(body["action"]["name"], "write");
    assert_eq!(body["action"]["properties"]["method"], "POST");
    assert!(body["resource"]["properties"].get("path").is_none());
    assert!(body["context"].get("goal").is_none());
    // A preflight charges nothing and writes no log entry.
    assert_eq!(uses(&h, id).await, 0);
    assert!(h.san.grant_calls("dev", id, 10).await.unwrap().is_empty());
    pdp_says(&h, true);
    let check = h
        .san
        .grant_preflight(&token, "crm", "GET", CallPurpose::default())
        .await
        .unwrap();
    assert_eq!(check.verdict, policy::GRANT_ALLOW);
}

#[tokio::test]
async fn without_a_hook_nothing_is_asked() {
    let h = hooked(|b| b).await;
    let (_, token) = grant(&h, false).await;
    let res = h
        .san
        .grant_proxy(&token, "crm", ProxyRequest::new("GET", "/v3/notes"))
        .await
        .unwrap();
    assert_eq!(res.status, 200);
    assert!(h.http.requests_to(PDP).is_empty());
}

#[tokio::test]
async fn over_http_a_refusal_has_its_code_status_and_log_name() {
    let h = hooked(authzen).await;
    pdp_says(&h, false);
    let (id, token) = grant(&h, false).await;
    let app = san_mateo::api::router(h.san.clone());
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/grant/proxy/crm/v3/notes")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["code"], "grant_policy_denied");
    let res = app
        .oneshot(
            Request::builder()
                .uri(format!("/grants/{id}/calls"))
                .header("authorization", "Bearer sk_test_dev_0123456789")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["data"][0]["verdict"], "policy_denied");
}

#[test]
fn the_builder_refuses_a_bad_authzen_url() {
    let http = MemoryTransport::new();
    let clock = Arc::new(ManualClock::new(start()));
    let e = builder(
        Arc::new(MemoryStore::new()),
        Arc::new(http),
        clock,
        Registry::new(),
    )
    .authzen(AuthzenConfig::new("ftp://pdp.example.com/x"))
    .build()
    .unwrap_err();
    assert_eq!(e.code(), "invalid_body");
}

#[tokio::test]
async fn a_deny_refuses_a_tool_call_before_the_charge() {
    let h = hooked(authzen).await;
    pdp_says(&h, false);
    let created = h
        .san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "tool-agent".to_owned(),
                end_user_id: "user-1".to_owned(),
                integrations: vec![GrantIntegration {
                    tools: Some(vec!["create-note".to_owned()]),
                    ..GrantIntegration::new("crm", true)
                }],
                expires_in_ms: 86_400_000,
                max_uses: Some(5),
                require_purpose: false,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let e = h
        .san
        .grant_tool(
            created.token.expose(),
            "crm",
            "create-note",
            json!({}),
            CallPurpose::default(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(policy::GRANT_POLICY_DENIED)),
        "{e:?}"
    );
    assert_eq!(uses(&h, created.grant.id).await, 0);
    let body = &pdp_bodies(&h)[0];
    assert_eq!(body["action"]["name"], "write");
}
