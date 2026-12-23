//! A `san-mateo:` step that calls through a grant (ADR 0053). Each case
//! runs with a `GrantCaller`, and with a `RemoteClient` that goes to the
//! real API router in this process.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::result_large_err
)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::Request;
use camel_api::{Body, CamelError, Message};
use camel_component_api::{Component, NoOpComponentContext};
use common::*;
use san_mateo::caller::{GrantCaller, ProviderCaller, RemoteClient};
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::transport::{
    HttpRequest, HttpResponse, HttpTransport, MemoryTransport, TransportError,
};
use san_mateo::{
    Credentials, EndUser, Grant, GrantSpec, ImportConnection, NarrowSpec, SanMateo, Secret, Tags,
};
use san_mateo_camel::{
    HEADER_CONNECTION_ID, HEADER_GOAL, HEADER_INTENT, HEADER_RESPONSE_CODE, SanMateoComponent,
};
use serde_json::{Map, json};
use tower::ServiceExt as _;

const REMOTE: &str = "https://sm.example.com";
const USER: &str = "user-1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Embedded,
    Hosted,
}

const MODES: [Mode; 2] = [Mode::Embedded, Mode::Hosted];

/// Sends each request to the San Mateo router in this process.
struct InProcess(axum::Router);

#[async_trait]
impl HttpTransport for InProcess {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(REMOTE).unwrap().to_owned();
        let mut req = Request::builder().method(request.method.as_str()).uri(path);
        for (k, v) in &request.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let req = req.body(axum::body::Body::from(request.body)).unwrap();
        let res = self.0.clone().oneshot(req).await.unwrap();
        let mut reply = HttpResponse::new(res.status().as_u16(), "");
        for (k, v) in res.headers() {
            reply = reply.header(k.as_str(), v.to_str().unwrap());
        }
        reply.body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Ok(reply)
    }
}

struct Granted {
    h: Harness,
    grant: Grant,
    caller: Arc<dyn ProviderCaller>,
}

fn spec() -> GrantSpec {
    GrantSpec {
        display_name: "camel".to_owned(),
        end_user_id: USER.to_owned(),
        integrations: vec![GrantIntegration {
            key: "keyed".to_owned(),
            write: true,
        }],
        expires_in_ms: 60 * 60 * 1000,
        max_uses: None,
        require_purpose: false,
        approval: ApprovalMode::None,
        require_dpop: false,
        dpop_jkt: None,
    }
}

fn caller(mode: Mode, san: &SanMateo, token: Secret) -> Arc<dyn ProviderCaller> {
    match mode {
        Mode::Embedded => Arc::new(GrantCaller::new(san.clone(), token)),
        Mode::Hosted => {
            let net = Arc::new(InProcess(san_mateo::api::router(san.clone())));
            Arc::new(RemoteClient::new(REMOTE, token, net).unwrap())
        }
    }
}

/// The service of [`harness`], a `keyed` connection of the end user with
/// the key `user-key`, and a grant for that end user.
async fn granted(mode: Mode, spec: GrantSpec) -> Granted {
    let h = harness().await;
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some("u1".to_owned()),
                provider_config_key: "keyed".to_owned(),
                credentials: Credentials::ApiKey {
                    api_key: Secret::new("user-key"),
                },
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: Tags::new(),
                end_user: Some(EndUser {
                    id: USER.to_owned(),
                    ..EndUser::default()
                }),
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    let created = h.san.create_grant("dev", spec).await.unwrap();
    let caller = caller(mode, &h.san, created.token);
    Granted {
        h,
        grant: created.grant,
        caller,
    }
}

async fn send_once(
    g: &Granted,
    to: &str,
    message: Message,
) -> Result<camel_api::Exchange, CamelError> {
    let camel = start_with(SanMateoComponent::with_caller(g.caller.clone()), to)
        .await
        .unwrap();
    let result = send(&camel, message).await;
    stop(camel).await;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_calls_the_provider_through_the_grant() {
    for mode in MODES {
        let g = granted(mode, spec()).await;
        let url = format!("{KEYED_API}/v1/items");
        g.h.http.reply(
            "POST",
            &url,
            json_reply(201, &json!({"id": "i-1"})).header("x-request-id", "r1"),
        );
        let mut msg = Message::new(Body::Json(json!({"name": "a"})));
        msg.set_header("SanMateoProxy-X-Trace", "t-1");
        let ex = send_once(
            &g,
            "san-mateo:keyed?method=POST&path=/v1/items%3Fdry%3Dtrue",
            msg,
        )
        .await
        .unwrap();

        let sent = g.h.http.requests_to(&url);
        assert_eq!(sent.len(), 1, "{mode:?}");
        assert_eq!(sent[0].method, "POST", "{mode:?}");
        assert_eq!(sent[0].url, format!("{url}?dry=true"), "{mode:?}");
        assert_eq!(
            sent[0].header_value("x-api-key"),
            Some("user-key"),
            "{mode:?}: the grant picks the connection of its end user"
        );
        assert_eq!(sent[0].header_value("x-trace"), Some("t-1"), "{mode:?}");
        assert_eq!(
            sent[0].header_value("content-type"),
            Some("application/json"),
            "{mode:?}"
        );
        assert_eq!(sent[0].body, br#"{"name":"a"}"#, "{mode:?}");
        assert_eq!(ex.input.body, Body::Json(json!({"id": "i-1"})), "{mode:?}");
        assert_eq!(ex.input.header(HEADER_RESPONSE_CODE), Some(&json!(201)));
        assert_eq!(
            ex.input.header("SanMateoResponse-x-request-id"),
            Some(&json!("r1")),
            "{mode:?}"
        );
    }
}

/// Sends one message in each mode, and checks that the exchange error is
/// the same. Returns the error.
async fn same_error(spec: GrantSpec, to: &str, message: Message) -> CamelError {
    let mut errors = Vec::new();
    for mode in MODES {
        let g = granted(mode, spec.clone()).await;
        errors.push(send_once(&g, to, message.clone()).await.unwrap_err());
        assert!(g.h.http.requests().is_empty(), "{mode:?}: no provider call");
    }
    assert_eq!(errors[0].variant_name(), errors[1].variant_name());
    assert_eq!(errors[0].to_string(), errors[1].to_string());
    errors.remove(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_the_same_exchange_error_in_both_modes() {
    let read_only = GrantSpec {
        integrations: vec![GrantIntegration {
            key: "keyed".to_owned(),
            write: false,
        }],
        ..spec()
    };
    let post = "san-mateo:keyed?method=POST&path=/v1/items";
    let get = "san-mateo:keyed?path=/v1/items";
    for (spec, to, code) in [
        (read_only, post, "grant_read_only"),
        (
            GrantSpec {
                max_uses: Some(0),
                ..spec()
            },
            get,
            "grant_exhausted",
        ),
        (
            GrantSpec {
                require_purpose: true,
                ..spec()
            },
            get,
            "grant_no_purpose",
        ),
        (
            GrantSpec {
                approval: ApprovalMode::Writes,
                ..spec()
            },
            post,
            "approval_pending",
        ),
    ] {
        let err = same_error(spec, to, Message::default()).await;
        assert!(
            matches!(err, CamelError::Unauthorized(_)),
            "{code}: {err:?}"
        );
        assert!(err.to_string().contains(code), "{code}: {err}");
        assert!(!harvest_retryable(&err), "{code}: {err:?}");
    }
    // A missing integration and a missing connection look the same.
    let err = same_error(
        spec(),
        "san-mateo:crm?path=/v3/contacts",
        Message::default(),
    )
    .await;
    assert!(matches!(err, CamelError::Config(_)), "{err:?}");
    assert!(err.to_string().contains("unknown_provider_config"), "{err}");
    assert!(!harvest_retryable(&err));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_grant_stops_a_running_route() {
    for mode in MODES {
        let g = granted(mode, spec()).await;
        g.h.http.reply(
            "GET",
            &format!("{KEYED_API}/v1/items"),
            json_reply(200, &json!([])),
        );
        let camel = start_with(
            SanMateoComponent::with_caller(g.caller.clone()),
            "san-mateo:keyed?path=/v1/items",
        )
        .await
        .unwrap();
        send(&camel, Message::default()).await.unwrap();
        g.h.san.revoke_grant("dev", g.grant.id).await.unwrap();
        let err = send(&camel, Message::default()).await.unwrap_err();
        stop(camel).await;
        assert!(
            matches!(err, CamelError::Unauthorized(_)),
            "{mode:?}: {err:?}"
        );
        assert!(err.to_string().contains("grant_revoked"), "{mode:?}: {err}");
        assert_eq!(g.h.http.requests().len(), 1, "{mode:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_post_through_a_grant_is_not_sent_again() {
    for mode in MODES {
        let g = granted(mode, spec()).await;
        let url = format!("{KEYED_API}/v1/items");
        g.h.http
            .reply("POST", &url, json_reply(503, &json!({"detail": "busy"})));
        let to = "san-mateo:keyed?method=POST&path=/v1/items";
        let err = send_once(&g, to, Message::default()).await.unwrap_err();
        assert!(matches!(err, CamelError::Config(_)), "{mode:?}: {err:?}");
        assert!(!harvest_retryable(&err), "{mode:?}");
        // With an idempotency key, harvest can send it again.
        let mut msg = Message::default();
        msg.set_header("SanMateoProxy-Idempotency-Key", "k-1");
        let err = send_once(&g, to, msg).await.unwrap_err();
        assert!(harvest_retryable(&err), "{mode:?}: {err:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_remote_is_retryable_only_for_a_safe_call() {
    let net = MemoryTransport::new();
    for method in ["GET", "POST"] {
        for _ in 0..2 {
            net.fail(
                method,
                &format!("{REMOTE}/grant/proxy/keyed/v1/items"),
                TransportError::Connect("down".to_owned()),
            );
        }
    }
    let client = RemoteClient::new(REMOTE, Secret::new("smg_x"), Arc::new(net)).unwrap();
    let component = SanMateoComponent::with_caller(Arc::new(client));
    for (method, retry) in [("GET", true), ("POST", false)] {
        let to = format!("san-mateo:keyed?method={method}&path=/v1/items");
        let camel = start_with(component.clone(), &to).await.unwrap();
        let err = send(&camel, Message::default()).await.unwrap_err();
        stop(camel).await;
        assert_eq!(harvest_retryable(&err), retry, "{method}: {err:?}");
    }
}

/// Returns the goal and the intent of the newest entry of the call log.
async fn logged_purpose(g: &Granted) -> (Option<String>, Option<String>) {
    let calls = g.h.san.grant_calls("dev", g.grant.id, 1).await.unwrap();
    (calls[0].goal.clone(), calls[0].intent.clone())
}

fn purpose_headers() -> Message {
    let mut msg = Message::default();
    msg.set_header(HEADER_GOAL, "header goal");
    msg.set_header(HEADER_INTENT, "header intent: 週報");
    msg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_goal_and_the_intent_reach_the_call_log() {
    let some = |g: &str, i: &str| (Some(g.to_owned()), Some(i.to_owned()));
    let from_uri = "&goal=sync%20the%20items&intent=read%20page%201";
    for mode in MODES {
        let g = granted(
            mode,
            GrantSpec {
                require_purpose: true,
                ..spec()
            },
        )
        .await;
        g.h.http.reply(
            "GET",
            &format!("{KEYED_API}/v1/items"),
            json_reply(200, &json!([])),
        );
        for (extra, message, want) in [
            (
                from_uri,
                Message::default(),
                some("sync the items", "read page 1"),
            ),
            // A header fills a text that the URI does not set.
            (
                "",
                purpose_headers(),
                some("header goal", "header intent: 週報"),
            ),
            (
                "&goal=sync%20the%20items",
                purpose_headers(),
                some("sync the items", "header intent: 週報"),
            ),
            // A header replaces a text of the URI only with the opt-in.
            (
                from_uri,
                purpose_headers(),
                some("sync the items", "read page 1"),
            ),
            (
                &format!("{from_uri}&allowHeaderOverrides=true"),
                purpose_headers(),
                some("header goal", "header intent: 週報"),
            ),
        ] {
            let to = format!("san-mateo:keyed?path=/v1/items{extra}");
            send_once(&g, &to, message).await.unwrap();
            assert_eq!(logged_purpose(&g).await, want, "{mode:?} {to}");
        }
        let sent = g.h.http.requests();
        assert!(
            !format!("{sent:?}").contains("header goal"),
            "{mode:?}: the goal never goes upstream"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_purpose_header_fails_before_the_call() {
    let to = "san-mateo:keyed?path=/v1/items";
    for (name, value) in [
        (HEADER_GOAL, json!("a\nfake log line")),
        (HEADER_INTENT, json!("i".repeat(256))),
        (HEADER_GOAL, json!({"a": 1})),
    ] {
        let mut msg = Message::default();
        msg.set_header(name, value);
        let err = same_error(spec(), to, msg).await;
        assert!(matches!(err, CamelError::ValidationError(_)), "{err:?}");
        assert!(!err.to_string().contains("fake log line"), "{err}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_header_cannot_pick_the_tenant() {
    let g = granted(Mode::Embedded, spec()).await;
    let url = format!("{KEYED_API}/v1/items");
    g.h.http.reply("GET", &url, json_reply(200, &json!([])));
    let with_header = || {
        let mut msg = Message::default();
        msg.set_header(HEADER_CONNECTION_ID, "k1");
        msg
    };
    // With no opt-in, the header has no effect, as on a service endpoint.
    send_once(&g, "san-mateo:keyed?path=/v1/items", with_header())
        .await
        .unwrap();
    let sent = g.h.http.requests_to(&url);
    assert_eq!(sent[0].header_value("x-api-key"), Some("user-key"));
    // With the opt-in, the route asks for a value that a grant cannot use.
    let err = send_once(
        &g,
        "san-mateo:keyed?path=/v1/items&allowHeaderOverrides=true",
        with_header(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, CamelError::ValidationError(_)), "{err:?}");
    assert!(err.to_string().contains(HEADER_CONNECTION_ID), "{err}");
    assert_eq!(g.h.http.requests_to(&url).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_that_a_grant_picks_fail_at_route_start() {
    let g = granted(Mode::Embedded, spec()).await;
    let component = || SanMateoComponent::with_caller(g.caller.clone());
    for (component, uri, needle) in [
        (
            component(),
            "san-mateo:keyed?connectionId=k1&path=/x",
            "connectionId",
        ),
        (
            component(),
            "san-mateo:keyed?environment=dev&path=/x",
            "environment",
        ),
        (
            component(),
            "san-mateo:keyed?baseUrlOverride=https://a.example.com&path=/x",
            "baseUrlOverride",
        ),
        (
            component(),
            "san-mateo:keyed?operation=webhook",
            "operation=webhook",
        ),
        (
            component().environment("dev"),
            "san-mateo:keyed?path=/x",
            "environment",
        ),
    ] {
        let err = component
            .create_endpoint(uri, &NoOpComponentContext)
            .err()
            .unwrap_or_else(|| panic!("{uri} must fail"));
        assert!(err.to_string().contains(needle), "{uri}: {err}");
        assert!(!harvest_retryable(&err), "{uri}: {err:?}");
        let err = start_with(component, uri)
            .await
            .err()
            .unwrap_or_else(|| panic!("{uri} must fail at route start"));
        assert!(err.to_string().contains(needle), "{uri}: {err}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_endpoint_refuses_a_purpose() {
    let h = harness().await;
    let component = SanMateoComponent::new(h.san).environment("dev");
    for uri in [
        "san-mateo:keyed?connectionId=k1&path=/x&goal=g",
        "san-mateo:keyed?connectionId=k1&path=/x&intent=i",
        "san-mateo:keyed?operation=webhook&goal=g",
    ] {
        let err = component.endpoint_options(uri).unwrap_err();
        assert!(matches!(err, CamelError::InvalidUri(_)), "{uri}: {err:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_can_hold_a_narrowed_grant() {
    for mode in MODES {
        let mut g = granted(mode, spec()).await;
        g.h.http.reply(
            "GET",
            &format!("{KEYED_API}/v1/items"),
            json_reply(200, &json!([])),
        );
        g.caller = g
            .caller
            .narrow(NarrowSpec {
                max_uses: Some(1),
                ..NarrowSpec::default()
            })
            .await
            .unwrap();
        let to = "san-mateo:keyed?path=/v1/items";
        send_once(&g, to, Message::default()).await.unwrap();
        let err = send_once(&g, to, Message::default()).await.unwrap_err();
        assert!(
            err.to_string().contains("grant_exhausted"),
            "{mode:?}: {err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_debug_text_has_no_token() {
    for mode in MODES {
        let g = granted(mode, spec()).await;
        let debug = format!("{:?}", SanMateoComponent::with_caller(g.caller.clone()));
        assert!(debug.contains("ProviderCaller"), "{mode:?}");
        assert!(
            !debug.contains("smg_"),
            "{mode:?}: the token is in the text"
        );
    }
}
