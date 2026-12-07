//! The remote client and the grant caller: one trait for an embedded and a
//! hosted San Mateo.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::Request;
use common::*;
use san_mateo::caller::{GrantCaller, ProviderCaller, RemoteClient};
use san_mateo::store::GrantIntegration;
use san_mateo::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use san_mateo::{Error, GrantSpec, NarrowSpec, ProxyRequest, RemoteSettings, Secret};
use serde_json::json;
use tower::ServiceExt as _;

const NOTES: &str = "https://api.crm.example.com/v3/notes";
const REMOTE: &str = "https://sm.example.com/base";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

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

fn in_process(h: &Harness) -> Arc<InProcess> {
    Arc::new(InProcess {
        app: san_mateo::api::router(h.san.clone()),
        seen: std::sync::Mutex::new(Vec::new()),
    })
}

async fn grant(h: &Harness, write: bool, max_uses: Option<u64>) -> Secret {
    connect_crm(h, "at-1", None, None).await;
    h.san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "agent".into(),
                end_user_id: end_user().id,
                integrations: vec![GrantIntegration {
                    key: "crm".into(),
                    write,
                }],
                expires_in_ms: DAY_MS,
                max_uses,
            },
        )
        .await
        .unwrap()
        .token
}

fn read_notes() -> ProxyRequest {
    ProxyRequest::get("/v3/notes")
        .header("x-trace", "t-1")
        .query("limit", "5")
}

/// Runs the same checks on a local and a remote caller.
async fn same_answers(h: &Harness, caller: &dyn ProviderCaller) {
    h.http.reply(
        "GET",
        &format!("{NOTES}?limit=5"),
        HttpResponse::json(200, &json!([{"id": 1}])),
    );
    let reply = caller.call("crm", read_notes()).await.unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.json::<serde_json::Value>().unwrap(),
        json!([{"id": 1}])
    );
    let sent = h.http.requests_to(&format!("{NOTES}?limit=5"));
    let last = sent.last().unwrap();
    assert!(last.headers.contains(&("x-trace".into(), "t-1".into())));
    assert!(
        last.headers
            .contains(&("authorization".into(), "Bearer at-1".into()))
    );

    // A provider error is a reply, not an error.
    h.http.reply(
        "GET",
        &format!("{NOTES}?limit=5"),
        HttpResponse::json(404, &json!({"message": "gone"})),
    );
    let reply = caller.call("crm", read_notes()).await.unwrap();
    assert_eq!(reply.status, 404);

    // A provider cannot fake a refusal of San Mateo.
    let mut fake = HttpResponse::json(403, &json!({"error": {"code": "grant_revoked"}}));
    fake.headers
        .push(("san-mateo-error".into(), "grant_revoked".into()));
    h.http.reply("GET", &format!("{NOTES}?limit=5"), fake);
    let reply = caller.call("crm", read_notes()).await.unwrap();
    assert_eq!(reply.status, 403);

    // A refusal of San Mateo is an error with its kind.
    let e = caller
        .call("crm", ProxyRequest::new("POST", "/v3/notes"))
        .await
        .unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(san_mateo::policy::GRANT_READ_ONLY)),
        "{e}"
    );
    let e = caller.call("other", read_notes()).await.unwrap_err();
    // Another end user and a missing integration look the same.
    assert_eq!(e.code(), "unknown_provider_config", "{e}");

    // A child grant narrows, and its caller calls with the child token.
    let child = caller
        .narrow(NarrowSpec {
            max_uses: Some(0),
            ..NarrowSpec::default()
        })
        .await
        .unwrap();
    assert!(child.token().expose().starts_with("smg_"));
    assert_ne!(child.token().expose(), caller.token().expose());
    let e = child.call("crm", read_notes()).await.unwrap_err();
    assert!(
        matches!(e, Error::GrantRefused(san_mateo::policy::GRANT_EXHAUSTED)),
        "{e}"
    );
}

#[tokio::test]
async fn a_grant_caller_calls_in_process() {
    let h = ready().await;
    let token = grant(&h, false, None).await;
    let caller = GrantCaller::new(h.san.clone(), token);
    same_answers(&h, &caller).await;
}

#[tokio::test]
async fn a_remote_client_gives_the_same_answers() {
    let h = ready().await;
    let token = grant(&h, false, None).await;
    let net = in_process(&h);
    let client = RemoteClient::new(REMOTE, token.clone(), net.clone()).unwrap();
    same_answers(&h, &client).await;

    let first = net.seen.lock().unwrap()[0].clone();
    assert_eq!(first.method, "GET");
    assert_eq!(
        first.url,
        format!("{REMOTE}/grant/proxy/crm/v3/notes?limit=5")
    );
    assert!(
        first
            .headers
            .contains(&("authorization".into(), format!("Bearer {}", token.expose())))
    );
    assert!(
        first
            .headers
            .contains(&("san-mateo-proxy-x-trace".into(), "t-1".into()))
    );
}

#[tokio::test]
async fn a_remote_client_sends_the_body_and_the_retry_settings() {
    let h = ready().await;
    let token = grant(&h, true, None).await;
    let net = in_process(&h);
    let client = RemoteClient::new(REMOTE, token, net.clone()).unwrap();
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 2})));
    let mut req = ProxyRequest::new("POST", "/v3/notes");
    req.headers
        .push(("content-type".into(), "application/json".into()));
    req.body = br#"{"text":"hi"}"#.to_vec();
    req.retries = 2;
    req.retry_on = vec![429, 503];
    let reply = client.call("crm", req).await.unwrap();
    assert_eq!(reply.status, 201);
    let sent = net.seen.lock().unwrap()[0].clone();
    assert_eq!(sent.body, br#"{"text":"hi"}"#);
    assert!(sent.headers.contains(&("retries".into(), "2".into())));
    assert!(
        sent.headers
            .contains(&("retry-on".into(), "429,503".into()))
    );
    assert!(
        sent.headers
            .contains(&("content-type".into(), "application/json".into()))
    );
    let upstream = h.http.requests_to(NOTES);
    assert_eq!(upstream[0].body, br#"{"text":"hi"}"#);
}

#[tokio::test]
async fn a_remote_client_refuses_what_a_grant_cannot_carry() {
    let h = ready().await;
    let net = in_process(&h);
    let client = RemoteClient::new(REMOTE, Secret::new("smg_x"), net.clone()).unwrap();
    let mut req = read_notes();
    req.base_url_override = Some("https://evil.example.com".into());
    assert!(matches!(
        client.call("crm", req).await,
        Err(Error::Invalid(_))
    ));
    for endpoint in ["v3/notes", "//evil.example.com/x", ""] {
        let r = ProxyRequest::new("GET", endpoint);
        assert!(
            matches!(client.call("crm", r).await, Err(Error::Invalid(_))),
            "{endpoint}"
        );
    }
    for key in ["", "a/b", "../x", "a b"] {
        assert!(
            matches!(client.call(key, read_notes()).await, Err(Error::Invalid(_))),
            "{key}"
        );
    }
    assert!(net.seen.lock().unwrap().is_empty());

    // A wrong token is a San Mateo refusal, not a provider reply.
    let e = client.call("crm", read_notes()).await.unwrap_err();
    assert!(
        matches!(e, Error::Unauthorized(_) | Error::UnknownGrant(_)),
        "{e}"
    );
}

#[tokio::test]
async fn a_remote_client_checks_its_url_and_reads_its_settings() {
    let net: Arc<dyn HttpTransport> = Arc::new(san_mateo::MemoryTransport::new());
    for url in [
        "http://sm.example.com",
        "not a url",
        "https://u:p@sm.example.com",
    ] {
        assert!(
            RemoteClient::new(url, Secret::new("smg_x"), net.clone()).is_err(),
            "{url}"
        );
    }
    let settings = RemoteSettings {
        url: "https://sm.example.com/".into(),
        token_env: "SM_TOKEN".into(),
    };
    let e = RemoteClient::from_settings(&settings, |_| None, net.clone()).unwrap_err();
    assert!(e.to_string().contains("SM_TOKEN"));
    let c = RemoteClient::from_settings(
        &settings,
        |k| (k == "SM_TOKEN").then(|| "smg_abc".into()),
        net,
    )
    .unwrap();
    assert_eq!(c.token().expose(), "smg_abc");
    assert!(!format!("{c:?}").contains("smg_abc"));
}

#[tokio::test]
async fn a_transport_failure_is_an_upstream_error() {
    let net = Arc::new(san_mateo::MemoryTransport::new());
    net.fail(
        "GET",
        &format!("{REMOTE}/grant/proxy/crm/v3/notes?limit=5"),
        TransportError::Timeout,
    );
    let client = RemoteClient::new(REMOTE, Secret::new("smg_x"), net).unwrap();
    let e = client.call("crm", read_notes()).await.unwrap_err();
    assert!(matches!(e, Error::Upstream(_)), "{e}");
}
