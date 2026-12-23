//! A call of the remote client stays on the proxy route of its integration.
//!
//! The endpoint of a call comes from an agent, so it is untrusted text. The
//! agent does not hold the grant token: the app holds it, in the
//! `RemoteClient`. An HTTP client resolves the `..` segments of a URL before
//! it sends it. These tests use the real `ReqwestTransport` and a real
//! socket, so the server sees the path that a hosted San Mateo sees.
//!
//! A failure message names the endpoint only, never a reply: a reply can
//! hold a grant token.

#![cfg(feature = "native")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::Router;
use axum::routing::any;
use common::*;
use san_mateo::caller::{ProviderCaller, RemoteClient};
use san_mateo::store::GrantIntegration;
use san_mateo::transport::{
    HttpRequest, HttpResponse, HttpTransport, ReqwestTransport, TransportConfig, TransportError,
};
use san_mateo::{Error, GrantSpec, ProxyRequest, Secret};
use serde_json::json;
use uuid::Uuid;

/// The origin of the remote. `RemoteClient` takes `https` only.
const ORIGIN: &str = "https://sm.example.com";
/// An app that mounts San Mateo under a prefix.
const REMOTE: &str = "https://sm.example.com/base";
const NOTES: &str = "https://api.crm.example.com/v3/notes";

/// Sends each request of the remote client over a socket, with the real
/// transport. It changes the origin only.
struct Wire {
    inner: ReqwestTransport,
    server: String,
}

#[async_trait]
impl HttpTransport for Wire {
    async fn send(&self, mut request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let rest = request.url.strip_prefix(ORIGIN).unwrap();
        request.url = format!("{}{rest}", self.server);
        self.inner.send(request).await
    }
}

struct Hosted {
    h: Harness,
    client: RemoteClient,
    grant_id: Uuid,
    /// The calls to a route of the host app, outside San Mateo.
    host_app: Arc<AtomicUsize>,
}

/// A San Mateo under `/base` of an app, and a client with a write grant on
/// `crm` and `open`. The end user has a connection to `crm`.
async fn hosted() -> Hosted {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let created = h
        .san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "agent".into(),
                end_user_id: end_user().id,
                integrations: ["crm", "open"]
                    .map(|key| GrantIntegration {
                        key: key.into(),
                        write: true,
                    })
                    .to_vec(),
                expires_in_ms: 60 * 60 * 1000,
                max_uses: None,
                require_purpose: false,
                approval: san_mateo::store::ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let host_app = Arc::new(AtomicUsize::new(0));
    let hits = host_app.clone();
    let app = Router::new()
        .route(
            "/internal",
            any(move || {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    "host app"
                }
            }),
        )
        .nest("/base", san_mateo::api::router(h.san.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let wire = Wire {
        inner: ReqwestTransport::new(TransportConfig::default()).unwrap(),
        server,
    };
    let token: Secret = created.token;
    Hosted {
        client: RemoteClient::new(REMOTE, token, Arc::new(wire)).unwrap(),
        grant_id: created.grant.id,
        h,
        host_app,
    }
}

/// The spellings of three parent segments that a URL parser resolves.
const UP_3: [&str; 5] = [
    "/../../..",
    "/%2e%2e/%2E%2E/.%2e",
    "/x/../../../..",
    r"/..\..\..",
    "/.\t./.\n./..",
];

#[tokio::test]
async fn an_endpoint_cannot_read_a_new_grant_token() {
    let t = hosted().await;
    for up in UP_3 {
        let request = ProxyRequest::new("POST", format!("{up}/grants/narrow")).json(&json!({}));
        let got = t.client.call("crm", request).await;
        let leaked = got
            .as_ref()
            .is_ok_and(|r| String::from_utf8_lossy(&r.body).contains("smg_"));
        assert!(!leaked, "{up:?}: the reply holds a grant token");
        assert!(matches!(got, Err(Error::Invalid(_))), "{up:?}: was sent");
    }
    let grants = t.h.san.list_grants("dev").await.unwrap();
    assert_eq!(grants.len(), 1, "a call made a child grant");
}

#[tokio::test]
async fn an_endpoint_cannot_release_the_grant() {
    let t = hosted().await;
    let request = ProxyRequest::new("POST", "/../../../grant/release").json(&json!({}));
    let got = t.client.call("crm", request).await;
    let grants = t.h.san.list_grants("dev").await.unwrap();
    let grant = grants.iter().find(|g| g.id == t.grant_id).unwrap();
    assert!(
        grant.revoked_at.is_none(),
        "a provider call ended the grant"
    );
    assert!(matches!(got, Err(Error::Invalid(_))), "was sent");
}

#[tokio::test]
async fn an_endpoint_cannot_leave_san_mateo() {
    let t = hosted().await;
    let request = ProxyRequest::get("/../../../../internal");
    let got = t.client.call("crm", request).await;
    assert_eq!(t.host_app.load(Ordering::SeqCst), 0, "the host app got it");
    assert!(matches!(got, Err(Error::Invalid(_))), "was sent");
}

#[tokio::test]
async fn an_endpoint_cannot_name_another_integration() {
    let t = hosted().await;
    // `crm-2` starts with the text `crm`, but it is another key.
    for endpoint in ["/../open/v1/items", "/../crm-2/v1/items", "/.."] {
        let got = t.client.call("crm", ProxyRequest::get(endpoint)).await;
        assert!(matches!(got, Err(Error::Invalid(_))), "{endpoint}: sent");
    }
    // The key itself is not a parent segment.
    for (key, endpoint) in [("..", "/release"), (".", "/crm/v3/notes")] {
        let got = t.client.call(key, ProxyRequest::get(endpoint)).await;
        assert!(matches!(got, Err(Error::Invalid(_))), "{key}: sent");
    }
}

#[tokio::test]
async fn an_endpoint_below_the_integration_still_works() {
    let t = hosted().await;
    t.h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([{"id": 1}])));
    for endpoint in ["/v3/notes", "/v3/x/../notes", "/../crm/v3/notes"] {
        let got = t.client.call("crm", ProxyRequest::get(endpoint)).await;
        assert_eq!(got.map(|r| r.status), Ok(200), "{endpoint}");
    }
    // Dots in the query are text.
    let url = format!("{NOTES}?path=/../../..");
    t.h.http
        .reply("GET", &url, HttpResponse::json(200, &json!([])));
    let got = t
        .client
        .call("crm", ProxyRequest::get("/v3/notes?path=/../../.."))
        .await;
    assert_eq!(got.map(|r| r.status), Ok(200));
}
