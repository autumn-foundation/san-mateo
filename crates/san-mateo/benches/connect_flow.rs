//! The connect flow workload, for a profiler.
//!
//! An end user connects a Zendesk account. Each call of the workload is one
//! full flow through the REST router, as the backend and the browser do it:
//!
//! 1. `POST /connect/sessions`: the backend makes a connect session.
//! 2. `GET /connect`: the browser shows the connect page. The session allows
//!    four integrations.
//! 3. `GET /oauth/connect/zendesk`: the form sends the subdomain of the end
//!    user, and the browser goes to the provider.
//! 4. `GET /oauth/callback`: the browser comes back with the code and the
//!    flow cookie. San Mateo exchanges the code, seals the tokens, saves the
//!    connection and sends the signed `auth` event to the backend.
//!
//! The providers come from the built-in catalog. The transport is a fake with
//! no I/O.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` flows (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench connect_flow --calls 100
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderMap, Request, Response, header};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    Catalog, EnvironmentConfig, HttpTransport, KeyRing, MemoryStore, NewIntegration, SanMateo,
    Secret, WebhookSettings,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
const BACKEND: &str = "https://backend.example.com/hooks/san-mateo";
const INTEGRATIONS: [&str; 4] = ["zendesk", "github", "salesforce", "sentry"];

/// The fake network: the token endpoint of the provider and the backend.
#[derive(Default)]
struct Network {
    tokens: AtomicUsize,
    events: AtomicUsize,
}

#[async_trait]
impl HttpTransport for Network {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if request.url == BACKEND {
            self.events.fetch_add(1, Ordering::Relaxed);
            return Ok(HttpResponse::json(200, &json!({"ok": true})));
        }
        self.tokens.fetch_add(1, Ordering::Relaxed);
        Ok(HttpResponse::json(
            200,
            &json!({
                "access_token": "at-bench-0123456789abcdef0123456789abcdef",
                "refresh_token": "rt-bench-0123456789abcdef0123456789abcdef",
                "token_type": "bearer",
                "scope": "read",
                "expires_in": 1_800,
                "refresh_token_expires_in": 7_776_000,
            }),
        ))
    }
}

async fn service(network: Arc<Network>) -> SanMateo {
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = WebhookSettings {
        primary_url: Some(BACKEND.to_owned()),
        signing_secret: Some(Secret::new(rand::random::<u128>().to_string())),
        retries: 0,
        ..WebhookSettings::default()
    };
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(dev)
        .catalog(Catalog::builtin().unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(network)
        .build()
        .unwrap();
    for key in INTEGRATIONS {
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: key.to_owned(),
                provider: key.to_owned(),
                client_id: Some(format!("{key}-client")),
                client_secret: Some(Secret::new(rand::random::<u128>().to_string())),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    san
}

async fn send(app: &axum::Router, request: Request<Body>, status: u16) -> Response<Body> {
    let res = app.clone().oneshot(request).await.unwrap();
    assert_eq!(res.status(), status, "a step of the flow failed");
    res
}

fn get(uri: String) -> axum::http::request::Builder {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header("accept", "text/html")
}

async fn body(res: Response<Body>) -> axum::body::Bytes {
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
}

/// Reads the state of the provider URL and the flow cookie, as a browser
/// keeps them until the callback.
fn state_and_cookie(headers: &HeaderMap) -> (String, String) {
    let text = |name| headers[name].to_str().unwrap();
    let url = url::Url::parse(text(header::LOCATION)).unwrap();
    let state = url.query_pairs().find(|(k, _)| k == "state").unwrap().1;
    let cookie = text(header::SET_COOKIE).split(';').next().unwrap();
    (state.into_owned(), cookie.to_owned())
}

/// One end user connects one account. Returns the bytes of the pages.
async fn flow(app: &axum::Router, n: usize) -> usize {
    let session = json!({
        "end_user": {"id": format!("user-{n}"), "email": format!("user{n}@example.com")},
        "allowed_integrations": INTEGRATIONS,
    });
    let request = Request::builder()
        .method("POST")
        .uri("/connect/sessions")
        .header("authorization", format!("Bearer {SECRET}"))
        .header("content-type", "application/json")
        .body(Body::from(session.to_string()))
        .unwrap();
    let created: Value =
        serde_json::from_slice(&body(send(app, request, 201).await).await).unwrap();
    let token = created["data"]["token"].as_str().unwrap();

    let request = get(format!("/connect?session_token={token}"));
    let page = body(send(app, request.body(Body::empty()).unwrap(), 200).await).await;

    let request = get(format!(
        "/oauth/connect/zendesk?session_token={token}&params%5Bsubdomain%5D=acme-{n}"
    ));
    let started = send(app, request.body(Body::empty()).unwrap(), 302).await;
    let (state, cookie) = state_and_cookie(started.headers());

    let request = get(format!(
        "/oauth/callback?code=0123456789abcdef&state={state}"
    ))
    .header("cookie", cookie);
    let done = body(send(app, request.body(Body::empty()).unwrap(), 200).await).await;
    page.len() + done.len()
}

fn main() {
    let calls: usize = std::env::var("SAN_MATEO_BENCH_CALLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let network = Arc::new(Network::default());
        let san = service(network.clone()).await;
        let app = san_mateo::api::router(san.clone());
        let mut bytes = 0;
        for n in 0..calls {
            bytes += flow(&app, n).await;
            san.flush().await;
        }
        assert_eq!(network.tokens.load(Ordering::Relaxed), calls);
        assert_eq!(network.events.load(Ordering::Relaxed), calls);
        println!("connect_flow: {calls} flows, {bytes} page bytes");
    });
}

/// The key ring key, random for each process. `CodeQL`
/// (`rust/hard-coded-cryptographic-value`) reports a key in the source.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
