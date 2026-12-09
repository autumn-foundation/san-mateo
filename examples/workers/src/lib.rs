//! San Mateo in a Cloudflare Worker (ADR 0029).
//!
//! The Worker sends each request to one Durable Object. The object keeps
//! the store in its SQLite and runs the San Mateo API. Its alarm runs the
//! background tick: token refresh, syncs and the session purge.
//!
//! - The key ring comes from the secret `SAN_MATEO_KEY`, never from the
//!   database. A copy of the data without the key gives no token.
//! - The secret key of the environment comes from `SAN_MATEO_SECRET_KEY`.
//! - Outbound calls use `fetch`. The Worker does the TLS.

// A Worker has one thread. Its futures hold JS values, so none is `Send`.
#![expect(clippy::future_not_send, reason = "a Worker runs on one thread")]

use std::cell::OnceCell;
use std::sync::Arc;
use std::time::Duration;

use san_mateo::{BackgroundSettings, EnvironmentConfig, KeyRing, SanMateo};
use san_mateo_workers::{DoExec, DoStore, FetchTransport, WorkerRuntime};
use tower::ServiceExt as _;
use worker::{
    DurableObject, Env, Headers, Request, Response, Result, State, durable_object, event,
};

/// The name of the one object. A deployment with more environments can
/// keep one object for each.
const OBJECT: &str = "san-mateo";

/// The time between two background ticks.
const TICK: Duration = Duration::from_secs(30);

/// Sends each request to the object.
#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: worker::Context) -> Result<Response> {
    env.durable_object("SAN_MATEO")?
        .get_by_name(OBJECT)?
        .fetch_with_request(req)
        .await
}

/// The object that holds San Mateo.
#[durable_object]
pub struct SanMateoObject {
    state: State,
    env: Env,
    store: DoStore,
    san: OnceCell<SanMateo>,
}

fn err(e: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(e.to_string())
}

impl SanMateoObject {
    /// Builds the service at the first request. The secrets are read
    /// then, not in `new`, so a missing secret gives an error reply.
    fn san(&self) -> Result<&SanMateo> {
        if let Some(san) = self.san.get() {
            return Ok(san);
        }
        let key = self.env.secret("SAN_MATEO_KEY")?.to_string();
        let secret = self.env.secret("SAN_MATEO_SECRET_KEY")?.to_string();
        let url = self.env.var("SAN_MATEO_SERVER_URL")?.to_string();
        let san = SanMateo::builder()
            .server_url(url)
            .environment(EnvironmentConfig::new("prod", secret))
            .key_ring(KeyRing::from_base64("k1", &key).map_err(err)?)
            .store(Arc::new(self.store.clone()))
            .transport(Arc::new(FetchTransport::default()))
            .runtime(Arc::new(WorkerRuntime))
            .build()
            .map_err(err)?;
        Ok(self.san.get_or_init(|| san))
    }

    /// Arms the alarm for the next tick, when none is set.
    async fn arm(&self) -> Result<()> {
        let storage = self.state.storage();
        if storage.get_alarm().await?.is_none() {
            storage.set_alarm(TICK).await?;
        }
        Ok(())
    }

    /// Runs one request through the axum router of San Mateo.
    async fn serve(&self, mut req: Request) -> Result<Response> {
        let san = self.san()?.clone();
        let url = req.url()?;
        let target = url
            .query()
            .map_or_else(|| url.path().to_owned(), |q| format!("{}?{q}", url.path()));
        let mut builder = http::Request::builder()
            .method(req.method().as_ref())
            .uri(target);
        for (k, v) in req.headers() {
            builder = builder.header(k, v);
        }
        let body = req.bytes().await?;
        let request = builder.body(axum::body::Body::from(body)).map_err(err)?;
        let reply = san_mateo::api::router(san.clone())
            .oneshot(request)
            .await
            .map_err(err)?;
        let (parts, body) = reply.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.map_err(err)?;
        let headers = Headers::new();
        for (k, v) in &parts.headers {
            if let Ok(v) = v.to_str() {
                headers.append(k.as_str(), v)?;
            }
        }
        // Webhook deliveries and other tasks end after the reply.
        self.state.wait_until(async move {
            san.flush_within(Duration::from_secs(25)).await;
        });
        Ok(Response::from_bytes(bytes.to_vec())?
            .with_status(parts.status.as_u16())
            .with_headers(headers))
    }
}

impl DurableObject for SanMateoObject {
    fn new(state: State, env: Env) -> Self {
        let store = DoStore::new(Arc::new(DoExec::new(&state.storage())));
        // No other event runs until the schema is up to date.
        let migrate = store.clone();
        let _migrated = state.block_concurrency_while(async move {
            migrate.migrate().await.map_err(err)?;
            Ok(())
        });
        Self {
            state,
            env,
            store,
            san: OnceCell::new(),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.arm().await?;
        #[cfg(feature = "conformance")]
        if req.path() == "/__conformance" {
            return conformance(self.store.clone()).await;
        }
        self.serve(req).await
    }

    async fn alarm(&self) -> Result<Response> {
        let san = self.san()?;
        san.background_tick(BackgroundSettings {
            tick: TICK,
            ..BackgroundSettings::default()
        })
        .await;
        san.flush_within(Duration::from_secs(25)).await;
        self.state.storage().set_alarm(TICK).await?;
        Response::ok("tick")
    }
}

/// Runs the store conformance suite on the storage of this object. A
/// failed check panics, and the Worker gives an error reply.
#[cfg(feature = "conformance")]
async fn conformance(store: DoStore) -> Result<Response> {
    let store: Arc<dyn san_mateo::Store> = Arc::new(store);
    san_mateo::store::conformance::run_all(|| {
        let s = Arc::clone(&store);
        async move { s }
    })
    .await;
    Response::ok("ok")
}
