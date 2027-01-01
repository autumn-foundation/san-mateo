//! The sync schedule workload, for a profiler.
//!
//! A server with syncs does this work all day, also when no sync is due.
//! One call of the workload is:
//!
//! 1. `SanMateo::background_tick`: the refresh sweep, the sync scheduler and
//!    the session purge. The server runs it each 30 seconds.
//! 2. `GET /sync/status` for the integration, through the REST router: the
//!    poll of a monitor.
//!
//! The store is a `MemoryStore` with 500 `OAuth2` connections of one
//! integration. Three hourly syncs are registered for it. Each ran one time
//! for each connection before the measured calls, so no sync is due and no
//! token expires soon. `SAN_MATEO_BENCH_SIZE` changes the number of
//! connections.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 10). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench sync_schedule --calls 10
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::Request;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::functions::{SyncContext, SyncFunction, SyncSpec};
use san_mateo::service::BackgroundSettings;
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, Registry, SanMateo, Secret,
};
use serde_json::{Map, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
/// The syncs of the integration, each with its model.
const SYNCS: [(&str, &str); 3] = [
    ("contacts", "Contact"),
    ("companies", "Company"),
    ("deals", "Deal"),
];

const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    proxy:
        base_url: https://api.crm.example.com
    docs: https://crm.example.com/docs
";

/// The number of sync runs.
static RUNS: AtomicUsize = AtomicUsize::new(0);

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// An hourly sync that only counts its runs.
struct Hourly {
    name: &'static str,
    model: &'static str,
}

#[async_trait]
impl SyncFunction for Hourly {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: self.name.to_owned(),
            integration: "crm".to_owned(),
            models: vec![self.model.to_owned()],
            frequency: Duration::from_secs(3_600),
            auto_start: true,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> san_mateo::Result<()> {
        RUNS.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn connection(i: usize) -> ImportConnection {
    ImportConnection {
        connection_id: Some(format!("conn-{i:05}")),
        provider_config_key: "crm".to_owned(),
        credentials: Credentials::OAuth2(OAuth2Credentials {
            access_token: Secret::new(format!("at-{i}")),
            refresh_token: Some(Secret::new(format!("rt-{i}"))),
            expires_at: Some(chrono::Utc::now() + chrono::Duration::days(30)),
            raw: json!({"token_type": "bearer"}),
        }),
        connection_config: Map::new(),
        metadata: Map::new(),
        tags: BTreeMap::new(),
        end_user: None,
        webhook_url_override: None,
    }
}

async fn service(size: usize) -> SanMateo {
    let registry = SYNCS.iter().fold(Registry::new(), |r, &(name, model)| {
        r.sync(Hourly { name, model })
    });
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .registry(registry)
        .build()
        .unwrap();
    san.create_integration(
        "dev",
        NewIntegration {
            unique_key: "crm".to_owned(),
            provider: "crm".to_owned(),
            client_id: Some("crm-client".to_owned()),
            client_secret: Some(Secret::new("crm-secret")),
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    for i in 0..size {
        san.import_connection("dev", connection(i)).await.unwrap();
    }
    san
}

/// Reads the status of each sync. Gives the length of the reply.
async fn status(app: axum::Router) -> usize {
    let req = Request::builder()
        .uri("/sync/status?provider_config_key=crm&syncs=*")
        .header("authorization", format!("Bearer {SECRET}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the status read must succeed");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .len()
}

fn main() {
    let calls = env_number("SAN_MATEO_BENCH_CALLS", 10);
    let size = env_number("SAN_MATEO_BENCH_SIZE", 500);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let san = service(size).await;
        let first = san.run_due_syncs().await.unwrap();
        let pairs = size * SYNCS.len();
        assert_eq!(first.len(), pairs, "the setup runs each sync");
        let app = san_mateo::api::router(san.clone());
        let mut bytes = 0;
        for _ in 0..calls {
            san.background_tick(BackgroundSettings::default()).await;
            bytes += status(app.clone()).await;
        }
        san.flush().await;
        assert_eq!(
            RUNS.load(Ordering::Relaxed),
            pairs,
            "no sync is due in a measured call"
        );
        println!("sync_schedule: {calls} calls of {size} connections, {bytes} body bytes");
    });
}
