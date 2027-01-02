//! The token refresh workload, for a profiler.
//!
//! San Mateo keeps each `OAuth2` token fresh. The background loop calls
//! `SanMateo::background_tick`, and the tick refreshes the tokens that
//! expire soon. Each call of the workload is one tick that finds 100
//! connections due (`SAN_MATEO_BENCH_SIZE` changes the count, up to the
//! batch of the sweep). For each one it takes the lease, sends the token
//! request, seals the new credentials and stores them.
//!
//! The providers come from the built-in catalog: one third Google, one
//! third `HubSpot` and one third Microsoft. The fake token endpoint gives
//! tokens as long as those of the real provider: about 220 characters,
//! about 300 characters, and a JWT of about 1,800 characters with a refresh
//! token of about 1,200. Each token lives for one hour. The clock is manual
//! and goes 56 minutes ahead before each call. The store is a
//! `MemoryStore`, and the transport does no I/O.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench token_refresh --calls 10
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use san_mateo::clock::{Clock, ManualClock};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    BackgroundSettings, Catalog, Credentials, EnvironmentConfig, HttpTransport, ImportConnection,
    KeyRing, MemoryStore, NewIntegration, SanMateo, Secret,
};
use serde_json::{Map, Value, json};

const CONNECTIONS: usize = 100;

/// The provider, the host of its token endpoint, and the lengths of its
/// access token and its refresh token.
const PROVIDERS: [(&str, &str, usize, usize); 3] = [
    ("google", "oauth2.googleapis.com", 220, 103),
    ("hubspot", "api.hubapi.com", 300, 36),
    ("microsoft", "login.microsoftonline.com", 1_800, 1_200),
];

/// Reads a number from the variable `name`.
fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A text of `len` characters that is different for each `n`.
fn token(n: usize, len: usize) -> String {
    format!("{n:08}-").chars().cycle().take(len).collect()
}

/// The body of a token reply.
fn reply(n: usize, access: usize, refresh: usize) -> Value {
    json!({
        "access_token": token(n, access),
        "refresh_token": token(n + 1, refresh),
        "token_type": "Bearer",
        "scope": "openid email profile offline_access",
        "expires_in": 3_600,
    })
}

/// The fake token endpoints.
#[derive(Default)]
struct Endpoints(AtomicUsize);

#[async_trait]
impl HttpTransport for Endpoints {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let (_, _, access, refresh) = PROVIDERS
            .into_iter()
            .find(|(_, host, ..)| request.url.contains(host))
            .expect("a token endpoint of the workload");
        Ok(HttpResponse::json(200, &reply(n, access, refresh)))
    }
}

fn connection(i: usize, now: DateTime<Utc>) -> ImportConnection {
    let (provider, _, access, refresh) = PROVIDERS[i % PROVIDERS.len()];
    ImportConnection {
        connection_id: Some(format!("conn-{i:05}")),
        provider_config_key: provider.to_owned(),
        credentials: Credentials::OAuth2(OAuth2Credentials {
            access_token: Secret::new(token(i, access)),
            refresh_token: Some(Secret::new(token(i + 1, refresh))),
            expires_at: Some(now + Duration::hours(1)),
            raw: reply(i, access, refresh),
        }),
        connection_config: Map::new(),
        metadata: Map::new(),
        tags: [("team".to_owned(), "sales".to_owned())].into(),
        end_user: None,
        webhook_url_override: None,
    }
}

async fn service(
    connections: usize,
    clock: Arc<ManualClock>,
    endpoints: Arc<Endpoints>,
) -> SanMateo {
    let now = clock.now();
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", "sk_bench_dev_0123456789"))
        .catalog(Catalog::builtin().unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .transport(endpoints)
        .clock(clock)
        .build()
        .unwrap();
    for (provider, ..) in PROVIDERS {
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: provider.to_owned(),
                provider: provider.to_owned(),
                client_id: Some(format!("{provider}-client")),
                client_secret: Some(Secret::new(rand::random::<u128>().to_string())),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    for i in 0..connections {
        san.import_connection("dev", connection(i, now))
            .await
            .unwrap();
    }
    san
}

fn main() {
    let calls = number("SAN_MATEO_BENCH_CALLS", 200);
    let size = number("SAN_MATEO_BENCH_SIZE", CONNECTIONS);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let clock = Arc::new(ManualClock::new(Utc::now()));
        let endpoints = Arc::new(Endpoints::default());
        let san = service(size, clock.clone(), endpoints.clone()).await;
        for _ in 0..calls {
            clock.advance(Duration::minutes(56));
            san.background_tick(BackgroundSettings::default()).await;
        }
        let sent = endpoints.0.load(Ordering::Relaxed);
        assert_eq!(sent, calls * size, "each tick refreshes each token");
        println!("token_refresh: {calls} ticks, {sent} refreshes");
    });
}
