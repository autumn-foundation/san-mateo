//! The proxy workload, for a profiler.
//!
//! A backend sends `GET /proxy/...` calls to the REST router, as a real
//! backend does. Each call goes through the API key check, the connection
//! read (decrypt), the provider rules, the SSRF check and the transport. The
//! transport is a fake that gives a 4 KiB JSON reply with no I/O.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench proxy
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::LazyLock;

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::Request;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, HttpTransport, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, SanMateo, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    proxy:
        base_url: https://api.crm.example.com
        headers:
            x-crm-version: '2024-01'
    docs: https://crm.example.com/docs
";

/// The fake provider. It gives the same reply to each call, with no record.
struct Upstream(HttpResponse);

#[async_trait]
impl HttpTransport for Upstream {
    async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
        Ok(self.0.clone())
    }
}

/// A page of 20 contacts, about 4 KiB of JSON.
fn contacts_page() -> HttpResponse {
    let results: Vec<Value> = (0..20)
        .map(|i| {
            json!({
                "id": format!("contact-{i:04}"),
                "email": format!("person{i}@example.com"),
                "first_name": "Ada",
                "last_name": "Lovelace",
                "company": "Analytical Engines Ltd",
                "updated_at": "2026-12-01T10:00:00Z",
            })
        })
        .collect();
    HttpResponse::json(200, &json!({"results": results, "next": "cursor-2"}))
        .header("x-request-id", "req-1")
        .header("cache-control", "no-store")
}

async fn service() -> SanMateo {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(Arc::new(Upstream(contacts_page())))
        .build()
        .unwrap();
    san.create_integration(
        "dev",
        NewIntegration {
            unique_key: "crm".to_owned(),
            provider: "crm".to_owned(),
            client_id: Some("crm-client".to_owned()),
            client_secret: Some(Secret::new("crm-secret")),
            scopes: vec!["contacts.read".to_owned()],
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    let far = chrono::Utc::now() + chrono::Duration::days(3_650);
    san.import_connection(
        "dev",
        ImportConnection {
            connection_id: Some("conn-1".to_owned()),
            provider_config_key: "crm".to_owned(),
            credentials: Credentials::OAuth2(OAuth2Credentials {
                access_token: Secret::new("at-bench"),
                refresh_token: Some(Secret::new("rt-bench")),
                expires_at: Some(far),
                raw: json!({"token_type": "bearer"}),
            }),
            connection_config: Map::new(),
            metadata: Map::new(),
            tags: std::collections::BTreeMap::new(),
            end_user: None,
            webhook_url_override: None,
        },
    )
    .await
    .unwrap();
    san
}

async fn call(app: axum::Router) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri("/proxy/v3/contacts?limit=20&archived=false")
        .header("authorization", format!("Bearer {SECRET}"))
        .header("connection-id", "conn-1")
        .header("provider-config-key", "crm")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the proxy call must succeed");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .len()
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
        let san = service().await;
        let app = san_mateo::api::router(san);
        let mut bytes = 0;
        for _ in 0..calls {
            bytes += call(app.clone()).await;
        }
        println!("proxy_load: {calls} calls, {bytes} body bytes");
    });
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
