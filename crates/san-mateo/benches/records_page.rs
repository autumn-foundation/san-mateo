//! The records workload, for a profiler.
//!
//! An app reads the records of a sync with `GET /records`, as a Nango
//! backend does after a sync webhook. Each call reads one page of 100
//! records (the Nango default page size) through the REST router: the API
//! key check, the connection read, the store query, one decrypt for each
//! record, the record metadata and the JSON reply. The store is a
//! `MemoryStore` with 100 contacts of about 400 bytes each.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench records_page
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::LazyLock;

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use san_mateo::{
    Catalog, ConnectionKey, Credentials, EnvironmentConfig, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, SanMateo, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
const RECORDS: usize = 100;
const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: API_KEY
    proxy:
        base_url: https://api.crm.example.com
    docs: https://crm.example.com/docs
";

/// One contact, about 400 bytes of JSON, as a CRM sync saves it.
fn contact(i: usize) -> Value {
    json!({
        "id": format!("contact-{i:05}"),
        "email": format!("person{i}@example.com"),
        "first_name": "Ada",
        "last_name": "Lovelace",
        "phone": "+44 20 7946 0000",
        "company": "Analytical Engines Ltd",
        "title": "Head of Computation",
        "lifecycle_stage": "customer",
        "owner_id": format!("owner-{:03}", i % 17),
        "tags": ["vip", "newsletter"],
        "address": {
            "street": "12 St James's Square",
            "city": "London",
            "postal_code": "SW1Y 4LB",
            "country": "GB"
        },
        "created_at": "2025-03-14T09:26:53Z",
        "updated_at": "2026-12-01T10:00:00Z",
    })
}

async fn service() -> SanMateo {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .build()
        .unwrap();
    san.create_integration(
        "dev",
        NewIntegration {
            unique_key: "crm".to_owned(),
            provider: "crm".to_owned(),
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    san.import_connection(
        "dev",
        ImportConnection {
            connection_id: Some("conn-1".to_owned()),
            provider_config_key: "crm".to_owned(),
            credentials: Credentials::ApiKey {
                api_key: Secret::new("key-bench"),
            },
            connection_config: Map::new(),
            metadata: Map::new(),
            tags: std::collections::BTreeMap::new(),
            end_user: None,
            webhook_url_override: None,
        },
    )
    .await
    .unwrap();
    let records = (0..RECORDS).map(contact).collect();
    san.save_records(
        "dev",
        &ConnectionKey::new("crm", "conn-1"),
        "Contact",
        records,
    )
    .await
    .unwrap();
    san
}

async fn call(app: axum::Router) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri("/records?model=Contact&limit=100")
        .header("authorization", format!("Bearer {SECRET}"))
        .header("connection-id", "conn-1")
        .header("provider-config-key", "crm")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the records call must succeed");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    body.len()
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
        println!("records_page: {calls} calls, {bytes} body bytes");
    });
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
