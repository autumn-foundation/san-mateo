//! PROSPECT APPARATUS ONLY. Wall-time harness for the nonce source assay
//! (prospect/nonce-source/PREREG.md). EXPLORATORY, NOT PRE-REGISTERED:
//! the same harness on a file SqliteStore (WAL) in a temp dir.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use san_mateo::credentials::OAuth2Credentials;
use san_mateo::model::ConnectionKey;
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, ImportConnection, KeyRing,
    NewIntegration, SanMateo, Secret,
};
use serde_json::{Map, Value, json};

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

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A batch of `size` contacts, each about 300 bytes of JSON. The ids are
/// all different, as in a page of a provider. `round` changes the data, so
/// that each save is an update.
fn contacts(size: usize, round: usize) -> Vec<Value> {
    if std::env::var("PROSPECT_RECORD").as_deref() == Ok("tiny") {
        return (0..size)
            .map(|i| json!({"id": format!("c-{i:06}"), "r": round}))
            .collect();
    }
    (0..size)
        .map(|i| {
            json!({
                "id": format!("contact-{i:06}"),
                "email": format!("person{i}@example.com"),
                "first_name": "Ada",
                "last_name": "Lovelace",
                "company": "Analytical Engines Ltd",
                "phone": "+44 20 7946 0000",
                "lifecycle_stage": "customer",
                "updated_at": format!("2026-12-01T10:00:{:02}Z", round % 60),
            })
        })
        .collect()
}

async fn service() -> (SanMateo, ConnectionKey) {
    let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let store = san_mateo_sqlite::SqliteStore::open(dir.path().join("sm.db")).unwrap();
    store.migrate().await.unwrap();
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", "sk_bench_dev_0123456789"))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(store))
        .key_ring(KeyRing::new("k1", [42; 32]).unwrap())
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
    san.import_connection(
        "dev",
        ImportConnection {
            connection_id: Some("conn-1".to_owned()),
            provider_config_key: "crm".to_owned(),
            credentials: Credentials::OAuth2(OAuth2Credentials {
                access_token: Secret::new("at-bench"),
                refresh_token: None,
                expires_at: None,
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
    (san, ConnectionKey::new("crm", "conn-1"))
}

fn main() {
    let arm = std::env::var("PROSPECT_NONCE").unwrap_or_else(|_| "A".to_owned());
    let record = std::env::var("PROSPECT_RECORD").unwrap_or_else(|_| "full".to_owned());
    let calls = env_number("SAN_MATEO_BENCH_CALLS", 20);
    let size = env_number("SAN_MATEO_BENCH_SIZE", 1_000);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (san, key) = service().await;
        let first = san
            .save_records("dev", &key, "Contact", contacts(size, 0))
            .await
            .unwrap();
        assert_eq!(first.added.len(), size);
        let mut times = Vec::with_capacity(calls);
        for round in 1..=calls {
            let batch = contacts(size, round);
            let t = std::time::Instant::now();
            let out = san
                .save_records("dev", &key, "Contact", batch)
                .await
                .unwrap();
            times.push(t.elapsed().as_nanos() as u64);
            assert_eq!(out.updated.len(), size);
        }
        let mut sorted = times.clone();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        // Micro: one seal of 300 B.
        let ring = KeyRing::new("k1", [42; 32]).unwrap();
        let data = [7_u8; 300];
        let n = 100_000_u32;
        let t = std::time::Instant::now();
        let mut total = 0;
        for _ in 0..n {
            total += ring.seal(&data, b"aad").unwrap().len();
        }
        let seal_ns = t.elapsed().as_nanos() / u128::from(n);
        assert!(total > 0);
        println!("arm={arm} record={record} size={size} median_ns={median} seal_ns={seal_ns} calls_ns={times:?}");
    });
}
