//! The record save workload, for a profiler.
//!
//! A sync saves a batch of contacts, as a sync function does with
//! `batch_save`. Each call goes through the id check, the merge of records
//! with the same id, the data hash, the seal (AES-256-GCM with the row AAD)
//! and the store upsert. The store is a `MemoryStore`. A save before the
//! measured calls adds the records, so each measured call updates them.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 20). Each call
//! saves `SAN_MATEO_BENCH_SIZE` records (default 1000). Run it under a
//! profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench records_save --size 1000
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::LazyLock;

use std::sync::Arc;

use san_mateo::credentials::OAuth2Credentials;
use san_mateo::model::ConnectionKey;
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, ImportConnection, KeyRing, MemoryStore,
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
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", "sk_bench_dev_0123456789"))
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
        assert_eq!(first.added.len(), size, "the first save adds each record");
        let mut updated = 0;
        for round in 1..=calls {
            let batch = contacts(size, round);
            let out = san
                .save_records("dev", &key, "Contact", batch)
                .await
                .unwrap();
            updated += out.updated.len();
        }
        assert_eq!(
            updated,
            calls * size,
            "each measured save updates each record"
        );
        println!("records_save: {calls} calls of {size} records, {updated} updates");
    });
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
