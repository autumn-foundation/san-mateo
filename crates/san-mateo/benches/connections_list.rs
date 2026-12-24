//! The connection list workload, for a profiler.
//!
//! A dashboard or a product backend reads all the connections of an
//! environment with `GET /connections`. The route has no page limit, so one
//! call gives every connection. Each call goes through the REST router: the
//! API key check, the store query and the JSON reply. The store is a
//! `MemoryStore` with 500 connections over 5 integrations
//! (`SAN_MATEO_BENCH_SIZE` changes the count). Each connection has an end
//! user in an organization, 2 tags and 4 metadata values, as an app that
//! uses connect sessions saves them.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench connections_list --calls 20
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use san_mateo::{
    Catalog, Credentials, EndUser, EnvironmentConfig, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, Organization, SanMateo, Secret,
};
use serde_json::{Map, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
const CONNECTIONS: usize = 500;
const INTEGRATIONS: usize = 5;
const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: API_KEY
    proxy:
        base_url: https://api.crm.example.com
    docs: https://crm.example.com/docs
";

/// Reads a number from the variable `name`.
fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn connection(i: usize) -> ImportConnection {
    let org = i / 4;
    ImportConnection {
        connection_id: Some(format!("conn-{i:05}")),
        provider_config_key: format!("crm-{}", i % INTEGRATIONS),
        credentials: Credentials::ApiKey {
            api_key: Secret::new("key-bench"),
        },
        connection_config: Map::new(),
        metadata: json!({
            "plan": "pro",
            "region": "eu-west-1",
            "seats": 25,
            "sync_contacts": true,
        })
        .as_object()
        .unwrap()
        .clone(),
        tags: [
            ("team".to_owned(), "sales".to_owned()),
            ("source".to_owned(), "onboarding".to_owned()),
        ]
        .into(),
        end_user: Some(EndUser {
            id: format!("user-{i:05}"),
            email: Some(format!("person{i}@example.com")),
            display_name: Some("Ada Lovelace".to_owned()),
            organization: Some(Organization {
                id: format!("org-{org:04}"),
                display_name: Some("Analytical Engines Ltd".to_owned()),
            }),
            ..EndUser::default()
        }),
        webhook_url_override: None,
    }
}

async fn service(connections: usize) -> SanMateo {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .build()
        .unwrap();
    for i in 0..INTEGRATIONS {
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: format!("crm-{i}"),
                provider: "crm".to_owned(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    for i in 0..connections {
        san.import_connection("dev", connection(i)).await.unwrap();
    }
    san
}

async fn call(app: axum::Router) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri("/connections")
        .header("authorization", format!("Bearer {SECRET}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the list call must succeed");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .len()
}

fn main() {
    let calls = number("SAN_MATEO_BENCH_CALLS", 200);
    let size = number("SAN_MATEO_BENCH_SIZE", CONNECTIONS);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let app = san_mateo::api::router(service(size).await);
        let mut bytes = 0;
        for _ in 0..calls {
            bytes += call(app.clone()).await;
        }
        println!("connections_list: {calls} calls, {bytes} body bytes");
    });
}
