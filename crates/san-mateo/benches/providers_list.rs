//! The provider list workload, for a profiler.
//!
//! An integration picker reads the provider catalog with `GET /providers`.
//! Each call goes through the REST router: the API key check and the JSON
//! reply with one item for each provider. The catalog has 1000 providers
//! (`SAN_MATEO_BENCH_SIZE` changes the count), as many as the full Nango
//! catalog. The entries are made here: the repository holds no copy of that
//! catalog (ADR 0001).
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench providers_list --calls 20
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::fmt::Write as _;
use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use san_mateo::{Catalog, EnvironmentConfig, KeyRing, MemoryStore, SanMateo};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
const PROVIDERS: usize = 1000;

/// Reads a number from the variable `name`.
fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// A catalog with `n` providers in the auth modes that are most usual.
fn catalog(n: usize) -> Catalog {
    let mut yaml = String::new();
    for i in 0..n {
        let mode = ["OAUTH2", "API_KEY", "API_KEY", "BASIC", "OAUTH2_CC"][i % 5];
        let categories = ["[crm]", "[iam, dev-tools]", "[accounting]"][i % 3];
        write!(
            yaml,
            "provider-{i:04}:\n  display_name: Bench Provider {i}\n  auth_mode: {mode}\n  \
             categories: {categories}\n  \
             docs: https://docs.example.com/integrations/all/provider-{i:04}\n"
        )
        .unwrap();
    }
    Catalog::from_yaml_str(&yaml).unwrap()
}

async fn call(app: axum::Router) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri("/providers")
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
    let size = number("SAN_MATEO_BENCH_SIZE", PROVIDERS);
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(catalog(size))
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .build()
        .unwrap();
    let app = san_mateo::api::router(san);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut bytes = 0;
        for _ in 0..calls {
            bytes += call(app.clone()).await;
        }
        println!("providers_list: {calls} calls, {bytes} body bytes");
    });
}
