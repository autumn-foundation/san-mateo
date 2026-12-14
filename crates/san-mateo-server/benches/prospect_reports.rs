//! PROSPECT APPARATUS. NON-PRODUCTION. NEVER MERGES.
//!
//! Pre-registration: docs/prospect/2026-12-14-report-paging/PREREGISTRATION.md.
//! Wall time of `GET /health/connections`, `GET /integrations/{key}/scope-gaps`
//! and the control `GET /connections` at N connections, worst case.
//!
//! Env: PROSPECT_STORE=sqlite|postgres, PROSPECT_SIZES=1000,10000,100000,
//! PROSPECT_PG_URL, PROSPECT_DIR (SQLite file dir), PROSPECT_RUNS (10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::cast_precision_loss)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use san_mateo::{
    Catalog, Credentials, EndUser, EnvironmentConfig, ImportConnection, KeyRing, NewIntegration,
    SanMateo, Secret, Store,
};
use san_mateo_postgres::PgStore;
use san_mateo_sqlite::SqliteStore;
use san_mateo_sqlite::rusqlite::{self, Connection};
use serde_json::{Map, json};
use tower::ServiceExt as _;

const PROD: &str = "prod";
const SECRET: &str = "sk_prospect_prod_0123456789";
const KEY: &str = "crm-main";
const CATALOG: &str = r"
crm:
    display_name: Prospect CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    proxy:
        base_url: https://api.crm.example.com
";

struct NoNet;
#[async_trait]
impl HttpTransport for NoNet {
    async fn send(&self, _r: HttpRequest) -> Result<HttpResponse, TransportError> {
        panic!("the assay must not call a provider");
    }
}

fn service(store: Arc<dyn Store>, clock: Arc<ManualClock>) -> SanMateo {
    SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new(PROD, SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(store)
        .key_ring(KeyRing::new("k1", [7; 32]).unwrap())
        .transport(Arc::new(NoNet))
        .clock(clock)
        .entropy(Arc::new(SeqEntropy::default()))
        .build()
        .unwrap()
}

fn sqlite_open(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open(path)
}

async fn open(kind: &str, n: usize) -> Arc<dyn Store> {
    if kind == "sqlite" {
        let dir = std::env::var("PROSPECT_DIR").unwrap_or_else(|_| "/tmp/prospect".into());
        std::fs::create_dir_all(&dir).unwrap();
        let path = PathBuf::from(dir).join(format!("reports-{n}.db"));
        for s in ["", "-wal", "-shm"] {
            let mut p = path.clone().into_os_string();
            p.push(s);
            let _ = std::fs::remove_file(p);
        }
        let store = SqliteStore::with_connector(move || sqlite_open(&path));
        store.migrate().await.unwrap();
        Arc::new(store)
    } else {
        let url = std::env::var("PROSPECT_PG_URL").unwrap();
        let mut c = AsyncPgConnection::establish(&url).await.unwrap();
        c.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
            .await
            .unwrap();
        let store = PgStore::connect(&url, 4).unwrap();
        store.migrate().await.unwrap();
        Arc::new(store)
    }
}

async fn analyze(kind: &str, n: usize) {
    if kind == "sqlite" {
        let dir = std::env::var("PROSPECT_DIR").unwrap_or_else(|_| "/tmp/prospect".into());
        let c = Connection::open(PathBuf::from(dir).join(format!("reports-{n}.db"))).unwrap();
        c.execute_batch("ANALYZE;").unwrap();
    } else {
        let url = std::env::var("PROSPECT_PG_URL").unwrap();
        let mut c = AsyncPgConnection::establish(&url).await.unwrap();
        c.batch_execute("ANALYZE;").await.unwrap();
    }
}

async fn seed(san: &SanMateo, clock: &ManualClock, n: usize) {
    let now = Utc.with_ymd_and_hms(2026, 12, 14, 12, 0, 0).unwrap();
    clock.set(now - chrono::Duration::days(60));
    san.create_integration(
        PROD,
        NewIntegration {
            unique_key: KEY.into(),
            provider: "crm".into(),
            client_id: Some("client".into()),
            client_secret: Some(Secret::new("secret".to_owned())),
            scopes: vec!["a".into(), "b".into(), "c".into()],
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    for i in 0..n {
        let mut metadata = Map::new();
        metadata.insert("plan".into(), json!(["free", "team", "pro"][i % 3]));
        san.import_connection(
            PROD,
            ImportConnection {
                connection_id: Some(format!("acct-{i:06}")),
                provider_config_key: KEY.into(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: Secret::new(format!("at-{i}")),
                    refresh_token: Some(Secret::new(format!("rt-{i}"))),
                    // Expired at report time: each connection is in `attention`.
                    expires_at: Some(now - chrono::Duration::hours(1)),
                    // Granted `a` of `a b c`: each connection is `short`.
                    raw: json!({"scope": "a", "token_type": "bearer"}),
                }),
                connection_config: Map::new(),
                metadata,
                tags: BTreeMap::new(),
                end_user: Some(EndUser {
                    id: format!("user-{i}"),
                    email: Some(format!("u{i}@example.com")),
                    ..EndUser::default()
                }),
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    }
    clock.set(now);
}

async fn call(san: &SanMateo, path: &str) -> (u16, usize, f64) {
    let req = http::Request::get(path)
        .header("authorization", format!("Bearer {SECRET}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let t = Instant::now();
    let res = san_mateo::api::router(san.clone()).oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    (status, body.len(), ms)
}

/// Checks the worst case holds: each connection is in the reply.
async fn check_shape(san: &SanMateo, n: usize) {
    let req = |p: &str| {
        http::Request::get(p)
            .header("authorization", format!("Bearer {SECRET}"))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    for (p, ptr) in [
        ("/health/connections", "/attention"),
        (&*format!("/integrations/{KEY}/scope-gaps"), "/short"),
        ("/connections", "/connections"),
    ] {
        let res = san_mateo::api::router(san.clone()).oneshot(req(p)).await.unwrap();
        let b = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let len = v
            .pointer(ptr)
            .and_then(|x| x.as_array())
            .map(Vec::len)
            .or_else(|| v.pointer(&format!("/data{ptr}")).and_then(|x| x.as_array()).map(Vec::len))
            .or_else(|| v.pointer(&format!("/data/gaps{ptr}")).and_then(|x| x.as_array()).map(Vec::len))
            .or_else(|| v.pointer(&format!("/gaps{ptr}")).and_then(|x| x.as_array()).map(Vec::len));
        assert_eq!(len, Some(n), "{p}: worst case does not hold: {}", &String::from_utf8_lossy(&b)[..300.min(b.len())]);
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    if !std::env::args().any(|a| a == "--bench") {
        return;
    }
    let kind = std::env::var("PROSPECT_STORE").unwrap_or_else(|_| "sqlite".into());
    let runs: usize = std::env::var("PROSPECT_RUNS").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
    let sizes: Vec<usize> = std::env::var("PROSPECT_SIZES")
        .unwrap_or_else(|_| "1000,10000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    let routes = [
        ("scope-gaps", format!("/integrations/{KEY}/scope-gaps")),
        ("health", "/health/connections".to_owned()),
        ("control:list", "/connections".to_owned()),
    ];
    for n in sizes {
        let clock = Arc::new(ManualClock::new(Utc.with_ymd_and_hms(2026, 12, 14, 12, 0, 0).unwrap()));
        let store = open(&kind, n).await;
        let san = service(store, clock.clone());
        let t = Instant::now();
        seed(&san, &clock, n).await;
        let seed_s = t.elapsed().as_secs_f64();
        analyze(&kind, n).await;
        println!("SEED store={kind} n={n} seconds={seed_s:.1}");
        check_shape(&san, n).await;
        for (name, path) in &routes {
            let (st, _, warm) = call(&san, path).await;
            assert_eq!(st, 200);
            let mut times = Vec::new();
            let mut bytes = 0;
            for _ in 0..runs {
                let (st, b, ms) = call(&san, path).await;
                assert_eq!(st, 200);
                bytes = b;
                times.push(ms);
            }
            let all: Vec<String> = times.iter().map(|t| format!("{t:.1}")).collect();
            let mut s = times.clone();
            s.sort_by(f64::total_cmp);
            let p50 = s[(runs - 1) / 2];
            let p95 = s[((runs as f64 * 0.95).ceil() as usize).max(1) - 1];
            println!(
                "RUN store={kind} n={n} route={name} warmup_ms={warm:.1} p50_ms={p50:.1} p95_ms={p95:.1} bytes={bytes} runs=[{}]",
                all.join(",")
            );
        }
    }
}
