//! The audit export workload, for a profiler.
//!
//! A SIEM collector reads the grant call log with `GET /audit/ocsf`
//! (ADR 0022). To catch up, it asks for full pages of 1,000 events. Each
//! call goes through the REST router: the API key check, the read of the
//! page, the read of each grant of the page with the grants above it, and
//! the JSON reply. The store is a `MemoryStore` with 20 end users. Each has
//! a root grant and a narrower grant for an agent (ADR 0014). The agents
//! make the calls: 7 of 10 are reads, 1 of 10 is refused, and each has a
//! goal and an intent (ADR 0023).
//!
//! `SAN_MATEO_BENCH_SIZE` changes the events of one page (1 to 1,000). The
//! binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under a
//! profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench audit_export --calls 20
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use san_mateo::service::NarrowSpec;
use san_mateo::store::{ApprovalMode, GrantCallRow, GrantIntegration};
use san_mateo::{
    Catalog, EnvironmentConfig, GrantSpec, KeyRing, MemoryStore, NewIntegration, SanMateo, Store,
};
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "sk_bench_dev_0123456789";
const EVENTS: usize = 1_000;
const END_USERS: usize = 20;
const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: API_KEY
    proxy:
        base_url: https://api.crm.example.com
    docs: https://crm.example.com/docs
";

/// The method, the status and the verdict of ten calls of an agent. The
/// verdict 5 is `read_only`: the call did not go out.
const CALLS: [(&str, Option<u16>, u8); 10] = [
    ("GET", Some(200), 0),
    ("GET", Some(200), 0),
    ("POST", Some(201), 0),
    ("GET", Some(200), 0),
    ("GET", Some(404), 0),
    ("DELETE", None, 5),
    ("GET", Some(200), 0),
    ("PATCH", Some(200), 0),
    ("GET", Some(200), 0),
    ("GET", Some(503), 0),
];

/// Reads a number from the variable `name`.
fn number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Makes the root grant of an end user and the narrower grant of its agent.
/// Gives the id of the narrower grant.
async fn agent_grant(san: &SanMateo, user: usize) -> Uuid {
    let root = san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "Support agent".to_owned(),
                end_user_id: format!("user-{user:03}"),
                integrations: vec![GrantIntegration::new("crm".to_owned(), true)],
                expires_in_ms: 3_600_000,
                max_uses: Some(1_000_000),
                require_purpose: true,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let child = san
        .narrow_grant(
            root.token.expose(),
            NarrowSpec {
                display_name: "Contact lookup".to_owned(),
                require_purpose: true,
                ..NarrowSpec::default()
            },
        )
        .await
        .unwrap();
    child.grant.id
}

/// Makes a service whose log has one call more than a page of `events`.
async fn service(events: usize) -> SanMateo {
    let store = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(store.clone())
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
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
    let mut grants = Vec::new();
    for user in 0..END_USERS {
        grants.push(agent_grant(&san, user).await);
    }
    let start = chrono::Utc::now();
    for i in 0..=events {
        let user = i * 7 % END_USERS;
        let (method, status, verdict) = CALLS[i % CALLS.len()];
        store
            .insert_grant_call(GrantCallRow {
                id: Uuid::new_v4(),
                environment: "dev".to_owned(),
                grant_id: grants[user],
                integration: "crm".to_owned(),
                connection_id: Some(format!("conn-{user:03}")),
                method: method.to_owned(),
                path: format!("/v3/contacts/{}", 100_000 + i),
                status,
                verdict,
                at: start + chrono::Duration::milliseconds(i64::try_from(i).unwrap() * 250),
                goal: Some("Answer the ticket of the customer".to_owned()),
                intent: Some("Find the contact of the customer".to_owned()),
            })
            .await
            .unwrap();
    }
    san
}

async fn call(app: axum::Router, events: usize) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri(format!("/audit/ocsf?limit={events}"))
        .header("authorization", format!("Bearer {SECRET}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the export call must succeed");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .len()
}

fn main() {
    let calls = number("SAN_MATEO_BENCH_CALLS", 200);
    let events = number("SAN_MATEO_BENCH_SIZE", EVENTS);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let app = san_mateo::api::router(service(events).await);
        let mut bytes = 0;
        for _ in 0..calls {
            bytes += call(app.clone(), events).await;
        }
        println!("audit_export: {calls} calls, {bytes} body bytes");
    });
}
