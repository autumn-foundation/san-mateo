//! The grant reads workload, for a profiler.
//!
//! An owner looks at the agents of an environment. One call of the workload
//! is the three requests of that look, each through the REST router:
//!
//! 1. `GET /grants`: all grants of the environment. The route has no page
//!    limit.
//! 2. `GET /grants/{id}/tree`: the delegation tree of one root grant
//!    (ADR 0039).
//! 3. `GET /grants/{id}/calls`: the 100 newest calls of one agent.
//!
//! The store is a `MemoryStore` with 100 end users. Each has a root grant
//! over two integrations and three grants below it (ADR 0014): two agents,
//! and one sub-agent of the first. One integration has method, path and rate
//! rules (ADR 0047). `SAN_MATEO_BENCH_SIZE` changes the number of end users.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench grant_reads --calls 20
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use san_mateo::service::{GrantCreated, NarrowSpec};
use san_mateo::store::{ApprovalMode, GrantCallRow, GrantIntegration, RateWindow};
use san_mateo::{
    Catalog, EnvironmentConfig, GrantSpec, KeyRing, MemoryStore, NewIntegration, SanMateo, Store,
};
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "sk_bench_dev_0123456789";
const END_USERS: usize = 100;
/// The calls in the log of the agent: one page of `GET /grants/{id}/calls`.
const CALLS: u32 = 100;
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

fn texts(list: &[&str]) -> Option<Vec<String>> {
    Some(list.iter().map(|x| (*x).to_owned()).collect())
}

/// The integrations of each root grant: one with finer rules, one without.
fn integrations() -> Vec<GrantIntegration> {
    vec![
        GrantIntegration {
            methods: texts(&["GET", "POST"]),
            paths: texts(&["/v3/contacts/**", "/v3/notes/*"]),
            rate: Some(RateWindow {
                calls: 100,
                window_ms: 60_000,
            }),
            ..GrantIntegration::new("crm", true)
        },
        GrantIntegration::new("helpdesk", false),
    ]
}

async fn narrow(san: &SanMateo, parent: &GrantCreated, name: &str) -> GrantCreated {
    san.narrow_grant(
        parent.token.expose(),
        NarrowSpec {
            display_name: name.to_owned(),
            max_uses: Some(1_000),
            require_purpose: true,
            ..NarrowSpec::default()
        },
    )
    .await
    .unwrap()
}

/// Makes the four grants of one end user. Gives the ids of the root grant
/// and of the first agent.
async fn delegate(san: &SanMateo, user: usize) -> (Uuid, Uuid) {
    let root = san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "Support assistant".to_owned(),
                end_user_id: format!("user-{user:05}"),
                integrations: integrations(),
                expires_in_ms: 3_600_000,
                max_uses: Some(10_000),
                require_purpose: true,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let agent = narrow(san, &root, "Contact lookup").await;
    narrow(san, &root, "Ticket triage").await;
    narrow(san, &agent, "Note writer").await;
    (root.grant.id, agent.grant.id)
}

/// Writes the call log of the agent `grant_id`.
async fn log_calls(store: &MemoryStore, grant_id: Uuid) {
    let start = chrono::Utc::now();
    for i in 0..CALLS {
        store
            .insert_grant_call(GrantCallRow {
                id: Uuid::new_v4(),
                environment: "dev".to_owned(),
                grant_id,
                integration: "crm".to_owned(),
                connection_id: Some("conn-00000".to_owned()),
                method: if i % 4 == 0 { "POST" } else { "GET" }.to_owned(),
                path: format!("/v3/contacts/{}", 100_000 + i),
                status: Some(200),
                verdict: 0,
                at: start + chrono::Duration::milliseconds(i64::from(i) * 250),
                goal: Some("Answer the ticket of the customer".to_owned()),
                intent: Some("Find the contact of the customer".to_owned()),
            })
            .await
            .unwrap();
    }
}

/// Makes the service. Gives the three URIs of one look.
async fn service(end_users: usize) -> (SanMateo, [String; 3]) {
    let store = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(store.clone())
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .build()
        .unwrap();
    for key in ["crm", "helpdesk"] {
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: key.to_owned(),
                provider: "crm".to_owned(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    let (root, agent) = delegate(&san, 0).await;
    for user in 1..end_users {
        delegate(&san, user).await;
    }
    log_calls(&store, agent).await;
    let uris = [
        "/grants".to_owned(),
        format!("/grants/{root}/tree"),
        format!("/grants/{agent}/calls"),
    ];
    (san, uris)
}

async fn get(app: axum::Router, uri: &str) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {SECRET}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the read must succeed");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .len()
}

fn main() {
    let calls = number("SAN_MATEO_BENCH_CALLS", 200);
    let end_users = number("SAN_MATEO_BENCH_SIZE", END_USERS);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (san, uris) = service(end_users).await;
        let app = san_mateo::api::router(san);
        let mut bytes = [0; 3];
        for _ in 0..calls {
            for (uri, bytes) in uris.iter().zip(&mut bytes) {
                *bytes += get(app.clone(), uri).await;
            }
        }
        println!("grant_reads: {calls} calls, {bytes:?} body bytes");
    });
}
