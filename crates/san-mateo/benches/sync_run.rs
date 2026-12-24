//! The sync run workload, for a profiler.
//!
//! A sync function reads all contacts of a provider and saves them, as the
//! scheduler does for each connection. Each call is one `run_sync`: the
//! lease and the sync state, then `paginate` (one proxy call and one JSON
//! parse for each page, with a cursor), then `batch_save` (the data hash,
//! the seal and the store upsert). The provider is a fake with the reply
//! shape of a CRM list route: 100 contacts of about 400 bytes in each page.
//! The store is a `MemoryStore`. A run before the measured calls adds the
//! records, so each measured run finds them unchanged, as most runs do.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 20). Each call
//! reads `SAN_MATEO_BENCH_SIZE` contacts (default 1000). Run it under a
//! profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench sync_run --calls 10 --size 1000
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::functions::{PaginateOptions, SyncContext, SyncFunction, SyncSpec};
use san_mateo::model::ConnectionKey;
use san_mateo::proxy::ProxyRequest;
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, HttpTransport, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, Registry, SanMateo, Secret,
};
use serde_json::{Map, Value, json};

/// The contacts of one page: the largest page of many CRM list routes.
const PAGE: usize = 100;

const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    proxy:
        base_url: https://api.crm.example.com
        paginate:
            type: cursor
            cursor_path_in_response: paging.next.after
            cursor_name_in_request: after
            limit_name_in_request: limit
            response_path: results
    docs: https://crm.example.com/docs
";

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// One contact, about 400 bytes of JSON, as a CRM list route gives it.
fn contact(i: usize) -> Value {
    json!({
        "id": format!("contact-{i:06}"),
        "properties": {
            "email": format!("person{i}@example.com"),
            "firstname": "Ada",
            "lastname": "Lovelace",
            "phone": "+44 20 7946 0000",
            "company": "Analytical Engines Ltd",
            "jobtitle": "Head of Computation",
            "lifecyclestage": "customer",
            "hubspot_owner_id": format!("{}", 1_000 + i % 17),
            "city": "London",
            "country": "GB",
        },
        "createdAt": "2025-03-14T09:26:53.000Z",
        "updatedAt": "2026-12-01T10:00:00.000Z",
        "archived": false,
    })
}

/// The fake provider. The `after` cursor is the number of the page.
struct Crm(Vec<HttpResponse>);

impl Crm {
    fn new(size: usize) -> Self {
        let pages = size.div_ceil(PAGE).max(1);
        let reply = |page: usize| {
            let end = ((page + 1) * PAGE).min(size);
            let results: Vec<Value> = (page * PAGE..end).map(contact).collect();
            let mut body = json!({ "results": results });
            if page + 1 < pages {
                body["paging"] = json!({"next": {"after": (page + 1).to_string()}});
            }
            HttpResponse::json(200, &body)
        };
        Self((0..pages).map(reply).collect())
    }
}

#[async_trait]
impl HttpTransport for Crm {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let page = request
            .url
            .split_once("after=")
            .map_or(0, |(_, n)| n.split('&').next().unwrap().parse().unwrap());
        Ok(self.0[page].clone())
    }
}

/// Reads all contacts and saves them.
struct Contacts;

#[async_trait]
impl SyncFunction for Contacts {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "contacts".to_owned(),
            integration: "crm".to_owned(),
            models: vec!["Contact".to_owned()],
            frequency: Duration::from_secs(3_600),
            auto_start: true,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> san_mateo::Result<()> {
        let options = PaginateOptions {
            limit: Some(PAGE as u64),
            ..PaginateOptions::default()
        };
        let records = ctx
            .paginate(ProxyRequest::get("/crm/v3/objects/contacts"), options)
            .await?;
        let read = records.len();
        let out = ctx.batch_save("Contact", records).await?;
        assert_eq!(
            out.added.len() + out.updated.len() + out.unchanged.len(),
            read,
            "each contact is saved"
        );
        Ok(())
    }
}

async fn service(size: usize) -> (SanMateo, ConnectionKey) {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", "sk_bench_dev_0123456789"))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .transport(Arc::new(Crm::new(size)))
        .registry(Registry::new().sync(Contacts))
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
        let (san, key) = service(size).await;
        let first = san.run_sync("dev", &key, "contacts").await.unwrap();
        assert!(first.success, "the first run must succeed");
        assert_eq!(first.counts.added, size as u64, "it adds each contact");
        for _ in 0..calls {
            let run = san.run_sync("dev", &key, "contacts").await.unwrap();
            assert!(run.success, "each run must succeed");
            assert_eq!(run.counts.added, 0, "no measured run adds a contact");
        }
        println!("sync_run: {calls} runs of {size} contacts");
    });
}
