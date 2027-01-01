//! The exact bytes of the reply of `GET /sync/status`: the fields, their
//! order and the JSON escapes. And the cost of the schedule: how often it
//! asks a sync for its description.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::functions::{SyncContext, SyncFunction, SyncSpec};
use san_mateo::model::ConnectionKey;
use san_mateo::service::BackgroundSettings;
use san_mateo::{Credentials, Error, ImportConnection, Registry, Result, Secret};
use serde_json::{Map, json};
use tower::ServiceExt as _;

/// The characters of a connection id that JSON or a text format can change.
const ID: &str = "c \"1\" \\ é";

/// A sync that saves two records, or fails.
struct Job {
    name: &'static str,
    frequency: Duration,
    auto_start: bool,
    works: bool,
    specs: Arc<AtomicUsize>,
}

#[async_trait]
impl SyncFunction for Job {
    fn spec(&self) -> SyncSpec {
        self.specs.fetch_add(1, Ordering::SeqCst);
        SyncSpec {
            name: self.name.to_owned(),
            integration: "keyed".to_owned(),
            models: vec!["Item".to_owned()],
            frequency: self.frequency,
            auto_start: self.auto_start,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        if !self.works {
            return Err(Error::Function("no".to_owned()));
        }
        ctx.batch_save("Item", vec![json!({"id": 1}), json!({"id": 2})])
            .await?;
        Ok(())
    }
}

fn job(name: &'static str, seconds: u64, specs: &Arc<AtomicUsize>) -> Job {
    Job {
        name,
        frequency: Duration::from_secs(seconds),
        auto_start: true,
        works: true,
        specs: specs.clone(),
    }
}

async fn connect(h: &Harness, id: &str) {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.to_owned()),
                provider_config_key: "keyed".to_owned(),
                credentials: Credentials::ApiKey {
                    api_key: Secret::new("zz"),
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
}

/// The content type and the body of `GET /sync/status` for all syncs.
async fn status(h: &Harness) -> (String, String) {
    let req = Request::builder()
        .uri("/sync/status?provider_config_key=keyed&syncs=*")
        .header("authorization", "Bearer sk_test_dev_0123456789")
        .body(Body::empty())
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let content_type = res.headers()["content-type"].to_str().unwrap().to_owned();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (content_type, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn the_sync_status_has_exact_bytes() {
    let specs = Arc::default();
    let registry = Registry::new()
        .sync(job("a\"b", 3_600, &specs))
        .sync(Job {
            works: false,
            ..job("bad", 90, &specs)
        })
        .sync(Job {
            auto_start: false,
            ..job("manual", 172_800, &specs)
        })
        .sync(job("paused", 300, &specs));
    let h = ready_with(registry).await;
    let (content_type, body) = status(&h).await;
    assert_eq!(content_type, "application/json");
    assert_eq!(body, r#"{"syncs":[]}"#);

    connect(&h, ID).await;
    h.clock.advance(chrono::Duration::milliseconds(1_500));
    let key = ConnectionKey::new("keyed", ID);
    assert!(h.san.run_sync("dev", &key, "a\"b").await.unwrap().success);
    assert!(!h.san.run_sync("dev", &key, "bad").await.unwrap().success);
    h.san
        .set_sync_paused("dev", "keyed", Some(ID), &["paused".to_owned()], true)
        .await
        .unwrap();

    let time = |ms| {
        (start() + chrono::Duration::milliseconds(ms))
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    };
    let none = json!({"added": 0, "updated": 0, "deleted": 0});
    let item = |name: &str, status: &str, frequency: &str| {
        json!({
            "id": format!("{ID}:{name}"),
            "connection_id": ID,
            "name": name,
            "status": status,
            "type": "INCREMENTAL",
            "frequency": frequency,
            "finishedAt": null,
            "nextScheduledSyncAt": null,
            "latestResult": none,
        })
    };
    let mut good = item("a\"b", "SUCCESS", "every 1h");
    good["finishedAt"] = json!(time(1_500));
    good["nextScheduledSyncAt"] = json!(time(3_601_500));
    good["latestResult"]["added"] = json!(2);
    let mut bad = item("bad", "ERROR", "every 90s");
    bad["finishedAt"] = json!(time(1_500));
    bad["nextScheduledSyncAt"] = json!(time(91_500));
    let manual = item("manual", "STOPPED", "every 2d");
    let paused = item("paused", "PAUSED", "every 5m");
    let want = json!({"syncs": [good, bad, manual, paused]});
    assert_eq!(status(&h).await.1, want.to_string());
}

/// The number of `spec` calls of one tick and of one status read, when the
/// syncs ran for none of `size` connections (`ran` is false) or for each.
async fn specs_of(size: usize, ran: bool) -> (usize, usize) {
    let specs = Arc::default();
    let h = ready_with(Registry::new().sync(job("items", 3_600, &specs))).await;
    for i in 0..size {
        connect(&h, &format!("c-{i}")).await;
    }
    let tick = || async {
        specs.store(0, Ordering::SeqCst);
        // A tick with no sync run: the runs are not a cost of the schedule.
        h.san
            .background_tick(BackgroundSettings {
                run_syncs: ran,
                ..BackgroundSettings::default()
            })
            .await;
        specs.load(Ordering::SeqCst)
    };
    if ran {
        assert_eq!(h.san.run_due_syncs().await.unwrap().len(), size);
    }
    let of_tick = tick().await;
    specs.store(0, Ordering::SeqCst);
    let (_, body) = status(&h).await;
    assert_eq!(body.matches("INCREMENTAL").count(), size);
    (of_tick, specs.load(Ordering::SeqCst))
}

#[tokio::test]
async fn the_schedule_asks_a_sync_for_its_description_a_fixed_number_of_times() {
    for ran in [false, true] {
        let few = specs_of(2, ran).await;
        assert_eq!(specs_of(20, ran).await, few, "syncs ran: {ran}");
    }
}
