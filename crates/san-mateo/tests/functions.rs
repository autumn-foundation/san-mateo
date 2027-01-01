//! Syncs and actions (AC15).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use common::*;
use san_mateo::clock::{ManualClock, OsEntropy};
use san_mateo::model::ConnectionKey;
use san_mateo::records::RecordQuery;
use san_mateo::store::Store;
use san_mateo::store::SyncStatus;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ActionContext, ActionFunction, ActionSpec, BackgroundSettings, Error, GetOptions,
    HttpTransport, PaginateOptions, ProxyRequest, Registry, Result, SanMateo, SyncContext,
    SyncFunction, SyncSpec,
};
use serde_json::{Value, json};
use tokio::sync::Notify;

struct Contacts {
    runs: Arc<AtomicUsize>,
    gate: Option<Arc<tokio::sync::Notify>>,
}

#[async_trait]
impl SyncFunction for Contacts {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "contacts".into(),
            integration: "crm".into(),
            models: vec!["Contact".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: true,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if let Some(g) = &self.gate {
            g.notified().await;
        }
        let since = ctx.last_sync_date().map(|d| d.to_rfc3339());
        let mut req = ProxyRequest::get("/v3/contacts");
        if let Some(s) = since {
            req = req.query("since", s);
        }
        let records = ctx.paginate(req, PaginateOptions::default()).await?;
        ctx.batch_save("Contact", records).await?;
        let gone = ctx
            .get("/v3/contacts/deleted")
            .await?
            .json::<Vec<Value>>()?;
        ctx.batch_delete("Contact", gone).await?;
        let meta = ctx.metadata().await?;
        assert!(meta.is_object());
        assert_eq!(ctx.environment(), "dev");
        assert_eq!(ctx.connection().provider_config_key, "crm");
        Ok(())
    }
}

struct Broken;

#[async_trait]
impl SyncFunction for Broken {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "broken".into(),
            integration: "crm".into(),
            models: vec!["X".into()],
            frequency: Duration::from_secs(60),
            auto_start: false,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        Err(Error::Function("upstream shape changed".into()))
    }
}

struct CreateNote;

#[async_trait]
impl ActionFunction for CreateNote {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: "create-note".into(),
            integration: "crm".into(),
        }
    }

    async fn run(&self, ctx: &ActionContext, input: Value) -> Result<Value> {
        if input["text"].is_null() {
            return Err(Error::Invalid("text is required".into()));
        }
        let res = ctx
            .proxy(ProxyRequest::new("POST", "/v3/notes").json(&input))
            .await?;
        assert_eq!(ctx.connection().provider_config_key, "crm");
        assert_eq!(ctx.environment(), "dev");
        let _ = ctx.metadata().await?;
        let _ = ctx
            .paginate(
                ProxyRequest::get("/v3/contacts"),
                PaginateOptions::default(),
            )
            .await?;
        res.json()
    }
}

/// A second auto-start sync of `crm`, with a longer frequency.
struct Tickets;

#[async_trait]
impl SyncFunction for Tickets {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "tickets".into(),
            integration: "crm".into(),
            models: vec!["Ticket".into()],
            frequency: Duration::from_secs(7_200),
            auto_start: true,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        Ok(())
    }
}

fn registry(runs: &Arc<AtomicUsize>, gate: Option<Arc<tokio::sync::Notify>>) -> Registry {
    Registry::new()
        .sync(Contacts {
            runs: runs.clone(),
            gate,
        })
        .sync(Broken)
        .action(CreateNote)
}

fn stub_crm(h: &Harness) {
    h.http.reply(
        "GET",
        "https://api.crm.example.com/v3/contacts",
        HttpResponse::json(
            200,
            &json!({"results": [{"id": "1", "n": "a"}, {"id": "2", "n": "b"}]}),
        ),
    );
    h.http.reply(
        "GET",
        "https://api.crm.example.com/v3/contacts/deleted",
        HttpResponse::json(200, &json!([{"id": "2"}])),
    );
}

#[tokio::test]
async fn a_sync_run_saves_records_and_reports() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    stub_crm(&h);
    let report = h.san.run_sync("dev", &key, "contacts").await.unwrap();
    assert!(report.success, "{report:?}");
    assert_eq!(
        (
            report.counts.added,
            report.counts.updated,
            report.counts.deleted
        ),
        (2, 0, 1)
    );
    h.clock.advance(chrono::Duration::minutes(1));
    let report = h.san.run_sync("dev", &key, "contacts").await.unwrap();
    assert_eq!(
        (
            report.counts.added,
            report.counts.updated,
            report.counts.deleted
        ),
        (1, 0, 1),
        "record 2 comes back, then goes again"
    );
    let second = h
        .http
        .requests_to("https://api.crm.example.com/v3/contacts")
        .pop()
        .unwrap();
    assert!(
        second.url.contains("since="),
        "the second run reads changes since the first: {}",
        second.url
    );

    let status = h
        .san
        .sync_status("dev", "crm", Some(&key.connection_id), &["contacts".into()])
        .await
        .unwrap();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].status, SyncStatus::Success);
    assert_eq!(status[0].frequency, Duration::from_secs(3_600));
    assert_eq!(
        status[0].next_scheduled_at,
        Some(now(&h) + chrono::Duration::hours(1))
    );

    h.san.flush().await;
    let syncs: Vec<_> = webhooks_sent(&h)
        .into_iter()
        .filter(|w| w["type"] == "sync")
        .collect();
    assert_eq!(syncs.len(), 2);
    assert_eq!(syncs[0]["syncName"], "contacts");
    assert_eq!(syncs[0]["responseResults"]["added"], 2);
    assert_eq!(syncs[0]["success"], true);
}

#[tokio::test]
async fn a_failed_sync_reports_the_error() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    let report = h.san.run_sync("dev", &key, "broken").await.unwrap();
    assert!(!report.success);
    assert!(report.error.unwrap().contains("upstream shape changed"));
    let status = h.san.sync_status("dev", "crm", None, &[]).await.unwrap();
    let broken = status.iter().find(|s| s.name == "broken").unwrap();
    assert_eq!(broken.status, SyncStatus::Error);
    h.san.flush().await;
    let hook = webhooks_sent(&h)
        .into_iter()
        .find(|w| w["type"] == "sync")
        .unwrap();
    assert_eq!(hook["success"], false);
    assert_eq!(hook["error"]["type"], "function_failed");
    assert!(matches!(
        h.san.run_sync("dev", &key, "nope").await,
        Err(Error::UnknownFunction(_))
    ));
    assert!(matches!(
        h.san
            .run_sync("dev", &ConnectionKey::new("crm", "nope"), "broken")
            .await,
        Err(Error::UnknownConnection(_))
    ));
}

#[tokio::test]
async fn one_run_at_a_time_for_each_connection_and_sync() {
    let runs = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let h = ready_with(registry(&runs, Some(gate.clone()))).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    stub_crm(&h);
    let san = h.san.clone();
    let k2 = key.clone();
    let first = tokio::spawn(async move { san.run_sync("dev", &k2, "contacts").await });
    while runs.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    assert!(matches!(
        h.san.run_sync("dev", &key, "contacts").await,
        Err(Error::Conflict(_))
    ));
    let status = h
        .san
        .sync_status("dev", "crm", Some(&key.connection_id), &["contacts".into()])
        .await
        .unwrap();
    assert_eq!(status[0].status, SyncStatus::Running);
    gate.notify_one();
    assert!(first.await.unwrap().unwrap().success);
}

#[tokio::test]
async fn the_scheduler_reads_each_sync_of_an_integration_from_one_list() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None).sync(Tickets)).await;
    let a = connect_crm(&h, "at-a", None, None).await.key();
    let b = connect_crm(&h, "at-b", None, None).await.key();
    stub_crm(&h);
    h.san
        .set_sync_paused(
            "dev",
            "crm",
            Some(&b.connection_id),
            &["contacts".into()],
            true,
        )
        .await
        .unwrap();
    let due = |reports: Vec<san_mateo::SyncRunReport>| {
        reports
            .into_iter()
            .map(|r| (r.connection.connection_id, r.sync_name))
            .collect::<Vec<_>>()
    };
    let pair = |k: &ConnectionKey, s: &str| (k.connection_id.clone(), s.to_owned());
    // The order is the order of the registry, then of the connections.
    assert_eq!(
        due(h.san.run_due_syncs().await.unwrap()),
        vec![
            pair(&a, "contacts"),
            pair(&a, "tickets"),
            pair(&b, "tickets")
        ],
        "a paused sync of one connection does not stop the other sync"
    );
    h.clock.advance(chrono::Duration::minutes(61));
    assert_eq!(
        due(h.san.run_due_syncs().await.unwrap()),
        vec![pair(&a, "contacts")],
        "each sync uses its own frequency and state"
    );
    h.clock.advance(chrono::Duration::minutes(61));
    assert_eq!(
        due(h.san.run_due_syncs().await.unwrap()),
        vec![
            pair(&a, "contacts"),
            pair(&a, "tickets"),
            pair(&b, "tickets")
        ],
    );
}

#[tokio::test]
async fn the_scheduler_runs_due_auto_start_syncs() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let a = connect_crm(&h, "at-a", None, None).await.key();
    let b = connect_crm(&h, "at-b", None, None).await.key();
    stub_crm(&h);
    let reports = h.san.run_due_syncs().await.unwrap();
    assert_eq!(
        reports.len(),
        2,
        "contacts for a and b; broken is not auto start"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert!(
        h.san.run_due_syncs().await.unwrap().is_empty(),
        "not due yet"
    );
    h.clock.advance(chrono::Duration::minutes(61));
    h.san
        .set_sync_paused(
            "dev",
            "crm",
            Some(&b.connection_id),
            &["contacts".into()],
            true,
        )
        .await
        .unwrap();
    let reports = h.san.run_due_syncs().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].connection, a);
    let status = h
        .san
        .sync_status("dev", "crm", Some(&b.connection_id), &["contacts".into()])
        .await
        .unwrap();
    assert_eq!(status[0].status, SyncStatus::Paused);
    h.san
        .set_sync_paused("dev", "crm", None, &["contacts".into()], false)
        .await
        .unwrap();
    h.clock.advance(chrono::Duration::minutes(61));
    assert_eq!(h.san.run_due_syncs().await.unwrap().len(), 2);
    assert!(matches!(
        h.san
            .set_sync_paused("dev", "crm", None, &["nope".into()], true)
            .await,
        Err(Error::UnknownFunction(_))
    ));
}

/// A pause of an integration writes its states in batches of 1,000. Each
/// state changes, also the ones after the first batch, and a repeated sync
/// name is not an error.
#[tokio::test]
async fn a_pause_of_an_integration_reaches_each_connection() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let conns = 501;
    for n in 0..conns {
        connect_crm(&h, &format!("at-{n}"), None, None).await;
    }
    let paused = async || {
        let status = h.san.sync_status("dev", "crm", None, &[]).await.unwrap();
        assert_eq!(status.len(), conns * 2, "contacts and broken");
        status
            .iter()
            .filter(|s| s.status == SyncStatus::Paused)
            .count()
    };
    assert_eq!(paused().await, 0);
    h.san
        .set_sync_paused("dev", "crm", None, &[], true)
        .await
        .unwrap();
    assert_eq!(paused().await, conns * 2);
    let twice = ["contacts".to_owned(), "contacts".to_owned()];
    h.san
        .set_sync_paused("dev", "crm", None, &twice, false)
        .await
        .unwrap();
    assert_eq!(paused().await, conns, "only contacts started again");
}

#[tokio::test]
async fn trigger_runs_in_the_background() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    connect_crm(&h, "at-2", None, None).await;
    stub_crm(&h);
    assert_eq!(
        h.san
            .trigger_syncs("dev", "crm", Some(&key.connection_id), &["contacts".into()])
            .await
            .unwrap(),
        1
    );
    h.san.flush().await;
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.san
            .trigger_syncs("dev", "crm", None, &["contacts".into()])
            .await
            .unwrap(),
        2
    );
    h.san.flush().await;
    assert_eq!(runs.load(Ordering::SeqCst), 3);
    assert!(matches!(
        h.san
            .trigger_syncs("dev", "crm", None, &["nope".into()])
            .await,
        Err(Error::UnknownFunction(_))
    ));
    assert!(matches!(
        h.san.trigger_syncs("dev", "nope", None, &[]).await,
        Err(Error::UnknownIntegration(_))
    ));
}

#[tokio::test]
async fn actions_run_and_return_output() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    stub_crm(&h);
    h.http.reply(
        "POST",
        "https://api.crm.example.com/v3/notes",
        HttpResponse::json(201, &json!({"id": "n1"})),
    );
    let out = h
        .san
        .run_action("dev", &key, "create-note", json!({"text": "hi"}))
        .await
        .unwrap();
    assert_eq!(out, json!({"id": "n1"}));
    let sent = &h.http.requests_to("https://api.crm.example.com/v3/notes")[0];
    assert_eq!(sent.body, br#"{"text":"hi"}"#);
    assert!(matches!(
        h.san
            .run_action("dev", &key, "create-note", json!({}))
            .await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        h.san.run_action("dev", &key, "nope", json!({})).await,
        Err(Error::UnknownFunction(_))
    ));
    assert!(matches!(
        h.san
            .run_action(
                "dev",
                &ConnectionKey::new("crm", "x"),
                "create-note",
                json!({"text": "a"})
            )
            .await,
        Err(Error::UnknownConnection(_))
    ));
}

/// A sync that waits at a gate.
struct Slow {
    started: Arc<AtomicUsize>,
    gate: Arc<Notify>,
}

#[async_trait]
impl SyncFunction for Slow {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "slow".into(),
            integration: "crm".into(),
            models: vec!["S".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: true,
        }
    }

    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        self.started.fetch_add(1, Ordering::SeqCst);
        self.gate.notified().await;
        Ok(())
    }
}

async fn slow_harness() -> (Harness, Arc<AtomicUsize>, Arc<Notify>) {
    let started = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let h = ready_with(Registry::new().sync(Slow {
        started: started.clone(),
        gate: gate.clone(),
    }))
    .await;
    (h, started, gate)
}

async fn until_started(started: &AtomicUsize) {
    while started.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_sync_does_not_stall_the_background_loops() {
    let (h, started, gate) = slow_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    h.http.reply(
        "POST",
        "https://auth.crm.example.com/token",
        token_reply("at-bg", Some("rt-bg"), Some(3_600)),
    );
    let bg = h.san.start_background(BackgroundSettings {
        tick: Duration::from_secs(1),
        ..BackgroundSettings::default()
    });
    until_started(&started).await;
    // The token expires soon now. A later tick must refresh it.
    h.clock.advance(chrono::Duration::minutes(50));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let got = h
        .san
        .get_connection(
            "dev",
            &conn.key(),
            GetOptions {
                refresh_if_needed: false,
                force_refresh: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(got.credentials.bearer_token(), Some("at-bg"));
    assert_eq!(started.load(Ordering::SeqCst), 1, "one run at a time");
    gate.notify_waiters();
    bg.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stop_and_flush_do_not_wait_for_ever() {
    let (h, started, gate) = slow_harness().await;
    connect_crm(&h, "at-1", None, None).await;
    let bg = h.san.start_background(BackgroundSettings {
        tick: Duration::from_secs(1),
        ..BackgroundSettings::default()
    });
    until_started(&started).await;
    let stopped = tokio::time::timeout(Duration::from_secs(60), bg.stop()).await;
    assert!(stopped.is_ok(), "stop must not wait for a slow sync");
    assert!(
        !h.san.flush_within(Duration::from_secs(1)).await,
        "the slow sync still runs"
    );
    gate.notify_waiters();
    assert!(h.san.flush_within(Duration::from_secs(5)).await);
}

/// A sync that notes `last_sync_date` and takes ten minutes.
struct Timed {
    clock: Arc<OnceLock<Arc<ManualClock>>>,
    seen: Arc<Mutex<Vec<Option<DateTime<Utc>>>>>,
}

#[async_trait]
impl SyncFunction for Timed {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "timed".into(),
            integration: "crm".into(),
            models: vec!["T".into()],
            frequency: Duration::from_secs(60),
            auto_start: false,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        self.seen.lock().unwrap().push(ctx.last_sync_date());
        self.clock
            .get()
            .unwrap()
            .advance(chrono::Duration::minutes(10));
        Ok(())
    }
}

#[tokio::test]
async fn last_sync_date_is_the_start_of_the_last_successful_run() {
    let clock = Arc::new(OnceLock::new());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let h = ready_with(Registry::new().sync(Timed {
        clock: clock.clone(),
        seen: seen.clone(),
    }))
    .await;
    clock.set(h.clock.clone()).unwrap();
    let key = connect_crm(&h, "at", None, None).await.key();
    let first_start = now(&h);
    h.san.run_sync("dev", &key, "timed").await.unwrap();
    h.san.run_sync("dev", &key, "timed").await.unwrap();
    // Changes made during the first run are after its start.
    assert_eq!(*seen.lock().unwrap(), vec![None, Some(first_start)]);
}

#[tokio::test]
async fn two_processes_do_not_run_one_sync_at_once() {
    let runs = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let h = ready_with(registry(&runs, Some(gate.clone()))).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    stub_crm(&h);
    let other = builder(
        h.store.clone(),
        Arc::new(h.http.clone()) as Arc<dyn HttpTransport>,
        h.clock.clone(),
        registry(&runs, None),
    )
    .entropy(Arc::new(OsEntropy))
    .build()
    .unwrap();
    let san = h.san.clone();
    let k2 = key.clone();
    let first = tokio::spawn(async move { san.run_sync("dev", &k2, "contacts").await });
    while runs.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let second = other.run_sync("dev", &key, "contacts").await;
    assert!(matches!(second, Err(Error::Conflict(_))), "{second:?}");
    gate.notify_one();
    assert!(first.await.unwrap().unwrap().success);
    // The lease is free after the run.
    assert!(
        other
            .run_sync("dev", &key, "contacts")
            .await
            .unwrap()
            .success
    );
}

/// A sync that deletes its own connection during the run.
struct SelfDelete {
    san: Arc<OnceLock<SanMateo>>,
}

#[async_trait]
impl SyncFunction for SelfDelete {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "self-delete".into(),
            integration: "crm".into(),
            models: vec!["X".into()],
            frequency: Duration::from_secs(60),
            auto_start: false,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        ctx.batch_save("X", vec![json!({"id": "1"})]).await?;
        let san = self.san.get().unwrap();
        san.delete_connection(ctx.environment(), ctx.connection())
            .await?;
        ctx.batch_save("X", vec![json!({"id": "2"})]).await?;
        Ok(())
    }
}

#[tokio::test]
async fn deleting_a_connection_during_a_sync_leaves_no_rows() {
    let handle = Arc::new(OnceLock::new());
    let h = ready_with(Registry::new().sync(SelfDelete {
        san: handle.clone(),
    }))
    .await;
    handle.set(h.san.clone()).unwrap();
    let conn = connect_crm(&h, "at", None, None).await;
    let got = h.san.run_sync("dev", &conn.key(), "self-delete").await;
    assert!(matches!(got, Err(Error::UnknownConnection(_))), "{got:?}");
    assert_eq!(
        h.store
            .get_sync_state(conn.id, "self-delete")
            .await
            .unwrap(),
        None,
        "no sync state for a deleted connection"
    );
    let q = RecordQuery {
        model: "X".into(),
        limit: 10,
        ..RecordQuery::default()
    };
    assert!(h.store.list_records(conn.id, &q).await.unwrap().is_empty());
}

/// What a run of [`Paged`] saw: the checkpoint and the last sync date.
type Seen = Arc<Mutex<Vec<(Option<Value>, Option<DateTime<Utc>>)>>>;

/// A sync that reads its checkpoint, saves a page and a checkpoint, then
/// fails when `fail` is on, else clears the checkpoint.
struct Paged {
    seen: Seen,
    fail: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl SyncFunction for Paged {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "paged".into(),
            integration: "crm".into(),
            models: vec!["P".into()],
            frequency: Duration::from_secs(60),
            auto_start: false,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        let cp = ctx.get_checkpoint().await?;
        self.seen.lock().unwrap().push((cp, ctx.last_sync_date()));
        ctx.batch_save("P", vec![json!({"id": "1", "secret_page": 2})])
            .await?;
        ctx.save_checkpoint(json!({"page": 2})).await?;
        if self.fail.load(Ordering::SeqCst) {
            return Err(Error::Function("cut".into()));
        }
        ctx.clear_checkpoint().await
    }
}

#[tokio::test]
async fn checkpoints_resume_a_failed_run_and_a_reset_clears_them() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let h = ready_with(Registry::new().sync(Paged {
        seen: seen.clone(),
        fail: fail.clone(),
    }))
    .await;
    let conn = connect_crm(&h, "at", None, None).await;
    let key = conn.key();
    let r = h.san.run_sync("dev", &key, "paged").await.unwrap();
    assert!(!r.success);
    // The checkpoint is sealed in the store.
    let row = h
        .store
        .get_connection("dev", "crm", &key.connection_id)
        .await
        .unwrap()
        .unwrap();
    let stored = h
        .store
        .get_sync_state(row.id, "paged")
        .await
        .unwrap()
        .unwrap()
        .checkpoint
        .unwrap();
    assert!(!stored.contains("page"), "{stored}");
    fail.store(false, Ordering::SeqCst);
    assert!(h.san.run_sync("dev", &key, "paged").await.unwrap().success);
    let first_ok = seen.lock().unwrap().len();
    assert!(h.san.run_sync("dev", &key, "paged").await.unwrap().success);
    {
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].0, None);
        assert_eq!(seen[1].0, Some(json!({"page": 2})), "resumed");
        assert_eq!(seen[2].0, None, "cleared at the end");
        assert!(seen[2].1.is_some(), "a last sync date after a success");
        assert_eq!(first_ok, 2);
    }
    // A reset clears the checkpoint and the last sync date.
    fail.store(true, Ordering::SeqCst);
    h.san.run_sync("dev", &key, "paged").await.unwrap();
    h.san.reset_sync("dev", &key, "paged", false).await.unwrap();
    fail.store(false, Ordering::SeqCst);
    h.san.run_sync("dev", &key, "paged").await.unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap(), &(None, None));
    // The records stay without `empty_cache`.
    let q = RecordQuery {
        model: "P".into(),
        limit: 10,
        ..RecordQuery::default()
    };
    assert_eq!(h.store.list_records(row.id, &q).await.unwrap().len(), 1);
    h.san.reset_sync("dev", &key, "paged", true).await.unwrap();
    assert!(h.store.list_records(row.id, &q).await.unwrap().is_empty());
    // The trigger options do the same. `empty_cache` needs `reset`.
    let opts = san_mateo::TriggerOptions {
        reset: false,
        empty_cache: true,
    };
    assert!(matches!(
        h.san
            .trigger_syncs_with("dev", "crm", None, &["paged".into()], opts)
            .await,
        Err(Error::Invalid(_))
    ));
    let opts = san_mateo::TriggerOptions {
        reset: true,
        empty_cache: true,
    };
    assert_eq!(
        h.san
            .trigger_syncs_with("dev", "crm", None, &["paged".into()], opts)
            .await
            .unwrap(),
        1
    );
    h.san.flush().await;
    assert_eq!(seen.lock().unwrap().last().unwrap(), &(None, None));
    // A checkpoint outside a run of the sync: unknown sync.
    assert!(matches!(
        h.san.reset_sync("dev", &key, "nope", false).await,
        Err(Error::UnknownFunction(_))
    ));
}

#[tokio::test]
async fn a_connection_can_have_its_own_sync_frequency() {
    let runs = Arc::new(AtomicUsize::new(0));
    let h = ready_with(registry(&runs, None)).await;
    let a = connect_crm(&h, "at-a", None, None).await.key();
    let b = connect_crm(&h, "at-b", None, None).await.key();
    stub_crm(&h);
    assert_eq!(h.san.run_due_syncs().await.unwrap().len(), 2);
    let f = h
        .san
        .set_sync_frequency("dev", &a, "contacts", Some(Duration::from_secs(600)))
        .await
        .unwrap();
    assert_eq!(f, Duration::from_secs(600));
    h.clock.advance(chrono::Duration::minutes(11));
    let reports = h.san.run_due_syncs().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].connection, a);
    assert_eq!(reports[0].frequency, Duration::from_secs(600));
    let status = h
        .san
        .sync_status("dev", "crm", None, &["contacts".into()])
        .await
        .unwrap();
    let of = |id: &str| {
        status
            .iter()
            .find(|s| s.connection_id == id)
            .unwrap()
            .frequency
    };
    assert_eq!(of(&a.connection_id), Duration::from_secs(600));
    assert_eq!(of(&b.connection_id), Duration::from_secs(3_600));
    // Below 30 s is not valid.
    assert!(matches!(
        h.san
            .set_sync_frequency("dev", &a, "contacts", Some(Duration::from_secs(10)))
            .await,
        Err(Error::Invalid(_))
    ));
    // `None` goes back to the default.
    let f = h
        .san
        .set_sync_frequency("dev", &a, "contacts", None)
        .await
        .unwrap();
    assert_eq!(f, Duration::from_secs(3_600));
    assert!(matches!(
        h.san.set_sync_frequency("dev", &a, "nope", None).await,
        Err(Error::UnknownFunction(_))
    ));
}

#[tokio::test]
async fn pruned_records_keep_metadata_and_come_back_on_save() {
    let h = ready().await;
    let key = connect_crm(&h, "at", None, None).await.key();
    for (i, id) in ["1", "2", "3"].iter().enumerate() {
        h.san
            .save_records("dev", &key, "P", vec![json!({"id": id, "n": i})])
            .await
            .unwrap();
        h.clock.advance(chrono::Duration::seconds(1));
    }
    let list = |h: &Harness| {
        let san = h.san.clone();
        let key = key.clone();
        async move {
            san.list_records(
                "dev",
                &key,
                san_mateo::RecordsRequest {
                    model: "P".into(),
                    ..san_mateo::RecordsRequest::default()
                },
            )
            .await
            .unwrap()
            .records
        }
    };
    let before = list(&h).await;
    let until = before[1]["_nango_metadata"]["cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let out = h
        .san
        .prune_records("dev", &key, "P", &until, None)
        .await
        .unwrap();
    assert_eq!((out.count, out.has_more), (2, false));
    let after = list(&h).await;
    assert_eq!(after[0]["id"], "1");
    assert!(after[0].get("n").is_none(), "{}", after[0]);
    assert!(after[0]["_nango_metadata"]["pruned_at"].is_string());
    assert_eq!(
        after[0]["_nango_metadata"]["cursor"],
        before[0]["_nango_metadata"]["cursor"]
    );
    assert_eq!(after[2], before[2]);
    // The same data again gives it back. It is not a change.
    let o = h
        .san
        .save_records("dev", &key, "P", vec![json!({"id": "1", "n": 0})])
        .await
        .unwrap();
    assert_eq!(o.unchanged, vec!["1".to_owned()]);
    assert_eq!(list(&h).await[0], before[0]);
    // Limits and a bad cursor.
    assert!(matches!(
        h.san.prune_records("dev", &key, "P", &until, Some(0)).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        h.san.prune_records("dev", &key, "P", "bad", None).await,
        Err(Error::Invalid(_))
    ));
}

#[test]
fn frequencies_parse_in_the_vercel_ms_notation() {
    use san_mateo::parse_frequency as p;
    let s = Duration::from_secs;
    assert_eq!(p("every hour").unwrap(), s(3_600));
    assert_eq!(p("every 5 minutes").unwrap(), s(300));
    assert_eq!(p("30s").unwrap(), s(30));
    assert_eq!(p("2 days").unwrap(), s(172_800));
    assert_eq!(p("1h").unwrap(), s(3_600));
    assert_eq!(p("1.5h").unwrap(), s(5_400));
    assert_eq!(p("1w").unwrap(), s(604_800));
    assert_eq!(p("every day").unwrap(), s(86_400));
    assert_eq!(p("90000").unwrap(), s(90));
    for bad in ["", "every", "5 parsecs", "-1h", "h", "1e9999h"] {
        assert!(p(bad).is_err(), "{bad}");
    }
}

/// Fails with the text of the provider, or saves the records of `batch`.
struct NulSync {
    batch: Vec<Value>,
    error: Option<&'static str>,
}

#[async_trait]
impl SyncFunction for NulSync {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "nul".into(),
            integration: "crm".into(),
            models: vec!["Contact".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: false,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        if let Some(e) = self.error {
            return Err(Error::Function(e.to_owned()));
        }
        ctx.batch_save("Contact", self.batch.clone()).await?;
        Ok(())
    }
}

async fn run_nul_sync(sync: NulSync) -> (Harness, san_mateo::SyncRunReport) {
    let h = ready_with(Registry::new().sync(sync)).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    let report = h.san.run_sync("dev", &key, "nul").await.unwrap();
    (h, report)
}

/// The sync error names the record, so the author can find it (issue 222).
#[tokio::test]
async fn a_record_id_with_nul_fails_the_batch_and_names_the_record() {
    let batch = vec![json!({"id": "good"}), json!({"id": "b\u{0}"})];
    let (_, report) = run_nul_sync(NulSync { batch, error: None }).await;
    assert!(!report.success);
    let error = report.error.unwrap();
    assert!(error.contains("U+0000"), "{error}");
    assert!(error.contains(r#""b\0""#), "{error}");
}

/// Record data is sealed, so U+0000 in another field is good.
#[tokio::test]
async fn a_record_field_can_have_nul() {
    let batch = vec![json!({"id": "1", "note": "a\u{0}"})];
    let (_, report) = run_nul_sync(NulSync { batch, error: None }).await;
    assert!(report.success, "{:?}", report.error);
}

/// The state write must not fail on the text of the error. Then the sync
/// would stay `RUNNING`.
#[tokio::test]
async fn a_sync_error_with_nul_is_stored() {
    let (h, report) = run_nul_sync(NulSync {
        batch: vec![],
        error: Some("bad\u{0}reply"),
    })
    .await;
    assert!(!report.success);
    let filter = san_mateo::store::ConnectionFilter::default();
    let conns = h.store.list_connections("dev", &filter).await.unwrap();
    let states = h.store.list_sync_states(conns[0].id).await.unwrap();
    assert_eq!(states[0].status, SyncStatus::Error);
    let error = states[0].last_error.as_deref().unwrap();
    assert!(error.contains("bad\u{fffd}reply"), "{error:?}");
}
