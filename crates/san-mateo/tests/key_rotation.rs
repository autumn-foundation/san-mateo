//! Encryption key rotation (ADR 0052): the key report and the re-seal.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use san_mateo::clock::OsEntropy;
use san_mateo::service::KeyUse;
use san_mateo::store::{SealedChange, SealedColumn};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    ConnectOptions, ConnectionKey, GetOptions, HttpTransport, KeyReport, KeyRing, KeyState,
    MemoryTransport, NewIntegration, RecordsRequest, Registry, Result, SanMateo, Secret, Store,
    SyncContext, SyncFunction, SyncSpec,
};
use serde_json::json;
use tokio::sync::{Notify, Semaphore};

const TOKEN_URL: &str = "https://auth.crm.example.com/token";
/// More than one page of the re-seal.
const NOTES: usize = 130;
/// The new key. Each ring with `k2` in one test run has the same bytes.
static K2: LazyLock<[u8; 32]> = LazyLock::new(random_key);

/// Saves [`NOTES`] records and a checkpoint.
struct Notes;

#[async_trait]
impl SyncFunction for Notes {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "notes".into(),
            integration: "crm".into(),
            models: vec!["Note".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: false,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        if let Some(cp) = ctx.get_checkpoint().await? {
            assert_eq!(cp, json!({"page": "cp-secret"}));
        }
        let notes = (0..NOTES)
            .map(|i| json!({"id": i.to_string(), "text": "note-secret"}))
            .collect();
        ctx.batch_save("Note", notes).await?;
        ctx.save_checkpoint(json!({"page": "cp-secret"})).await
    }
}

/// The ring after a rotation: `k1` is old and gives the lookup hashes,
/// `k2` is active.
fn rotated() -> KeyRing {
    both().activate("k2").unwrap()
}

/// The ring of a server that knows `k2` and still seals with `k1`.
fn both() -> KeyRing {
    keys().with_key("k2", *K2).unwrap()
}

/// Another process on the store of `h`.
fn process(h: &Harness, ring: KeyRing, transport: Arc<dyn HttpTransport>) -> SanMateo {
    builder(
        h.store.clone(),
        transport,
        h.clock.clone(),
        Registry::new().sync(Notes),
    )
    .key_ring(ring)
    // Each process needs its own lease owner id.
    .entropy(Arc::new(OsEntropy))
    .build()
    .unwrap()
}

fn with_ring(h: &Harness, ring: KeyRing) -> SanMateo {
    process(h, ring, Arc::new(h.http.clone()))
}

fn key<'a>(report: &'a KeyReport, id: &str) -> &'a KeyUse {
    report.keys.iter().find(|k| k.id == id).unwrap()
}

async fn access_token(san: &SanMateo, key: &ConnectionKey) -> Result<String> {
    let options = GetOptions {
        refresh_if_needed: false,
        force_refresh: false,
    };
    let conn = san.get_connection("dev", key, options).await?;
    Ok(conn.credentials.bearer_token().unwrap().to_owned())
}

#[tokio::test]
async fn a_reseal_moves_each_kind_of_value_and_frees_the_old_key() {
    let h = ready_with(Registry::new().sync(Notes)).await;
    h.san
        .create_integration(
            "prod",
            NewIntegration {
                unique_key: "hooked".to_owned(),
                provider: "crm".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("prod-secret")),
                webhook_secret: Some(Secret::new("hook-secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    let conn = connect_crm(&h, "at-1", Some("rt-1"), None).await.key();
    h.san.run_sync("dev", &conn, "notes").await.unwrap();
    let signing = h.san.rotate_webhook_signing_key("dev", None).await.unwrap();
    // An OAuth flow that is open during the re-seal.
    let session = session(&h).await;
    let url = h
        .san
        .oauth_start(&session, "crm", ConnectOptions::default())
        .await
        .unwrap();

    // Before the rotation, the only key is active.
    let before = h.san.encryption_keys().await.unwrap();
    assert!(before.all_active());
    assert_eq!(before.keys.len(), 1);
    assert_eq!(before.keys[0].state, KeyState::Active);
    let total = before.keys[0].total();
    assert_eq!(
        before.keys[0].sealed.keys().copied().collect::<Vec<_>>(),
        SealedColumn::ALL,
        "the test has each kind of value"
    );
    assert_eq!(before.keys[0].sealed[&SealedColumn::Record], NOTES as u64);

    // After it, the old key is in use, and the report changes nothing.
    let san = with_ring(&h, rotated());
    let report = san.encryption_keys().await.unwrap();
    assert!(!report.all_active());
    assert_eq!(key(&report, "k1").state, KeyState::InUse);
    assert_eq!(key(&report, "k1").sealed, before.keys[0].sealed);
    assert_eq!(key(&report, "k2").state, KeyState::Active);
    assert_eq!(key(&report, "k2").total(), 0);
    assert_eq!(san.encryption_keys().await.unwrap(), report);

    let done = san.reseal().await.unwrap();
    assert_eq!(done.resealed, total);
    assert_eq!((done.changed, done.busy, done.unreadable), (0, 0, 0));
    assert!(done.keys.all_active());
    assert_eq!(key(&done.keys, "k1").state, KeyState::Lookup);
    assert_eq!(key(&done.keys, "k2").sealed, before.keys[0].sealed);
    // A second run has nothing to do.
    let again = san.reseal().await.unwrap();
    assert_eq!((again.resealed, again.keys), (0, done.keys));

    // No value needs `k1`: a ring without it opens each value. Its lookup
    // hashes differ, so no token of `k1` works in it.
    let fresh = KeyRing::new("k2", *K2).unwrap();
    let only = with_ring(&h, fresh);
    assert_eq!(access_token(&only, &conn).await.unwrap(), "at-1");
    let page = only
        .list_records(
            "dev",
            &conn,
            RecordsRequest {
                model: "Note".to_owned(),
                limit: Some(1000),
                ..RecordsRequest::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.records.len(), NOTES);
    assert!(page.records.iter().all(|r| r["text"] == "note-secret"));
    // The sync checks its checkpoint.
    only.run_sync("dev", &conn, "notes").await.unwrap();
    let row = h.store.get_environment_state("dev").await.unwrap().unwrap();
    let aad = san_mateo::crypto::aad(&["environment_webhook_signing_key", "dev"]);
    let sealed = row.webhook_signing_key.unwrap();
    assert_eq!(
        rotated().open(&sealed, &aad).unwrap(),
        signing.expose().as_bytes()
    );

    // The open OAuth flow ends with its PKCE verifier and client secret.
    let mut callback = std::collections::BTreeMap::new();
    callback.insert("code".to_owned(), "code-2".to_owned());
    callback.insert("state".to_owned(), query_of(&url)["state"].clone());
    h.http
        .reply("POST", TOKEN_URL, token_reply("at-2", None, None));
    let conn = san.oauth_callback(&callback).await.unwrap();
    assert_eq!(access_token(&san, &conn.key()).await.unwrap(), "at-2");
}

#[tokio::test]
async fn a_reseal_changes_no_version_and_no_time() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", None, None).await.key();
    let before = h
        .store
        .get_connection("dev", "crm", &conn.connection_id)
        .await
        .unwrap()
        .unwrap();
    h.clock.advance(chrono::Duration::hours(1));
    with_ring(&h, rotated()).reseal().await.unwrap();
    let mut after = h
        .store
        .get_connection("dev", "crm", &conn.connection_id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.credentials.starts_with("sm1.k2."));
    after.credentials.clone_from(&before.credentials);
    assert_eq!(after, before);
}

#[tokio::test]
async fn the_report_names_unused_missing_and_unknown_keys() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", None, None).await.key();
    // `k3` is in the ring and seals nothing.
    let ring = rotated().with_key("k3", random_key()).unwrap();
    let report = with_ring(&h, ring).encryption_keys().await.unwrap();
    assert_eq!(key(&report, "k3").state, KeyState::Unused);
    assert!(
        report
            .to_string()
            .contains("k3: unused; 0 values; you can remove the key"),
        "{report}"
    );

    // An operator removed `k1` too early.
    let lost = with_ring(&h, KeyRing::new("k2", *K2).unwrap());
    let done = lost.reseal().await.unwrap();
    assert_eq!(done.resealed, 0);
    assert_eq!(done.unreadable, key(&done.keys, "k1").total());
    assert_eq!(key(&done.keys, "k1").state, KeyState::Missing);
    assert!(!done.keys.all_active());

    // A value from another row, and a value that San Mateo did not seal.
    // The re-seal keeps both, and the report does not show the text.
    let row = |id: &str| vec!["dev".to_owned(), id.to_owned()];
    let read = |v: Vec<san_mateo::store::SealedValue>, id: &str| {
        v.into_iter().find(|v| v.row[1] == id).unwrap().sealed
    };
    let column = SealedColumn::ClientSecret;
    let all = h.store.list_sealed(column, "-", None, 100).await.unwrap();
    let (crm, zen) = (read(all.clone(), "crm"), read(all, "zen"));
    let changes = vec![
        SealedChange {
            row: row("crm"),
            from: crm,
            to: zen.clone(),
        },
        SealedChange {
            row: row("zen"),
            from: zen.clone(),
            to: "plain.text.secret".to_owned(),
        },
    ];
    assert_eq!(h.store.replace_sealed(column, changes).await.unwrap(), 2);
    let done = with_ring(&h, rotated()).reseal().await.unwrap();
    assert_eq!(done.unreadable, 2);
    assert_eq!(done.resealed, 1, "the credentials");
    let unknown = key(&done.keys, "");
    assert_eq!((unknown.state, unknown.total()), (KeyState::Missing, 1));
    let text = done.to_string();
    assert!(text.contains("(no key id): missing; 1 values"), "{text}");
    assert!(!text.contains("text") && !text.contains("plain"), "{text}");
    let left = h.store.list_sealed(column, "-", None, 100).await.unwrap();
    assert_eq!(read(left.clone(), "crm"), zen);
    assert_eq!(read(left, "zen"), "plain.text.secret");
    assert_eq!(
        access_token(&with_ring(&h, rotated()), &conn)
            .await
            .unwrap(),
        "at-1"
    );
}

/// Holds each token call until the test opens the gate.
struct Gate {
    http: MemoryTransport,
    entered: Notify,
    open: Semaphore,
}

#[async_trait]
impl HttpTransport for Gate {
    async fn send(
        &self,
        request: HttpRequest,
    ) -> std::result::Result<HttpResponse, TransportError> {
        if request.url == TOKEN_URL {
            self.entered.notify_one();
            self.open.acquire().await.unwrap().forget();
        }
        self.http.send(request).await
    }
}

fn gate(h: &Harness) -> Arc<Gate> {
    Arc::new(Gate {
        http: h.http.clone(),
        entered: Notify::new(),
        open: Semaphore::new(0),
    })
}

const fn force() -> GetOptions {
    GetOptions {
        refresh_if_needed: true,
        force_refresh: true,
    }
}

/// A provider can end the old refresh token at each refresh. So a lost
/// refresh result is a lost connection.
#[tokio::test]
async fn a_reseal_does_not_lose_the_tokens_of_a_refresh_in_another_process() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3600))
        .await
        .key();
    let gate = gate(&h);
    let server = process(&h, both(), gate.clone());
    let refresh = tokio::spawn({
        let (server, conn) = (server.clone(), conn.clone());
        async move { server.get_connection("dev", &conn, force()).await }
    });
    gate.entered.notified().await;

    let tool = with_ring(&h, rotated());
    let done = tool.reseal().await.unwrap();
    assert_eq!(done.busy, 1, "{done}");
    assert_eq!(
        key(&done.keys, "k1").sealed,
        [(SealedColumn::Credentials, 1)].into()
    );

    h.http
        .reply("POST", TOKEN_URL, token_reply("at-2", Some("rt-2"), None));
    gate.open.add_permits(1);
    let fresh = refresh.await.unwrap().unwrap();
    assert_eq!(fresh.credentials.bearer_token(), Some("at-2"));

    // The next run gets it.
    let done = tool.reseal().await.unwrap();
    assert_eq!((done.resealed, done.busy), (1, 0));
    assert!(done.keys.all_active());
    assert_eq!(access_token(&tool, &conn).await.unwrap(), "at-2");
}

#[tokio::test]
async fn a_reseal_waits_for_a_refresh_in_its_own_process() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3600))
        .await
        .key();
    let gate = gate(&h);
    let san = process(&h, rotated(), gate.clone());
    let refresh = tokio::spawn({
        let (san, conn) = (san.clone(), conn.clone());
        async move { san.get_connection("dev", &conn, force()).await }
    });
    gate.entered.notified().await;
    let reseal = tokio::spawn({
        let san = san.clone();
        async move { san.reseal().await }
    });
    // Let the re-seal reach the credentials.
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    h.http
        .reply("POST", TOKEN_URL, token_reply("at-2", Some("rt-2"), None));
    gate.open.add_permits(1);
    let fresh = refresh.await.unwrap().unwrap();
    assert_eq!(fresh.credentials.bearer_token(), Some("at-2"));
    let done = reseal.await.unwrap().unwrap();
    assert_eq!((done.changed, done.busy), (1, 0), "{done}");
    assert!(done.keys.all_active(), "{done}");
    assert_eq!(access_token(&san, &conn).await.unwrap(), "at-2");
}
