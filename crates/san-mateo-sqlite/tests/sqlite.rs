//! `SqliteStore` on a real SQLite file.
//!
//! These tests need no database server, so they run in every CI run. Each
//! test opens its own file in a temporary directory. Most tests run on each
//! [`Kind`] of store.

#![expect(clippy::unwrap_used, reason = "a test fails loudly on a bad result")]

use std::sync::LazyLock;

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use san_mateo::clock::ManualClock;
use san_mateo::records::Change;
use san_mateo::store::Store;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    Catalog, ConnectOptions, ConnectSessionInput, EnvironmentConfig, GetOptions, KeyRing,
    MemoryTransport, NewIntegration, SanMateo, Secret,
};
use san_mateo_sqlite::{MIGRATIONS, SqliteStore};

#[macro_use]
mod common;

use common::{
    Kind, all_records, db_path, new_connection, new_env, open, row, store, sync_state, t, writes,
};
use serde_json::json;
use uuid::Uuid;

#[test]
fn the_store_is_send_and_sync() {
    fn check<T: Send + Sync + 'static>() {}
    check::<SqliteStore>();
}

async fn a_file_store_passes_the_conformance_suite(kind: Kind) {
    let (s, _dir) = store(kind).await;
    san_mateo::store::conformance::run_all(|| {
        let s = s.clone();
        async move { Arc::new(s) as Arc<dyn Store> }
    })
    .await;
}

#[tokio::test]
async fn a_memory_store_passes_the_conformance_suite() {
    let s = SqliteStore::open_in_memory().unwrap();
    s.migrate().await.unwrap();
    san_mateo::store::conformance::run_all(|| {
        let s = s.clone();
        async move { Arc::new(s) as Arc<dyn Store> }
    })
    .await;
}

async fn migrations_apply_once_and_are_idempotent(kind: Kind) {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let (a, b) = (open(kind, &path), open(kind, &path));
    // Two handles on one file migrate at the same time. One applies all
    // migrations, the other applies none.
    let (x, y) = tokio::join!(a.migrate(), b.migrate());
    let (x, y) = (x.unwrap(), y.unwrap());
    let all: Vec<&str> = MIGRATIONS.iter().map(|(v, _)| *v).collect();
    assert!(
        (x == all && y.is_empty()) || (x.is_empty() && y == all),
        "{x:?} {y:?}"
    );
    assert!(a.migrate().await.unwrap().is_empty());
}

/// The name and the bytes of each file in `dir`, other than the `-shm`
/// file, which holds only locks and an index of the WAL.
fn dir_bytes(dir: &std::path::Path) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| !e.file_name().to_string_lossy().ends_with("-shm"))
        .map(|e| (e.file_name(), std::fs::read(e.path()).unwrap()))
        .collect()
}

#[tokio::test]
async fn a_read_only_store_needs_a_file_and_makes_none() {
    let dir = tempfile::tempdir().unwrap();
    let err = SqliteStore::open_read_only(db_path(&dir)).unwrap_err();
    assert!(err.to_string().contains("sm.db"), "{err}");
    assert!(dir_bytes(dir.path()).is_empty());
}

#[tokio::test]
async fn a_read_only_store_changes_no_closed_file() {
    let dir = tempfile::tempdir().unwrap();
    // The name has each character that a URI must escape.
    let path = dir.path().join("a %3f?b#c.db");
    let s = SqliteStore::open(&path).unwrap();
    assert!(!s.is_migrated().await.unwrap());
    s.migrate().await.unwrap();
    drop(s);
    let before = dir_bytes(dir.path());
    assert_eq!(before.len(), 1, "SQLite removes the WAL at the last close");

    let r = SqliteStore::open_read_only(&path).unwrap();
    assert!(r.is_migrated().await.unwrap());
    assert!(r.list_integrations("dev").await.unwrap().is_empty());
    assert!(r.upsert_connection(row("dev", "c1")).await.is_err());
    drop(r);
    assert_eq!(dir_bytes(dir.path()), before);
    let files = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(files, 1, "no -shm file");
}

#[tokio::test]
async fn a_read_only_store_reads_the_wal_of_an_open_store_and_keeps_it() {
    let (s, dir) = store(Kind::Open).await;
    let before = dir_bytes(dir.path());
    assert!(before.len() > 1, "the open store has a WAL");
    let r = SqliteStore::open_read_only(db_path(&dir)).unwrap();
    // The migrations are only in the WAL.
    assert!(r.is_migrated().await.unwrap());
    drop(r);
    assert_eq!(dir_bytes(dir.path()), before);
    drop(s);
}

async fn a_store_without_migrations_gives_a_store_error(kind: Kind) {
    let dir = tempfile::tempdir().unwrap();
    let s = open(kind, &db_path(&dir));
    let err = s.get_integration("dev", "gh").await.unwrap_err();
    assert!(matches!(err, san_mateo::Error::Store(_)), "{err:?}");
}

#[tokio::test]
async fn open_fails_for_a_path_in_a_missing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("no-such-dir").join("sm.db");
    let err = SqliteStore::open(path).unwrap_err();
    assert!(matches!(err, san_mateo::Error::Store(_)), "{err:?}");
}

async fn data_survives_a_close_and_a_reopen(kind: Kind) {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let env = new_env();
    let stored = {
        let s = open(kind, &path);
        s.migrate().await.unwrap();
        let mut r = row(&env, "c1");
        r.credentials_expires_at = Some(Utc.timestamp_opt(1_700_000_000, 123_456_000).unwrap());
        r.end_user = Some(san_mateo::model::EndUser {
            id: "u1".into(),
            email: Some("u1@example.com".into()),
            display_name: Some("U One".into()),
            tags: BTreeMap::from([("team".to_owned(), "a".to_owned())]),
            organization: None,
        });
        let stored = s.upsert_connection(r).await.unwrap().row;
        s.upsert_records(stored.id, "m", writes(stored.id, "r", 3, "h"), t(1))
            .await
            .unwrap();
        s.put_sync_state(sync_state(stored.id)).await.unwrap();
        stored
    };
    let s = open(kind, &path);
    assert!(s.migrate().await.unwrap().is_empty());
    let got = s.get_connection(&env, "gh", "c1").await.unwrap().unwrap();
    // Microseconds and JSON columns come back exactly.
    assert_eq!(got, stored);
    assert_eq!(
        s.list_records(stored.id, &all_records(10))
            .await
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        s.get_sync_state(stored.id, "s").await.unwrap(),
        Some(sync_state(stored.id))
    );
}

async fn far_times_round_trip(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let env = new_env();
    let mut r = row(&env, "c1");
    // The store keeps microseconds, as Postgres does. So the test uses the
    // far times in whole microseconds.
    let whole = |t: DateTime<Utc>| DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap();
    r.credentials_expires_at = Some(whole(DateTime::<Utc>::MAX_UTC));
    r.last_fetched_at = Some(whole(DateTime::<Utc>::MIN_UTC));
    let stored = s.upsert_connection(r.clone()).await.unwrap().row;
    assert_eq!(stored.credentials_expires_at, r.credentials_expires_at);
    assert_eq!(stored.last_fetched_at, r.last_fetched_at);
}

async fn only_one_concurrent_writer_wins_a_version(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let env = new_env();
    let stored = s.upsert_connection(row(&env, "c1")).await.unwrap().row;
    let writes = (0..8).map(|i| {
        let s = s.clone();
        let mut w = stored.clone();
        w.credentials = format!("sm1.k.w{i}");
        async move { s.update_connection(&w).await.unwrap() }
    });
    let results = futures::future::join_all(writes).await;
    assert_eq!(results.iter().filter(|r| r.is_some()).count(), 1);
    let now = s.get_connection(&env, "gh", "c1").await.unwrap().unwrap();
    assert_eq!(now.version, stored.version + 1);
}

async fn two_handles_on_one_file_share_a_version_and_a_lease(kind: Kind) {
    let (a, dir) = store(kind).await;
    let b = open(kind, &db_path(&dir));
    let env = new_env();
    let stored = a.upsert_connection(row(&env, "c1")).await.unwrap().row;
    let mut wa = stored.clone();
    wa.credentials = "sm1.k.a".into();
    let mut wb = stored.clone();
    wb.credentials = "sm1.k.b".into();
    let (ra, rb) = tokio::join!(a.update_connection(&wa), b.update_connection(&wb));
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert_eq!(usize::from(ra.is_some()) + usize::from(rb.is_some()), 1);
    let now = t(0);
    let (la, lb) = tokio::join!(
        a.try_lease("sweep", "a", now, 10_000),
        b.try_lease("sweep", "b", now, 10_000)
    );
    assert_ne!(la.unwrap(), lb.unwrap());
}

async fn only_one_concurrent_owner_gets_a_lease(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let name = format!("lease-{}", Uuid::new_v4());
    let now = t(0);
    let tries = (0..8).map(|i| {
        let s = s.clone();
        let name = name.clone();
        async move {
            s.try_lease(&name, &format!("owner-{i}"), now, 10_000)
                .await
                .unwrap()
        }
    });
    let got = futures::future::join_all(tries).await;
    assert_eq!(got.iter().filter(|g| **g).count(), 1);
}

async fn concurrent_upserts_of_one_key_make_one_row(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let env = new_env();
    let ups = (0..8).map(|_| {
        let s = s.clone();
        let r = row(&env, "same");
        async move { s.upsert_connection(r).await.unwrap() }
    });
    let results = futures::future::join_all(ups).await;
    assert_eq!(results.iter().filter(|u| u.created).count(), 1);
    let ids: std::collections::HashSet<Uuid> = results.iter().map(|u| u.row.id).collect();
    assert_eq!(ids.len(), 1);
    let versions: std::collections::BTreeSet<i64> = results.iter().map(|u| u.row.version).collect();
    assert_eq!(versions, (0..8).collect());
}

async fn concurrent_record_batches_count_each_record_once(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let conn = new_connection(&s).await;
    let batches = (0..4).map(|_| {
        let s = s.clone();
        let rows = writes(conn, "", 20, "h");
        async move { s.upsert_records(conn, "m", rows, t(0)).await.unwrap() }
    });
    let results = futures::future::join_all(batches).await;
    let added: usize = results
        .iter()
        .map(|r| r.iter().filter(|(_, c)| *c == Change::Added).count())
        .sum();
    assert_eq!(added, 20);
    assert_eq!(
        s.list_records(conn, &all_records(100)).await.unwrap().len(),
        20
    );
}

async fn concurrent_batches_get_distinct_times(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let conn = new_connection(&s).await;
    let batches = (0..8).map(|b| {
        let s = s.clone();
        async move {
            s.upsert_records(conn, "m", writes(conn, &format!("b{b}-"), 5, "h"), t(0))
                .await
                .unwrap()
        }
    });
    futures::future::join_all(batches).await;
    let rows = s.list_records(conn, &all_records(100)).await.unwrap();
    assert_eq!(rows.len(), 40);
    let mut times: BTreeMap<String, std::collections::BTreeSet<i64>> = BTreeMap::new();
    for r in &rows {
        let batch = r.external_id.split('-').next().unwrap().to_owned();
        times
            .entry(batch)
            .or_default()
            .insert(r.updated_at.timestamp_micros());
    }
    assert!(times.values().all(|t| t.len() == 1), "{times:?}");
    let all: std::collections::BTreeSet<i64> = times.values().flatten().copied().collect();
    assert_eq!(all.len(), 8, "{times:?}");
}

async fn results_come_back_in_input_order(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let conn = new_connection(&s).await;
    let mut rows = writes(conn, "r", 10, "h");
    rows.reverse();
    let expected: Vec<String> = rows.iter().map(|w| w.external_id.clone()).collect();
    let out = s.upsert_records(conn, "m", rows, t(0)).await.unwrap();
    let got: Vec<String> = out.into_iter().map(|(e, _)| e).collect();
    assert_eq!(got, expected);
}

async fn the_schema_cascades_connection_deletes(kind: Kind) {
    let (s, dir) = store(kind).await;
    let conn = new_connection(&s).await;
    s.upsert_records(conn, "m", writes(conn, "r", 2, "h"), t(0))
        .await
        .unwrap();
    s.put_sync_state(sync_state(conn)).await.unwrap();
    // A plain SQL delete, with no help from `SqliteStore`. SQLite checks
    // foreign keys only when the connection turns them on.
    let raw = rusqlite::Connection::open(db_path(&dir)).unwrap();
    raw.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
        .unwrap();
    raw.execute(
        "DELETE FROM sm_connections WHERE id = ?1",
        [conn.to_string()],
    )
    .unwrap();
    assert!(
        s.list_records(conn, &all_records(10))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(s.get_sync_state(conn, "s").await.unwrap(), None);
}

#[tokio::test]
async fn a_record_for_a_missing_connection_is_refused_by_the_schema() {
    let (_s, dir) = store(Kind::Open).await;
    let raw = rusqlite::Connection::open(db_path(&dir)).unwrap();
    raw.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    let err = raw.execute(
        "INSERT INTO sm_records (connection, model, id, external_id, data, data_hash, created_at, updated_at) \
         VALUES (?1, 'm', ?2, 'x', 'd', 'h', 0, 0)",
        [Uuid::new_v4().to_string(), Uuid::new_v4().to_string()],
    );
    assert!(err.is_err());
}

/// Fails when `value` is not a sealed value `sm1.<key>.<nonce>.<ciphertext>`.
///
/// The key, the nonce and the ciphertext are base64url, so a sealed value
/// cannot hold the plaintext JSON of the credentials (it has quotes). Do not
/// look for a short token such as `at2` in a sealed value: the ciphertext is
/// random, and a 3-letter token occurs in it in about 1 of 1000 seals.
fn assert_sealed(value: &str) {
    let parts: Vec<&str> = value.split('.').collect();
    assert_eq!(parts.len(), 4, "a sealed value has 4 parts");
    assert_eq!(parts[0], "sm1", "a sealed value starts with sm1");
    assert!(
        parts[1..].iter().all(|part| !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')),
        "a sealed value is base64url after its prefix"
    );
}

/// Returns a service on `s` with one OAuth provider, `crm`.
fn crm_service(s: &SqliteStore, http: &MemoryTransport, env: &str) -> SanMateo {
    let catalog = Catalog::from_yaml_str(
        "crm:\n  display_name: CRM\n  auth_mode: OAUTH2\n  authorization_url: https://auth.crm.example.com/a\n  token_url: https://auth.crm.example.com/t\n  proxy:\n    base_url: https://api.crm.example.com\n",
    )
    .unwrap();
    SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new(env, format!("sk_{env}")))
        .catalog(catalog)
        .store(Arc::new(s.clone()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(Arc::new(http.clone()))
        .clock(Arc::new(ManualClock::new(t(0))))
        .build()
        .unwrap()
}

async fn the_service_runs_on_sqlite(kind: Kind) {
    let (s, _dir) = store(kind).await;
    let http = MemoryTransport::new();
    let env = new_env();
    let san = crm_service(&s, &http, &env);
    san.create_integration(
        &env,
        NewIntegration {
            unique_key: "crm".into(),
            provider: "crm".into(),
            client_id: Some("id".into()),
            client_secret: Some(Secret::new("secret")),
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    let token = san
        .create_connect_session(&env, ConnectSessionInput::default())
        .await
        .unwrap()
        .token;
    let url = san
        .oauth_start(token.expose(), "crm", ConnectOptions::default())
        .await
        .unwrap();
    let state = url::Url::parse(&url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    http.reply(
        "POST",
        "https://auth.crm.example.com/t",
        HttpResponse::json(
            200,
            &json!({"access_token": "at", "refresh_token": "rt", "expires_in": 60}),
        ),
    );
    let cb = BTreeMap::from([
        ("code".to_owned(), "c".to_owned()),
        ("state".to_owned(), state),
    ]);
    let conn = san.oauth_callback(&cb).await.unwrap();
    // The token expires in 60 s, so a read refreshes it.
    http.reply(
        "POST",
        "https://auth.crm.example.com/t",
        HttpResponse::json(200, &json!({"access_token": "at2", "expires_in": 3600})),
    );
    let fresh = san
        .get_connection(&env, &conn.key(), GetOptions::default())
        .await
        .unwrap();
    assert_eq!(fresh.credentials.bearer_token(), Some("at2"));
    assert_eq!(fresh.credentials.refresh_token(), Some("rt"));
    // The stored credentials are sealed, never plaintext.
    let stored = s
        .get_connection(&env, "crm", &conn.connection_id)
        .await
        .unwrap()
        .unwrap();
    assert_sealed(&stored.credentials);
    let out = san
        .save_records(
            &env,
            &conn.key(),
            "M",
            vec![json!({"id": 1}), json!({"id": 2})],
        )
        .await
        .unwrap();
    assert_eq!(out.added.len(), 2);
    let page = san
        .list_records(
            &env,
            &conn.key(),
            san_mateo::RecordsRequest {
                model: "M".into(),
                limit: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(page.next_cursor.is_some());
    san.delete_connection(&env, &conn.key()).await.unwrap();
    assert!(
        s.get_connection(&env, "crm", &conn.connection_id)
            .await
            .unwrap()
            .is_none()
    );
}

/// The route migration fills the route table for the connections that
/// exist before it, so their webhooks find them after the upgrade.
#[tokio::test]
async fn the_route_migration_fills_the_table_for_old_connections() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    // The migrations before the route migration. The route migration and
    // each later one apply after the rows are in.
    let at = MIGRATIONS
        .iter()
        .position(|(v, _)| *v == "20261212120000_connection_routes")
        .unwrap();
    let (before, after) = MIGRATIONS.split_at(at);
    let after: Vec<&str> = after.iter().map(|(v, _)| *v).collect();
    {
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute_batch(
            "CREATE TABLE sm_schema_migrations \
             (version TEXT PRIMARY KEY NOT NULL, applied_at INTEGER NOT NULL) STRICT",
        )
        .unwrap();
        for (version, sql) in before {
            raw.execute_batch(sql).unwrap();
            raw.execute(
                "INSERT INTO sm_schema_migrations (version, applied_at) VALUES (?1, 0)",
                [version],
            )
            .unwrap();
        }
        for (n, config) in [
            r#"{"installation_id": 42, "team.id": "T1"}"#,
            r#"{"installation_id": "42"}"#,
            r#"{"installation_id": 43, "x": {"y": 42}}"#,
            "{}",
        ]
        .into_iter()
        .enumerate()
        {
            raw.execute(
                "INSERT INTO sm_connections (id, environment, provider_config_key, \
                 connection_id, provider, credentials, connection_config, metadata, tags, \
                 created_at, updated_at) \
                 VALUES (?1, 'prod', 'hooks', ?2, 'hooks', 'sm1.k.x', ?3, '{}', '{}', ?4, ?4)",
                rusqlite::params![
                    Uuid::new_v4().to_string(),
                    format!("c{n}"),
                    config,
                    i64::try_from(n).unwrap()
                ],
            )
            .unwrap();
        }
    }
    let s = SqliteStore::open(&path).unwrap();
    assert_eq!(s.migrate().await.unwrap(), after);
    let find = async |key: &str, value: &str| {
        let filter = san_mateo::store::ConnectionFilter {
            provider_config_key: Some("hooks".to_owned()),
            connection_config: Some((key.to_owned(), value.to_owned())),
            ..Default::default()
        };
        s.list_connections("prod", &filter)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.connection_id)
            .collect::<Vec<_>>()
    };
    // The refresh sweep reads each old row until it finds that no refresh
    // can renew it: the migration cannot open the sealed credentials.
    let old = s
        .list_connections("prod", &san_mateo::store::ConnectionFilter::default())
        .await
        .unwrap();
    assert_eq!(old.len(), 4);
    assert!(old.iter().all(|r| r.refreshable));
    assert_eq!(find("installation_id", "42").await, vec!["c0", "c1"]);
    assert_eq!(find("team.id", "T1").await, vec!["c0"]);
    assert_eq!(find("installation_id", "43").await, vec!["c2"]);
    assert!(find("x", "42").await.is_empty());
}

/// Reads the stored JSON of the sync state `s` with plain SQL.
fn raw_sync_data(dir: &tempfile::TempDir, conn: Uuid) -> serde_json::Value {
    let raw = rusqlite::Connection::open(db_path(dir)).unwrap();
    let text: String = raw
        .query_row(
            "SELECT data FROM sm_sync_states WHERE connection = ?1 AND sync_name = 's'",
            [conn.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A pause of many syncs changes all states or none, and `paused` stays a
/// JSON boolean.
async fn a_pause_of_many_syncs_changes_all_or_none(kind: Kind) {
    let (s, dir) = store(kind).await;
    let conn = new_connection(&s).await;
    s.put_sync_state(sync_state(conn)).await.unwrap();
    let state = |connection, name: &str, paused| san_mateo::store::SyncStateRow {
        sync_name: name.to_owned(),
        paused,
        ..sync_state(connection)
    };
    s.set_syncs_paused(vec![state(conn, "s", true), state(conn, "t", true)])
        .await
        .unwrap();
    assert_eq!(raw_sync_data(&dir, conn)["paused"], json!(true));
    let gone = Uuid::new_v4();
    let r = s
        .set_syncs_paused(vec![state(conn, "s", false), state(gone, "s", false)])
        .await;
    assert!(
        matches!(&r, Err(san_mateo::Error::UnknownConnection(id)) if *id == gone.to_string()),
        "{r:?}"
    );
    let states = s.list_sync_states(conn).await.unwrap();
    assert_eq!(states.len(), 2);
    assert!(states.iter().all(|r| r.paused), "the batch changed a state");
}

async fn sync_state_writes_keep_json_types_and_old_rows(kind: Kind) {
    let (s, dir) = store(kind).await;
    let conn = new_connection(&s).await;
    let mut first = sync_state(conn);
    first.last_error = Some("caf\u{e9} \"quoted\" \\ / \u{1f600}".into());
    s.put_sync_state(first.clone()).await.unwrap();
    assert_eq!(s.get_sync_state(conn, "s").await.unwrap(), Some(first));
    // A row from before `frequency_override_ms` and `checkpoint` has no key
    // for them. Its pause is on.
    let raw = rusqlite::Connection::open(db_path(&dir)).unwrap();
    raw.execute_batch("PRAGMA busy_timeout = 5000;").unwrap();
    raw.execute(
        "UPDATE sm_sync_states SET data = ?2 WHERE connection = ?1 AND sync_name = 's'",
        rusqlite::params![
            conn.to_string(),
            json!({
                "status": "SUCCESS",
                "frequency_ms": 60_000,
                "paused": true,
                "last_started_at": null,
                "last_finished_at": null,
                "last_success_at": null,
                "last_error": null,
                "last_counts": {"added": 1, "updated": 2, "deleted": 3}
            })
            .to_string()
        ],
    )
    .unwrap();
    // The end of a run keeps the pause, and the missing keys read as none.
    let mut run = sync_state(conn);
    run.status = san_mateo::store::SyncStatus::Error;
    run.last_error = Some("boom".into());
    s.put_sync_state(run.clone()).await.unwrap();
    let got = s.get_sync_state(conn, "s").await.unwrap().unwrap();
    assert!(got.paused);
    assert_eq!(got.status, san_mateo::store::SyncStatus::Error);
    assert_eq!(got.last_error.as_deref(), Some("boom"));
    assert_eq!(got.frequency_override_ms, None);
    assert_eq!(got.checkpoint, None);
    let data = raw_sync_data(&dir, conn);
    assert_eq!(data["paused"], json!(true), "the pause is a JSON boolean");
    assert_eq!(data["frequency_override_ms"], json!(null));
    assert_eq!(data["checkpoint"], json!(null));
    // Each single-field write keeps the JSON type of its field.
    s.set_sync_paused(sync_state(conn)).await.unwrap();
    s.set_sync_frequency(san_mateo::store::SyncStateRow {
        frequency_override_ms: Some(120_000),
        ..sync_state(conn)
    })
    .await
    .unwrap();
    s.set_sync_checkpoint(san_mateo::store::SyncStateRow {
        checkpoint: Some("sm1.k.cp".into()),
        ..sync_state(conn)
    })
    .await
    .unwrap();
    let data = raw_sync_data(&dir, conn);
    assert_eq!(data["paused"], json!(false));
    assert_eq!(data["frequency_override_ms"], json!(120_000));
    assert_eq!(data["checkpoint"], json!("sm1.k.cp"));
    assert_eq!(data["status"], json!("ERROR"));
    assert_eq!(data["last_error"], json!("boom"));
    let got = s.get_sync_state(conn, "s").await.unwrap().unwrap();
    assert!(!got.paused);
    assert_eq!(got.frequency_override_ms, Some(120_000));
    assert_eq!(got.checkpoint.as_deref(), Some("sm1.k.cp"));
}

on_each_kind!(
    a_file_store_passes_the_conformance_suite,
    migrations_apply_once_and_are_idempotent,
    a_store_without_migrations_gives_a_store_error,
    data_survives_a_close_and_a_reopen,
    far_times_round_trip,
    only_one_concurrent_writer_wins_a_version,
    two_handles_on_one_file_share_a_version_and_a_lease,
    only_one_concurrent_owner_gets_a_lease,
    concurrent_upserts_of_one_key_make_one_row,
    concurrent_record_batches_count_each_record_once,
    concurrent_batches_get_distinct_times,
    results_come_back_in_input_order,
    the_schema_cascades_connection_deletes,
    the_service_runs_on_sqlite,
    sync_state_writes_keep_json_types_and_old_rows,
    a_pause_of_many_syncs_changes_all_or_none,
);

/// The `seq` migration keeps the order `(at, id)` for the rows that exist,
/// so a cursor from before the upgrade still points at the same place. The
/// new rows come after all of them (issue 164).
#[tokio::test]
async fn the_grant_call_seq_migration_keeps_the_place_of_old_cursors() {
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(&dir);
    let at = MIGRATIONS
        .iter()
        .position(|(v, _)| *v == "20261224013728_grant_call_seq")
        .unwrap();
    let (before, after) = MIGRATIONS.split_at(at);
    let ids: Vec<Uuid> = (1..=3).map(Uuid::from_u128).collect();
    {
        let c = san_mateo_sqlite::rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE sm_schema_migrations \
             (version TEXT PRIMARY KEY NOT NULL, applied_at INTEGER NOT NULL) STRICT",
        )
        .unwrap();
        for (version, sql) in before {
            c.execute_batch(sql).unwrap();
            c.execute(
                "INSERT INTO sm_schema_migrations (version, applied_at) VALUES (?1, 0)",
                [version],
            )
            .unwrap();
        }
        // The inserts are not in the order of the export: 3, 1, 2.
        for (id, sec) in [(ids[2], 9), (ids[0], 5), (ids[1], 5)] {
            c.execute_batch(&format!(
                "INSERT INTO sm_grant_calls (id, environment, grant_id, integration, method, \
                 path, verdict, at) VALUES ('{id}', 'prod', '{id}', 'gh', 'GET', '/a', 0, {sec})"
            ))
            .unwrap();
        }
    }
    let s = open(Kind::Open, &path);
    let after: Vec<&str> = after.iter().map(|(v, _)| *v).collect();
    assert_eq!(s.migrate().await.unwrap(), after);
    let new = san_mateo::store::GrantCallRow {
        id: Uuid::new_v4(),
        environment: "prod".to_owned(),
        grant_id: ids[0],
        integration: "gh".to_owned(),
        connection_id: None,
        method: "GET".to_owned(),
        path: "/late".to_owned(),
        status: Some(200),
        verdict: 0,
        at: Utc.timestamp_opt(0, 0).unwrap(),
        goal: None,
        intent: None,
    };
    s.insert_grant_call(new.clone()).await.unwrap();
    let list = async |after: Option<Uuid>| {
        s.list_environment_grant_calls("prod", after, 10)
            .await
            .unwrap()
            .iter()
            .map(|c| c.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(list(None).await, [ids[0], ids[1], ids[2], new.id]);
    assert_eq!(list(Some(ids[0])).await, [ids[1], ids[2], new.id]);
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
