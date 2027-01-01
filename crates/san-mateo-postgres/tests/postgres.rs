//! `PgStore` against a real Postgres (AC18).
//!
//! The tests need `SAN_MATEO_TEST_DATABASE_URL`. With no URL, they print a
//! note and pass. CI sets the URL.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::LazyLock;

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use san_mateo::clock::ManualClock;
use san_mateo::records::RecordQuery;
use san_mateo::store::{ConnectionRow, RecordWrite, Store, conformance};
use san_mateo::transport::HttpResponse;
use san_mateo::{
    Catalog, ConnectOptions, ConnectSessionInput, EnvironmentConfig, GetOptions, KeyRing,
    MemoryTransport, NewIntegration, SanMateo, Secret,
};
use san_mateo_postgres::PgStore;
use serde_json::json;
use uuid::Uuid;

/// Returns a migrated store, or `None` when no database is set.
///
/// Each test makes its own pool: a pool connection lives on the runtime of
/// the test that opened it.
async fn store() -> Option<PgStore> {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return None;
    };
    let s = PgStore::connect(&url, 16).unwrap();
    s.migrate().await.unwrap();
    Some(s)
}

#[tokio::test]
async fn pg_store_passes_the_conformance_suite() {
    let Some(s) = store().await else { return };
    conformance::run_all(|| {
        let s = s.clone();
        async move { Arc::new(s) as Arc<dyn Store> }
    })
    .await;
}

#[tokio::test]
async fn migrations_are_idempotent_and_concurrent_safe() {
    let Some(s) = store().await else { return };
    let (a, b) = tokio::join!(s.migrate(), s.migrate());
    assert!(a.unwrap().is_empty());
    assert!(b.unwrap().is_empty());
}

fn row(env: &str, cid: &str) -> ConnectionRow {
    ConnectionRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        provider_config_key: "gh".to_owned(),
        connection_id: cid.to_owned(),
        provider: "github".to_owned(),
        credentials: "sm1.k.x".to_owned(),
        credentials_expires_at: None,
        connection_config: json!({}),
        metadata: json!({}),
        tags: BTreeMap::new(),
        end_user: None,
        webhook_url_override: None,
        created_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
        updated_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
        last_fetched_at: None,
        last_refresh_success: None,
        last_refresh_failure: None,
        refresh_attempts: 0,
        refresh_exhausted: false,
        version: 0,
        refreshable: true,
    }
}

#[tokio::test]
async fn only_one_concurrent_writer_wins_a_version() {
    let Some(s) = store().await else { return };
    let env = format!("env-{}", Uuid::new_v4().simple());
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

#[tokio::test]
async fn only_one_concurrent_owner_gets_a_lease() {
    let Some(s) = store().await else { return };
    let name = format!("lease-{}", Uuid::new_v4());
    // A far-future time: the purge in the parallel conformance test does not
    // remove this lease.
    let now = Utc.timestamp_opt(4_100_000_000, 0).unwrap();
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

#[tokio::test]
async fn concurrent_upserts_of_one_key_make_one_row() {
    let Some(s) = store().await else { return };
    let env = format!("env-{}", Uuid::new_v4().simple());
    let ups = (0..8).map(|_| {
        let s = s.clone();
        let r = row(&env, "same");
        async move { s.upsert_connection(r).await.unwrap() }
    });
    let results = futures::future::join_all(ups).await;
    assert_eq!(results.iter().filter(|u| u.created).count(), 1);
    let ids: std::collections::HashSet<Uuid> = results.iter().map(|u| u.row.id).collect();
    assert_eq!(ids.len(), 1);
}

/// Adds a connection in a new environment and returns its id.
async fn new_connection(s: &PgStore) -> Uuid {
    let env = format!("env-{}", Uuid::new_v4().simple());
    s.upsert_connection(row(&env, "c1")).await.unwrap().row.id
}

fn writes(conn: Uuid, prefix: &str, n: usize, hash: &str) -> Vec<RecordWrite> {
    (0..n)
        .map(|i| {
            let ext = format!("{prefix}{i}");
            RecordWrite {
                id: san_mateo::records::record_id(conn, "m", &ext),
                external_id: ext.clone(),
                data: format!("sm1.k.{ext}.{hash}"),
                data_hash: hash.to_owned(),
            }
        })
        .collect()
}

#[tokio::test]
async fn concurrent_record_batches_count_each_record_once() {
    let Some(s) = store().await else { return };
    let conn = new_connection(&s).await;
    let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
    let batches = (0..4).map(|_| {
        let s = s.clone();
        let rows: Vec<RecordWrite> = (0..20)
            .map(|i| RecordWrite {
                id: san_mateo::records::record_id(conn, "m", &i.to_string()),
                external_id: i.to_string(),
                data: format!("sm1.k.{i}"),
                data_hash: "h".to_owned(),
            })
            .collect();
        async move { s.upsert_records(conn, "m", rows, now).await.unwrap() }
    });
    let results = futures::future::join_all(batches).await;
    let added: usize = results
        .iter()
        .map(|r| {
            r.iter()
                .filter(|(_, c)| *c == san_mateo::records::Change::Added)
                .count()
        })
        .sum();
    assert_eq!(added, 20);
    let q = RecordQuery {
        model: "m".into(),
        limit: 100,
        ..RecordQuery::default()
    };
    assert_eq!(s.list_records(conn, &q).await.unwrap().len(), 20);
}

#[tokio::test]
async fn the_service_runs_on_postgres() {
    let Some(s) = store().await else { return };
    let http = MemoryTransport::new();
    let catalog = Catalog::from_yaml_str(
        "crm:\n  display_name: CRM\n  auth_mode: OAUTH2\n  authorization_url: https://auth.crm.example.com/a\n  token_url: https://auth.crm.example.com/t\n  proxy:\n    base_url: https://api.crm.example.com\n",
    )
    .unwrap();
    let env = format!("env-{}", Uuid::new_v4().simple());
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new(&env, format!("sk_{env}")))
        .catalog(catalog)
        .store(Arc::new(s.clone()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(Arc::new(http.clone()))
        // A far-future clock: the conformance suite purges expired rows of
        // the shared database at times near 1_700_000_000, and that purge
        // must not drop the OAuth state of this test.
        .clock(Arc::new(ManualClock::new(
            Utc.timestamp_opt(4_100_000_000, 0).unwrap(),
        )))
        .build()
        .unwrap();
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
}

#[tokio::test]
async fn concurrent_batches_get_distinct_times() {
    let Some(s) = store().await else { return };
    let conn = new_connection(&s).await;
    let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
    let batches = (0..8).map(|b| {
        let s = s.clone();
        async move {
            s.upsert_records(conn, "m", writes(conn, &format!("b{b}-"), 5, "h"), now)
                .await
                .unwrap()
        }
    });
    futures::future::join_all(batches).await;
    let q = RecordQuery {
        model: "m".into(),
        limit: 100,
        ..RecordQuery::default()
    };
    let rows = s.list_records(conn, &q).await.unwrap();
    assert_eq!(rows.len(), 40);
    // One time for each batch, and no time for two batches: a reader with a
    // cursor in one batch cannot miss a batch that commits later.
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

#[tokio::test]
async fn opposite_order_batches_do_not_deadlock() {
    let Some(s) = store().await else { return };
    let conn = new_connection(&s).await;
    let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
    s.upsert_records(conn, "m", writes(conn, "r", 40, "h0"), now)
        .await
        .unwrap();
    for round in 0..5 {
        let forward = writes(conn, "r", 40, &format!("f{round}"));
        let mut backward = writes(conn, "r", 40, &format!("b{round}"));
        backward.reverse();
        let (a, b) = tokio::join!(
            s.upsert_records(conn, "m", forward, now),
            s.upsert_records(conn, "m", backward, now)
        );
        a.unwrap();
        b.unwrap();
    }
}

#[tokio::test]
async fn the_schema_cascades_connection_deletes() {
    use diesel_async::RunQueryDsl as _;
    let Some(s) = store().await else { return };
    let conn = new_connection(&s).await;
    let now = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
    s.upsert_records(conn, "m", writes(conn, "r", 2, "h"), now)
        .await
        .unwrap();
    s.put_sync_state(san_mateo::store::SyncStateRow {
        connection: conn,
        sync_name: "s".into(),
        status: san_mateo::store::SyncStatus::Success,
        frequency_ms: 60_000,
        paused: false,
        last_started_at: None,
        last_finished_at: None,
        last_success_at: None,
        last_error: None,
        last_counts: san_mateo::store::SyncCounts::default(),
        frequency_override_ms: None,
        checkpoint: None,
    })
    .await
    .unwrap();
    // A plain SQL delete, with no help from `PgStore`.
    let mut c = s.pool().get().await.unwrap();
    diesel::sql_query("DELETE FROM sm_connections WHERE id = $1")
        .bind::<diesel::sql_types::Uuid, _>(conn)
        .execute(&mut c)
        .await
        .unwrap();
    let q = RecordQuery {
        model: "m".into(),
        limit: 10,
        ..RecordQuery::default()
    };
    assert!(s.list_records(conn, &q).await.unwrap().is_empty());
    assert_eq!(s.get_sync_state(conn, "s").await.unwrap(), None);
}

/// The config lookup keeps the number text of Postgres (`->>`): the GIN
/// probe finds `1.5` for `1.50` and `1000` for `1e3`, and the exact check
/// refuses them. These cases are not in the conformance suite, because
/// SQLite writes the text of a decimal in another way.
#[tokio::test]
async fn the_config_lookup_keeps_the_postgres_number_text() {
    let Some(s) = store().await else { return };
    let env = format!("env-{}", Uuid::new_v4().simple());
    for (id, config) in [
        ("dec", json!({"k": 1.50})),
        ("exp", json!({"k": 1e3})),
        (
            "big",
            serde_json::from_str::<serde_json::Value>(r#"{"k": 123456789012345678901234567890}"#)
                .unwrap(),
        ),
        ("text", json!({"k": "1.50"})),
    ] {
        let mut r = row(&env, id);
        r.connection_config = config;
        s.upsert_connection(r).await.unwrap();
    }
    let find = async |value: &str| {
        let filter = san_mateo::store::ConnectionFilter {
            provider_config_key: Some("gh".to_owned()),
            connection_config: Some(("k".to_owned(), value.to_owned())),
            ..Default::default()
        };
        let mut ids: Vec<String> = s
            .list_connections(&env, &filter)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.connection_id)
            .collect();
        ids.sort();
        ids
    };
    // Each value matches the text that `->>` gives for the stored number.
    let text = async |id: &str| {
        use diesel_async::RunQueryDsl as _;
        #[derive(diesel::QueryableByName)]
        struct T {
            #[diesel(sql_type = diesel::sql_types::Text)]
            t: String,
        }
        let mut c = s.pool().get().await.unwrap();
        diesel::sql_query(
            "SELECT connection_config ->> 'k' AS t FROM sm_connections \
             WHERE environment = $1 AND connection_id = $2",
        )
        .bind::<diesel::sql_types::Text, _>(&env)
        .bind::<diesel::sql_types::Text, _>(id)
        .get_result::<T>(&mut c)
        .await
        .unwrap()
        .t
    };
    for id in ["dec", "exp", "big"] {
        let stored = text(id).await;
        assert_eq!(find(&stored).await, vec![id.to_owned()], "{id}: {stored}");
    }
    // serde_json writes 1.50 as 1.5 and 1e3 as 1000.0.
    assert_eq!(find("1.5").await, vec!["dec".to_owned()]);
    assert_eq!(find("1000.0").await, vec!["exp".to_owned()]);
    assert_eq!(find("1.50").await, vec!["text".to_owned()]);
    assert!(find("1e3").await.is_empty());
    assert!(find("1000").await.is_empty());
    assert!(find("1.500").await.is_empty());
}

/// The route migration fills the route table for the connections that
/// exist before it, so their webhooks find them after the upgrade. The test
/// runs in a schema of its own, so it can stop before the last migration.
#[tokio::test]
async fn the_route_migration_fills_the_table_for_old_connections() {
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, SimpleAsyncConnection as _};
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let schema = format!("routes_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&url).await.unwrap();
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{sep}options=-csearch_path%3D{schema}");
    // The migrations before the route migration. The route migration and
    // each later one apply after the rows are in.
    let at = san_mateo_postgres::MIGRATIONS
        .iter()
        .position(|(v, _)| *v == "20261212120000_connection_routes")
        .unwrap();
    let (before, after) = san_mateo_postgres::MIGRATIONS.split_at(at);
    let empty = PgStore::connect(&scoped, 1).unwrap();
    assert!(!empty.is_migrated().await.unwrap(), "the schema is empty");
    drop(empty);
    let after: Vec<&str> = after.iter().map(|(v, _)| *v).collect();
    {
        let mut c = AsyncPgConnection::establish(&scoped).await.unwrap();
        c.batch_execute(
            "CREATE TABLE sm_schema_migrations (version TEXT PRIMARY KEY, \
             applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        )
        .await
        .unwrap();
        for (version, sql) in before {
            c.batch_execute(sql).await.unwrap();
            c.batch_execute(&format!(
                "INSERT INTO sm_schema_migrations (version) VALUES ('{version}')"
            ))
            .await
            .unwrap();
        }
        c.batch_execute(
            r#"INSERT INTO sm_connections (id, environment, provider_config_key, connection_id,
               provider, credentials, connection_config, metadata, tags, created_at, updated_at)
               VALUES
               (gen_random_uuid(), 'prod', 'hooks', 'c0', 'hooks', 'sm1.k.x',
                '{"installation_id": 42, "team.id": "T1"}', '{}', '{}', now(), now()),
               (gen_random_uuid(), 'prod', 'hooks', 'c1', 'hooks', 'sm1.k.x',
                '{"installation_id": "42"}', '{}', '{}', now() + interval '1 second', now()),
               (gen_random_uuid(), 'prod', 'hooks', 'c2', 'hooks', 'sm1.k.x',
                '{"installation_id": 43, "x": {"y": 42}}', '{}', '{}', now(), now()),
               (gen_random_uuid(), 'prod', 'hooks', 'c3', 'hooks', 'sm1.k.x',
                '[42]', '{}', '{}', now(), now())"#,
        )
        .await
        .unwrap();
    }
    let s = PgStore::connect(&scoped, 2).unwrap();
    assert!(s.is_migrated().await.unwrap(), "an older version migrated");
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
    assert!(find("0", "42").await.is_empty());
    drop(s);
    admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

/// The backend process id of the one connection of a pool of size 1.
async fn pool_pid(s: &PgStore) -> i32 {
    use diesel::sql_types::Integer;
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Pid {
        #[diesel(sql_type = Integer)]
        pid: i32,
    }
    let mut c = s.pool().get().await.unwrap();
    diesel::sql_query("SELECT pg_backend_pid() AS pid")
        .get_result::<Pid>(&mut *c)
        .await
        .unwrap()
        .pid
}

/// Stops the backend `pid` from another connection.
async fn terminate(url: &str, pid: i32) {
    use diesel::sql_types::{Bool, Integer};
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
    #[derive(diesel::QueryableByName)]
    struct Done {
        #[diesel(sql_type = Bool)]
        done: bool,
    }
    let mut admin = AsyncPgConnection::establish(url).await.unwrap();
    let d = diesel::sql_query("SELECT pg_terminate_backend($1) AS done")
        .bind::<Integer, _>(pid)
        .get_result::<Done>(&mut admin)
        .await
        .unwrap();
    assert!(d.done, "the backend did not stop");
    // The function only sends a signal. On a slow machine the backend can
    // stop much later. A call that comes before that gets the stop message,
    // and the next call finds the socket closed: then two calls fail.
    for _ in 0..1_000 {
        let gone = diesel::sql_query(
            "SELECT NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1) AS done",
        )
        .bind::<Integer, _>(pid)
        .get_result::<Done>(&mut admin)
        .await
        .unwrap();
        if gone.done {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the backend {pid} did not stop in 20 seconds");
}

/// A connection that was idle for the check limit or longer gets a check
/// query before the pool gives it out. When the server closed it, the pool
/// opens a new connection and the store call succeeds (issue 91).
#[tokio::test]
async fn the_pool_replaces_a_dead_idle_connection() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let s =
        PgStore::connect_with_idle_check(&url, 1, std::time::Duration::from_millis(100)).unwrap();
    s.migrate().await.unwrap();
    let pid = pool_pid(&s).await;
    terminate(&url, pid).await;
    // Idle for 200 ms > 100 ms: the check finds the dead socket.
    s.list_integrations("env-idle-check").await.unwrap();
    assert_ne!(
        pool_pid(&s).await,
        pid,
        "the pool must open a new connection"
    );
}

/// The last statement that the backend `pid` ran, from another connection.
async fn last_query(url: &str, pid: i32) -> String {
    use diesel::sql_types::{Integer, Text};
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
    #[derive(diesel::QueryableByName)]
    struct Q {
        #[diesel(sql_type = Text)]
        query: String,
    }
    let mut admin = AsyncPgConnection::establish(url).await.unwrap();
    diesel::sql_query("SELECT query FROM pg_stat_activity WHERE pid = $1")
        .bind::<Integer, _>(pid)
        .get_result::<Q>(&mut admin)
        .await
        .unwrap()
        .query
}

/// The plan of a statement text with open parameters, when the planner must
/// use an index that has the order of the statement.
async fn ordered_plan(url: &str, sql: &str) -> String {
    use diesel::sql_types::Text;
    use diesel_async::{
        AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _,
    };
    #[derive(diesel::QueryableByName)]
    struct Line {
        #[diesel(sql_type = Text)]
        line: String,
    }
    let mut c = AsyncPgConnection::establish(url).await.unwrap();
    // The test tables are small: with no `SET`, a scan and a sort is cheap.
    c.batch_execute(
        "SET enable_seqscan = off; SET enable_bitmapscan = off; SET enable_sort = off; \
         CREATE FUNCTION pg_temp.plan_of(q text) RETURNS SETOF text LANGUAGE plpgsql AS \
         $f$ BEGIN RETURN QUERY EXECUTE 'EXPLAIN (GENERIC_PLAN, COSTS OFF) ' || q; END $f$",
    )
    .await
    .unwrap();
    let lines: Vec<Line> = diesel::sql_query("SELECT l AS line FROM pg_temp.plan_of($1) AS l")
        .bind::<Text, _>(sql)
        .load(&mut c)
        .await
        .unwrap();
    let lines: Vec<String> = lines.into_iter().map(|l| l.line).collect();
    lines.join("\n")
}

/// A page of records and a page of the audit export start at their cursor
/// in the index. A cursor in a `Filter` line reads all rows before the
/// cursor again for each page.
#[tokio::test]
async fn a_page_starts_at_its_cursor_in_the_index() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let s =
        PgStore::connect_with_idle_check(&url, 1, std::time::Duration::from_secs(3_600)).unwrap();
    s.migrate().await.unwrap();
    let pid = pool_pid(&s).await;
    let at = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
    let query = RecordQuery {
        model: "m".to_owned(),
        limit: 100,
        cursor: Some(san_mateo::records::Cursor {
            updated_at_us: at.timestamp_micros(),
            id: Uuid::nil(),
        }),
        ..RecordQuery::default()
    };
    s.list_records(Uuid::new_v4(), &query).await.unwrap();
    let records = last_query(&url, pid).await;
    let env = format!("env-{}", Uuid::new_v4());
    let call = grant_call(&env, 0);
    s.insert_grant_call(call.clone()).await.unwrap();
    s.list_environment_grant_calls(&env, Some(call.id), 100)
        .await
        .unwrap();
    let calls = last_query(&url, pid).await;
    for (sql, index, bound) in [
        (
            records,
            "sm_records_cursor",
            "ROW(updated_at, id) > ROW($3, $4)",
        ),
        (calls, "sm_grant_calls_env_seq", "seq > $2"),
    ] {
        let plan = ordered_plan(&url, &sql).await;
        assert!(plan.contains(&format!("using {index} on")), "{sql}\n{plan}");
        assert!(plan.contains(bound), "{sql}\n{plan}");
        assert!(!plan.contains("Filter:"), "{sql}\n{plan}");
    }
}

/// A page of the refresh sweep starts at its cursor in the partial index
/// `sm_connections_expiry`. A cursor in a `Filter` line reads all rows
/// before the cursor again for each page.
#[tokio::test]
async fn a_sweep_page_starts_at_its_cursor_in_the_index() {
    use diesel::sql_types::Text;
    use diesel_async::{RunQueryDsl as _, SimpleAsyncConnection as _};
    #[derive(diesel::QueryableByName)]
    struct Prepared {
        #[diesel(sql_type = Text)]
        name: String,
    }
    #[derive(diesel::QueryableByName)]
    struct Line {
        #[diesel(sql_type = Text, column_name = "QUERY PLAN")]
        line: String,
    }
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    // A pool of one connection keeps the prepared statement of the store. A
    // query with an SQL literal is not kept: then this test finds none.
    let s = PgStore::connect(&url, 1).unwrap();
    s.migrate().await.unwrap();
    let at = Utc.timestamp_opt(1_700_000_000, 0).unwrap();
    let before = at + chrono::Duration::hours(1);
    s.connections_expiring_before(before, Some((at, Uuid::nil())), 100)
        .await
        .unwrap();
    let mut c = s.pool().get().await.unwrap();
    let page: Prepared = diesel::sql_query(
        "SELECT name FROM pg_prepared_statements \
         WHERE statement LIKE 'SELECT \"sm_connections\"%LIMIT%'",
    )
    .get_result(&mut c)
    .await
    .unwrap();
    // The test tables are small: with no `SET`, a scan and a sort is cheap.
    // A plan for open parameters cannot use the partial index.
    c.batch_execute(
        "SET enable_seqscan = off; SET enable_bitmapscan = off; SET enable_sort = off; \
         SET plan_cache_mode = force_custom_plan",
    )
    .await
    .unwrap();
    let lines: Vec<Line> = diesel::sql_query(format!(
        "EXPLAIN (COSTS OFF) EXECUTE \"{}\"(false, '{before}', '{at}', '{}', 100)",
        page.name,
        Uuid::nil()
    ))
    .load(&mut c)
    .await
    .unwrap();
    let plan: Vec<String> = lines.into_iter().map(|l| l.line).collect();
    let plan = plan.join("\n");
    assert!(plan.contains("using sm_connections_expiry on"), "{plan}");
    assert!(
        plan.contains("ROW(credentials_expires_at, id) > ROW("),
        "{plan}"
    );
    assert!(!plan.contains("Filter:"), "{plan}");
}

/// A busy connection goes out with no check query, and an idle one gets
/// the check (issue 91). `pg_stat_activity` shows the last statement of
/// the pool connection after a checkout.
#[tokio::test]
async fn only_an_idle_connection_gets_the_check_query() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    for (limit, checked) in [
        (std::time::Duration::from_secs(3_600), false),
        (std::time::Duration::ZERO, true),
    ] {
        let s = PgStore::connect_with_idle_check(&url, 1, limit).unwrap();
        let pid = pool_pid(&s).await;
        assert!(last_query(&url, pid).await.contains("pg_backend_pid"));
        let c = s.pool().get().await.unwrap();
        let q = last_query(&url, pid).await;
        drop(c);
        assert_eq!(
            q.contains("pg_backend_pid"),
            !checked,
            "limit {limit:?}: {q}"
        );
        assert_eq!(q.trim() == "SELECT $1", checked, "limit {limit:?}: {q}");
    }
}

/// With no check, a connection that the server closed fails at most one
/// store call. Then the pool does not give it out again.
#[tokio::test]
async fn a_dead_busy_connection_fails_at_most_one_call() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let s =
        PgStore::connect_with_idle_check(&url, 1, std::time::Duration::from_secs(3_600)).unwrap();
    s.migrate().await.unwrap();
    let pid = pool_pid(&s).await;
    terminate(&url, pid).await;
    // This call can fail: no check query finds the dead socket first.
    let first = s.list_integrations("env-idle-check").await;
    s.list_integrations("env-idle-check").await.unwrap();
    assert_ne!(pool_pid(&s).await, pid);
    eprintln!("first call after the stop: ok = {}", first.is_ok());
}

/// `PgStore::connect` checks a connection only after
/// `policy::POOL_CHECK_IDLE_MS` of idle time, and a new pool works.
#[tokio::test]
async fn connect_uses_the_policy_idle_limit() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    assert_eq!(
        san_mateo_postgres::POOL_CHECK_IDLE,
        std::time::Duration::from_millis(san_mateo::policy::POOL_CHECK_IDLE_MS)
    );
    let s = PgStore::connect(&url, 2).unwrap();
    s.migrate().await.unwrap();
    s.list_integrations("env-idle-check").await.unwrap();
}

/// The `xmax` of a connection row. A row lock (`FOR KEY SHARE`) sets it to
/// the id of the transaction that locks the row.
async fn connection_xmax(url: &str, id: Uuid) -> String {
    use diesel::sql_types::Text;
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
    #[derive(diesel::QueryableByName)]
    struct X {
        #[diesel(sql_type = Text)]
        xmax: String,
    }
    let mut admin = AsyncPgConnection::establish(url).await.unwrap();
    diesel::sql_query("SELECT xmax::text AS xmax FROM sm_connections WHERE id = $1")
        .bind::<diesel::sql_types::Uuid, _>(id)
        .get_result::<X>(&mut admin)
        .await
        .unwrap()
        .xmax
}

/// A sync state write is one statement. A write that changes a stored
/// sync state does not lock the row of its connection: the foreign key
/// keeps the rule, with no row lock and no WAL record for the lock. An
/// unknown connection still gives `UnknownConnection`.
#[tokio::test]
async fn a_sync_state_write_is_one_statement_and_does_not_lock_the_connection() {
    use san_mateo::store::{SyncCounts, SyncStateRow, SyncStatus};
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let s =
        PgStore::connect_with_idle_check(&url, 1, std::time::Duration::from_secs(3_600)).unwrap();
    s.migrate().await.unwrap();
    let conn = new_connection(&s).await;
    let state = |status| SyncStateRow {
        connection: conn,
        sync_name: "contacts".to_owned(),
        status,
        frequency_ms: 60_000,
        paused: false,
        last_started_at: None,
        last_finished_at: None,
        last_success_at: None,
        last_error: None,
        last_counts: SyncCounts::default(),
        frequency_override_ms: None,
        checkpoint: None,
    };
    s.put_sync_state(state(SyncStatus::Running)).await.unwrap();
    let pid = pool_pid(&s).await;
    let before = connection_xmax(&url, conn).await;
    s.put_sync_state(state(SyncStatus::Success)).await.unwrap();
    let q = last_query(&url, pid).await;
    assert!(
        q.trim_start().starts_with("INSERT INTO sm_sync_states"),
        "{q}"
    );
    assert_eq!(
        connection_xmax(&url, conn).await,
        before,
        "the connection row got a lock"
    );
    assert_eq!(
        s.get_sync_state(conn, "contacts")
            .await
            .unwrap()
            .map(|r| r.status),
        Some(SyncStatus::Success)
    );
    let missing = SyncStateRow {
        connection: Uuid::new_v4(),
        ..state(SyncStatus::Running)
    };
    assert!(matches!(
        s.put_sync_state(missing).await,
        Err(san_mateo::Error::UnknownConnection(_))
    ));
}

/// A pause of up to 50 syncs is one statement. It changes all states or
/// none, and the error names the connection that does not exist. A longer
/// list changes each state one time, and keeps the order of a repeated state.
#[tokio::test]
async fn a_pause_of_many_syncs_is_one_statement() {
    use san_mateo::store::{SyncCounts, SyncStateRow, SyncStatus};
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let s =
        PgStore::connect_with_idle_check(&url, 1, std::time::Duration::from_secs(3_600)).unwrap();
    s.migrate().await.unwrap();
    let conns = [new_connection(&s).await, new_connection(&s).await];
    let state = |connection, name: &str, paused| SyncStateRow {
        connection,
        sync_name: name.to_owned(),
        status: SyncStatus::Success,
        frequency_ms: 60_000,
        paused,
        last_started_at: None,
        last_finished_at: None,
        last_success_at: None,
        last_error: None,
        last_counts: SyncCounts::default(),
        frequency_override_ms: None,
        checkpoint: None,
    };
    let pid = pool_pid(&s).await;
    let batch = conns
        .into_iter()
        .flat_map(|conn| ["contacts", "deals"].map(|name| state(conn, name, true)))
        .collect();
    s.set_syncs_paused(batch).await.unwrap();
    let q = last_query(&url, pid).await;
    assert!(
        q.starts_with("INSERT INTO sm_sync_states") && q.contains("unnest("),
        "{q}"
    );
    let gone = Uuid::new_v4();
    let batch = vec![
        state(conns[0], "contacts", false),
        state(conns[1], "contacts", false),
        state(gone, "contacts", false),
    ];
    let r = s.set_syncs_paused(batch).await;
    assert!(
        matches!(&r, Err(san_mateo::Error::UnknownConnection(id)) if *id == gone.to_string()),
        "{r:?}"
    );
    for conn in conns {
        let states = s.list_sync_states(conn).await.unwrap();
        assert_eq!(states.len(), 2);
        assert!(states.iter().all(|r| r.paused), "the batch changed a state");
    }
    // 121 states in three statements. The first state comes again as the
    // last one, with the other value.
    let conn = conns[0];
    let mut long: Vec<_> = (0..121)
        .map(|n| state(conn, &format!("sync-{n:03}"), true))
        .collect();
    long.push(state(conn, "sync-000", false));
    s.set_syncs_paused(long).await.unwrap();
    let states = s.list_sync_states(conn).await.unwrap();
    assert_eq!(states.len(), 2 + 121);
    let running: Vec<_> = states.iter().filter(|r| !r.paused).collect();
    assert_eq!(running.len(), 1);
    assert_eq!(running[0].sync_name, "sync-000");
}

/// `GET /records?filter=added,updated` with the key of one environment
/// gives no record of another environment.
#[tokio::test]
async fn a_record_filter_reads_only_its_connection() {
    let Some(s) = store().await else { return };
    let tag = Uuid::new_v4().simple().to_string();
    let envs = [format!("fa-{tag}"), format!("fb-{tag}")];
    let mut builder = SanMateo::builder()
        .server_url("https://sm.example.com")
        .catalog(
            Catalog::from_yaml_str(
                "keyed:\n  display_name: Keyed\n  auth_mode: API_KEY\n  proxy:\n    base_url: https://api.keyed.example.com\n",
            )
            .unwrap(),
        )
        .store(Arc::new(s))
        .key_ring(KeyRing::new("k1", [7; 32]).unwrap())
        .transport(Arc::new(MemoryTransport::new()));
    for env in &envs {
        builder = builder.environment(EnvironmentConfig::new(env, format!("sk_{env}")));
    }
    let san = builder.build().unwrap();
    let key = san_mateo::ConnectionKey::new("keyed", "c1");
    let read = |filter: Option<&str>| san_mateo::RecordsRequest {
        model: "M".to_owned(),
        filter: filter.map(str::to_owned),
        ..Default::default()
    };
    // The second environment saves first, so its records are older. It
    // prunes them: a pruned record has no sealed data to open.
    for (env, id) in [(&envs[1], "secret-id-of-b"), (&envs[0], "own-id-of-a")] {
        san.create_integration(
            env,
            NewIntegration {
                unique_key: "keyed".into(),
                provider: "keyed".into(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
        san.import_connection(
            env,
            san_mateo::ImportConnection {
                connection_id: Some("c1".to_owned()),
                provider_config_key: "keyed".to_owned(),
                credentials: san_mateo::Credentials::ApiKey {
                    api_key: Secret::new("k"),
                },
                connection_config: serde_json::Map::new(),
                metadata: serde_json::Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
        for v in [1, 2] {
            san.save_records(env, &key, "M", vec![json!({"id": id, "v": v})])
                .await
                .unwrap();
        }
        let page = san.list_records(env, &key, read(None)).await.unwrap();
        let cursor = page.records[0]["_nango_metadata"]["cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        san.prune_records(env, &key, "M", &cursor, None)
            .await
            .unwrap();
    }
    let page = san
        .list_records(&envs[0], &key, read(Some("added,updated")))
        .await
        .unwrap();
    let ids: Vec<&str> = page
        .records
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["own-id-of-a"]);
}

/// A grant call log entry of `env` that started at second `at`.
fn grant_call(env: &str, at: i64) -> san_mateo::store::GrantCallRow {
    san_mateo::store::GrantCallRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        grant_id: Uuid::new_v4(),
        integration: "gh".to_owned(),
        connection_id: None,
        method: "GET".to_owned(),
        path: "/user".to_owned(),
        status: Some(200),
        verdict: 0,
        at: Utc.timestamp_opt(1_700_000_000 + at, 0).unwrap(),
        goal: None,
        intent: None,
    }
}

/// Two servers log a call at the same time. The insert of the second one
/// waits for the commit of the first one, so the export never shows the
/// second row while a row before it is not visible (issue 164). An insert
/// in another environment does not wait.
#[tokio::test]
async fn grant_calls_of_an_environment_commit_in_the_order_of_the_export() {
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, SimpleAsyncConnection as _};
    let Some(s) = store().await else { return };
    let url = std::env::var("SAN_MATEO_TEST_DATABASE_URL").unwrap();
    let env = format!("env-{}", Uuid::new_v4());
    let (first, second) = (Uuid::new_v4(), grant_call(&env, 1));
    // The SQL of a server of the version before `seq`: a trigger numbers it.
    let mut open = AsyncPgConnection::establish(&url).await.unwrap();
    open.batch_execute(&format!(
        "BEGIN; INSERT INTO sm_grant_calls (id, environment, grant_id, integration, method, \
         path, verdict, at) VALUES ('{first}', '{env}', '{first}', 'gh', 'GET', '/a', 0, now())"
    ))
    .await
    .unwrap();
    let task = tokio::spawn({
        let (s, second) = (s.clone(), second.clone());
        async move { s.insert_grant_call(second).await }
    });
    // The other environment goes through while the first insert is open.
    let other = grant_call(&format!("env-{}", Uuid::new_v4()), 1);
    s.insert_grant_call(other).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!task.is_finished(), "the second insert must wait");
    assert!(
        s.list_environment_grant_calls(&env, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    open.batch_execute("COMMIT").await.unwrap();
    task.await.unwrap().unwrap();
    let ids: Vec<Uuid> = s
        .list_environment_grant_calls(&env, None, 10)
        .await
        .unwrap()
        .iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(ids, [first, second.id]);
}

/// The `seq` migration keeps the order `(at, id)` for the rows that exist,
/// so a cursor from before the upgrade still points at the same place. The
/// new rows come after all of them.
#[tokio::test]
async fn the_grant_call_seq_migration_keeps_the_place_of_old_cursors() {
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, SimpleAsyncConnection as _};
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let schema = format!("seq_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&url).await.unwrap();
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{sep}options=-csearch_path%3D{schema}");
    let at = san_mateo_postgres::MIGRATIONS
        .iter()
        .position(|(v, _)| *v == "20261224013728_grant_call_seq")
        .unwrap();
    let (before, after) = san_mateo_postgres::MIGRATIONS.split_at(at);
    let ids: Vec<Uuid> = (1..=3).map(Uuid::from_u128).collect();
    {
        let mut c = AsyncPgConnection::establish(&scoped).await.unwrap();
        c.batch_execute(
            "CREATE TABLE sm_schema_migrations (version TEXT PRIMARY KEY, \
             applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        )
        .await
        .unwrap();
        for (version, sql) in before {
            c.batch_execute(sql).await.unwrap();
            c.batch_execute(&format!(
                "INSERT INTO sm_schema_migrations (version) VALUES ('{version}')"
            ))
            .await
            .unwrap();
        }
        // The inserts are not in the order of the export: 3, 1, 2.
        for (id, sec) in [(ids[2], 9), (ids[0], 5), (ids[1], 5)] {
            c.batch_execute(&format!(
                "INSERT INTO sm_grant_calls (id, environment, grant_id, integration, method, \
                 path, verdict, at) \
                 VALUES ('{id}', 'prod', '{id}', 'gh', 'GET', '/a', 0, to_timestamp({sec}))"
            ))
            .await
            .unwrap();
        }
    }
    let s = PgStore::connect(&scoped, 2).unwrap();
    let after: Vec<&str> = after.iter().map(|(v, _)| *v).collect();
    assert_eq!(s.migrate().await.unwrap(), after);
    // A call that started long ago ends after the upgrade.
    let new = san_mateo::store::GrantCallRow {
        at: Utc.timestamp_opt(1, 0).unwrap(),
        ..grant_call("prod", 0)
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
    // `down.sql` runs, and the migration applies again after it.
    let mut c = AsyncPgConnection::establish(&scoped).await.unwrap();
    c.batch_execute(include_str!(
        "../migrations/20261224013728_grant_call_seq/down.sql"
    ))
    .await
    .unwrap();
    c.batch_execute(include_str!(
        "../migrations/20261224013728_grant_call_seq/up.sql"
    ))
    .await
    .unwrap();
    drop(s);
    admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

/// Waits until the backend `pid` waits for a lock.
async fn wait_for_lock(url: &str, pid: i32) {
    use diesel::sql_types::{Bool, Integer};
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
    #[derive(diesel::QueryableByName)]
    struct Waits {
        #[diesel(sql_type = Bool)]
        waits: bool,
    }
    let mut admin = AsyncPgConnection::establish(url).await.unwrap();
    for _ in 0..500 {
        let w = diesel::sql_query(
            "SELECT coalesce(wait_event_type = 'Lock', false) AS waits \
             FROM pg_stat_activity WHERE pid = $1",
        )
        .bind::<Integer, _>(pid)
        .get_result::<Waits>(&mut admin)
        .await
        .unwrap();
        if w.waits {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the backend {pid} did not wait for a lock");
}

/// A prune waits for another writer of its records, then uses the rows that
/// the writer left. A key rotation changes only the sealed data: the prune
/// empties the new row version. A save moves the record after the cursor:
/// the record keeps its data.
#[tokio::test]
async fn a_prune_uses_the_rows_that_a_concurrent_writer_left() {
    use diesel::sql_types::Uuid as SqlUuid;
    use diesel_async::{
        AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _,
    };
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return;
    };
    let s = PgStore::connect(&url, 1).unwrap();
    s.migrate().await.unwrap();
    let at = |secs| Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap();
    for (limit, more) in [(10, false), (2, false), (1, true)] {
        let conn = new_connection(&s).await;
        for (i, ext) in ["resealed", "saved", "same"].into_iter().enumerate() {
            let w = writes(conn, ext, 1, "h1");
            s.upsert_records(conn, "m", w, at(i64::try_from(i).unwrap()))
                .await
                .unwrap();
        }
        let query = RecordQuery {
            model: "m".into(),
            limit: 10,
            ..RecordQuery::default()
        };
        let last = s.list_records(conn, &query).await.unwrap().pop().unwrap();
        let until = san_mateo::records::Cursor {
            updated_at_us: last.updated_at.timestamp_micros(),
            id: last.id,
        };
        let pid = pool_pid(&s).await;

        let mut other = AsyncPgConnection::establish(&url).await.unwrap();
        other.batch_execute("BEGIN").await.unwrap();
        for sql in [
            "UPDATE sm_records SET data = 'sm1.new.x' \
             WHERE connection = $1 AND external_id = 'resealed0'",
            "UPDATE sm_records SET data = 'sm1.k.new', updated_at = updated_at + interval '1 day' \
             WHERE connection = $1 AND external_id = 'saved0'",
        ] {
            let n = diesel::sql_query(sql)
                .bind::<SqlUuid, _>(conn)
                .execute(&mut other)
                .await
                .unwrap();
            assert_eq!(n, 1);
        }
        let (pruned, ()) = tokio::join!(s.prune_records(conn, "m", until, limit, at(60)), async {
            wait_for_lock(&url, pid).await;
            other.batch_execute("COMMIT").await.unwrap();
        });
        let n = u64::from(limit.min(2));
        assert_eq!(pruned.unwrap(), (n, more), "limit {limit}");
        let rows = s.list_records(conn, &query).await.unwrap();
        let left: Vec<_> = rows
            .iter()
            .filter(|r| !r.data.is_empty())
            .map(|r| r.external_id.as_str())
            .collect();
        let want: &[&str] = if more {
            &["same0", "saved0"]
        } else {
            &["saved0"]
        };
        assert_eq!(left, want, "limit {limit}");
    }
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);

/// A store with one connection in the pool, on a new schema of its own: a
/// count over all environments sees only the rows of the test. Drop the
/// schema at the end.
async fn scoped_store(name: &str) -> Option<(PgStore, String, String)> {
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, SimpleAsyncConnection as _};
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: Postgres tests do nothing");
        return None;
    };
    let schema = format!("{name}_{}", Uuid::new_v4().simple());
    let mut admin = AsyncPgConnection::establish(&url).await.unwrap();
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{sep}options=-csearch_path%3D{schema}");
    let s = PgStore::connect(&scoped, 1).unwrap();
    s.migrate().await.unwrap();
    Some((s, scoped, schema))
}

async fn drop_schema(url: &str, schema: &str) {
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, SimpleAsyncConnection as _};
    let mut admin = AsyncPgConnection::establish(url).await.unwrap();
    admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

/// Adds one record for each text, with the text as its sealed data.
async fn sealed_records(s: &PgStore, data: &[String]) {
    let conn = new_connection(s).await;
    let mut rows = writes(conn, "r", data.len(), "h");
    for (row, data) in rows.iter_mut().zip(data) {
        row.data.clone_from(data);
    }
    s.upsert_records(conn, "m", rows, Utc::now()).await.unwrap();
}

/// The count by key of small and large values, and of texts that San Mateo
/// did not seal.
#[tokio::test]
async fn a_key_count_groups_each_form_of_a_value() {
    use san_mateo::crypto::{sealed_key_id, sealed_start};
    use san_mateo::store::SealedColumn;
    let Some((s, url, schema)) = scoped_store("keycount").await else {
        return;
    };
    // The longest key id has 32 characters.
    let long = "k".repeat(32);
    let too_long = "k".repeat(33);
    let mut data = Vec::new();
    for size in [1, 2_000, 9_000, 300_000] {
        data.push(format!("sm1.k1.n.{}", "x".repeat(size)));
        data.push(format!("sm1.{long}.n.{}", "y".repeat(size)));
        // These texts name no key.
        for bad in ["plain ", "sm2.k1.", "SM1.k1.", " sm1.k1.", "é\n.sm1.k1."] {
            data.push(format!("{bad}{}", "z".repeat(size)));
        }
        for bad in ["sm1..n.", "sm1.a b.", "sm1.a\nb.", "sm1.é.n."] {
            data.push(format!("{bad}{}", "z".repeat(size)));
        }
        data.push(format!("sm1.{too_long}.n.{}", "z".repeat(size)));
        data.push(format!("sm1.{}", "é".repeat(33 + size)));
    }
    // A pruned record.
    data.push(String::new());
    sealed_records(&s, &data).await;
    let mut keys = std::collections::BTreeMap::new();
    for (id, n) in s.count_sealed(SealedColumn::Record).await.unwrap() {
        let id = sealed_key_id(&sealed_start(&id)).map(str::to_owned);
        *keys.entry(id).or_insert(0) += n;
    }
    let want = [(None, 4 * 11), (Some("k1".to_owned()), 4), (Some(long), 4)];
    assert_eq!(keys.into_iter().collect::<Vec<_>>(), want);
    drop(s);
    drop_schema(&url, &schema).await;
}

/// The key id is in the first 37 characters of a sealed value. Postgres
/// keeps a large value in chunks outside the row, and the count must not
/// read all of them.
#[tokio::test]
async fn a_key_count_reads_only_the_start_of_a_large_value() {
    use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
    #[derive(diesel::QueryableByName)]
    struct Line {
        #[diesel(sql_type = diesel::sql_types::Text)]
        #[diesel(column_name = "QUERY PLAN")]
        line: String,
    }
    let Some((s, url, schema)) = scoped_store("keyread").await else {
        return;
    };
    // Random text, so Postgres cannot compress it: about 1 MB, 125 pages.
    let mut body = String::new();
    while body.len() < 1_000_000 {
        body.push_str(&Uuid::new_v4().simple().to_string());
    }
    sealed_records(&s, &[format!("sm1.k1.n.{body}")]).await;
    let pid = pool_pid(&s).await;
    let counts = s
        .count_sealed(san_mateo::store::SealedColumn::Record)
        .await
        .unwrap();
    assert_eq!(counts, [("k1".to_owned(), 1)]);
    let sql = last_query(&url, pid).await;
    assert!(sql.contains("AS key_id"), "{sql}");
    let mut c = AsyncPgConnection::establish(&url).await.unwrap();
    let sql = format!("EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF) {sql}");
    let mut plan: Vec<Line> = Vec::new();
    // A new backend also reads the catalog: use the second run.
    for _ in 0..2 {
        plan = diesel::sql_query(&sql).load(&mut c).await.unwrap();
    }
    // The first line with buffers is the total of the statement.
    let total = plan
        .iter()
        .find_map(|l| l.line.trim().strip_prefix("Buffers: shared "))
        .unwrap();
    let buffers: u64 = total
        .split(' ')
        .filter_map(|part| part.split_once('='))
        .map(|(_, n)| n.parse::<u64>().unwrap())
        .sum();
    assert!(buffers <= 20, "the count read {buffers} buffers");
    drop(s);
    drop_schema(&url, &schema).await;
}
