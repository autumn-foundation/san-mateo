//! The refresh sweep: one hour of background ticks (120 ticks of 30 s).
//!
//! Some providers give an expiry time but no refresh token. When such a
//! token expires, San Mateo cannot refresh it, and no failure is counted,
//! so the row stays in the range of the sweep until the end user connects
//! again. The sweep reads all of these rows on each tick, in pages with a
//! `(expiry, id)` cursor, and goes on to the tokens that it can refresh.
//!
//! The fixture has one such connection for each ten `prod` connections, and
//! one exhausted connection for each fifty.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use diesel_async::{
    AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _,
};
use san_mateo::clock::ManualClock;
use san_mateo::credentials::{Credentials, OAuth2Credentials};
use san_mateo::store::ConnectionFilter;
use san_mateo::{ImportConnection, SanMateo, Secret};
use san_mateo_sqlite::rusqlite::Connection;
use serde_json::{Map, json};

use super::{PROD, PlanLine, Probe, Profile, Rng, digest, key, t0};

/// The ticks of the workload: one hour of the default sweep interval.
pub const TICKS: usize = 120;
/// The refresh tries of one tick (the default of the server).
const TRIES: usize = 100;

/// `true` while the token endpoint of the fake provider gives new tokens.
/// The other workloads refresh no token.
static TOKENS_UP: AtomicBool = AtomicBool::new(false);

/// The reply of the token endpoint, or `None` when it gives no token.
pub fn token_reply(url: &str) -> Option<serde_json::Value> {
    (TOKENS_UP.load(Ordering::Relaxed) && url.starts_with("https://auth.crm.example.com/token"))
        .then(|| json!({"access_token": "fresh", "token_type": "bearer", "expires_in": 14_400}))
}

/// Adds the connections that the sweep cannot refresh. Returns a note.
pub async fn seed(san: &SanMateo, total: usize) -> String {
    let mut rng = Rng(0x5eee_9000 + total as u64);
    let (dead, exhausted) = (total / 10, total / 50);
    for n in 0..dead + exhausted {
        // The OAuth2 integrations have an even number.
        let k = key([0, 0, 0, 2, 2, 4, 6, 8][rng.below(8) as usize]);
        let conn = san
            .import_connection(
                PROD,
                ImportConnection {
                    connection_id: Some(format!("dead-{n:06}")),
                    provider_config_key: k,
                    credentials: Credentials::OAuth2(OAuth2Credentials {
                        access_token: Secret::new(format!("at-dead-{n}")),
                        refresh_token: (n >= dead).then(|| Secret::new(format!("rt-dead-{n}"))),
                        // Whole hours, so some rows have the same time.
                        expires_at: Some(
                            t0() - chrono::Duration::hours(rng.below(365 * 24) as i64),
                        ),
                        raw: json!({}),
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
        if n >= dead {
            let ids = [conn.id];
            let mut row = san
                .store()
                .get_connections(PROD, &ids)
                .await
                .unwrap()
                .remove(0);
            row.refresh_attempts = 4;
            row.refresh_exhausted = true;
            san.store().update_connection(&row).await.unwrap().unwrap();
        }
    }
    san.flush().await;
    format!("{dead} expired connections with no refresh token, {exhausted} exhausted")
}

/// Runs the ticks. The first ones have a backlog of due tokens.
pub async fn sweep(san: &SanMateo, clock: &ManualClock) -> (String, String) {
    TOKENS_UP.store(true, Ordering::Relaxed);
    clock.set(t0() + chrono::Duration::hours(3));
    let mut text = String::new();
    let (mut refreshed, mut skipped) = (0, 0);
    for _ in 0..TICKS {
        clock.advance(chrono::Duration::seconds(30));
        let r = san
            .refresh_due(Duration::from_secs(30 * 60), TRIES)
            .await
            .unwrap();
        assert_eq!(r.failed, 0, "a refresh of the sweep failed");
        refreshed += r.refreshed;
        skipped += r.skipped;
        // The skipped rows are a cost, not a result: the note has them.
        writeln!(text, "{}", r.refreshed).unwrap();
    }
    TOKENS_UP.store(false, Ordering::Relaxed);
    (
        digest(text.as_bytes()),
        format!("ticks: {TICKS}; refreshed: {refreshed}; skipped: {skipped}"),
    )
}

/// A digest of the expiry and the refresh times of all `prod` connections.
pub async fn state(san: &SanMateo) -> String {
    let rows = san
        .store()
        .list_connections(PROD, &ConnectionFilter::default())
        .await
        .unwrap();
    let mut text = String::new();
    for r in rows {
        writeln!(
            text,
            "{} {:?} {:?} {:?} {} {}",
            r.id,
            r.credentials_expires_at,
            r.last_refresh_success,
            r.last_refresh_failure,
            r.refresh_attempts,
            r.refresh_exhausted
        )
        .unwrap();
    }
    digest(text.as_bytes())
}

/// The calls and the cost of the page reads of the sweep, in the SQL text
/// of both stores.
pub fn pages(profile: &Profile) -> (u64, u64) {
    let (mut calls, mut cost) = (0, 0);
    for (_, s) in profile.iter().filter(|(sql, _)| is_page(sql)) {
        calls += s.calls;
        cost += s.cost;
    }
    (calls, cost)
}

fn is_page(sql: &str) -> bool {
    let t = sql.replace('"', "").to_lowercase();
    t.starts_with("select") && t.contains("credentials_expires_at < ") && t.contains("limit")
}

/// The reads of one connection by its key, their cost, and the writes of the
/// new tokens (one for each refresh), in the SQL text of both stores.
pub fn row_reads(profile: &Profile) -> (u64, u64, u64) {
    let (mut reads, mut cost, mut writes) = (0, 0, 0);
    for (sql, s) in profile {
        let t = sql.replace('"', "").to_lowercase();
        if t.starts_with("select")
            && t.contains("from sm_connections where")
            && t.rsplit(" where ")
                .next()
                .unwrap()
                .contains("connection_id = ")
        {
            reads += s.calls;
            cost += s.cost;
        } else if t.starts_with("update sm_connections set") {
            writes += s.calls;
        }
    }
    (reads, cost, writes)
}

/// The plan of the page statement with a cursor, as the profile has its
/// text. On Postgres it runs with the cursor in the middle of the expired
/// tokens, with the plan that Postgres makes for these values.
pub async fn plan(probe: &Probe, profile: &Profile) -> String {
    // The text with a cursor has more parameters than the first page.
    let Some(sql) = profile
        .keys()
        .filter(|sql| is_page(sql))
        .max_by_key(|sql| sql.matches(['$', '?']).count())
    else {
        return "(no page)\n".to_owned();
    };
    let mut out = String::new();
    match probe {
        Probe::Sqlite { path } => {
            let c = Connection::open(path).unwrap();
            let mut q = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let mut rows = q.raw_query();
            while let Some(r) = rows.next().unwrap() {
                writeln!(out, "{}", r.get::<_, String>(3).unwrap()).unwrap();
            }
        }
        Probe::Postgres { url } => {
            let mut c = AsyncPgConnection::establish(url).await.unwrap();
            c.batch_execute(&format!("PREPARE page AS {sql}"))
                .await
                .unwrap();
            let expired = format!(
                "sm_connections WHERE NOT refresh_exhausted \
                 AND credentials_expires_at < '{}'",
                t0().to_rfc3339()
            );
            let row = format!(
                "FROM {expired} ORDER BY credentials_expires_at, id \
                 LIMIT 1 OFFSET (SELECT count(*) / 2 FROM {expired})"
            );
            let before = (t0() + chrono::Duration::hours(4)).to_rfc3339();
            let at = format!("(SELECT credentials_expires_at {row})");
            // An `EXECUTE` takes no subquery, so a query makes its text.
            let ats = if sql.contains("$6") { 2 } else { 1 };
            let text: Vec<PlanLine> = diesel::sql_query(format!(
                "SELECT format('EXECUTE page(false, %L, {} %L, 100)', '{before}', {} \
                 (SELECT id {row})) AS \"QUERY PLAN\"",
                "%L,".repeat(ats),
                format!("{at},").repeat(ats),
            ))
            .load(&mut c)
            .await
            .unwrap();
            let lines: Vec<PlanLine> = diesel::sql_query(format!(
                "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF) {}",
                text[0].line
            ))
            .load(&mut c)
            .await
            .unwrap();
            for l in lines {
                writeln!(out, "{}", l.line).unwrap();
            }
        }
    }
    out
}
