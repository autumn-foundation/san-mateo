//! The workloads that page through a table with a `(time, id)` cursor.
//!
//! - `record_reads`: an app reads the synced records with `GET /records`.
//!   Ten connections have two records for each `prod` connection of the
//!   fixture, in a Zipf share. For each connection the app does a first
//!   load (all pages of 100), five polls with the cursor of a record near
//!   the end (what an app keeps between syncs), and an incremental load of
//!   the last half with `modified_after` and the cursor of each page.
//! - `record_prunes`: `PATCH /records/prune` with the cursor of the middle
//!   record of each connection, 500 records a call, until `has_more` is
//!   `false`.
//! - `record_prune_polls`: the same call as an app sends it after each sync:
//!   it read a few more records, so it prunes up to the last one. Five calls
//!   for each connection, 20 records apart. Each record before is pruned.
//! - `audit_export`: a log collector reads `GET /audit/ocsf`: one full
//!   export of a year of grant calls (four for each `prod` connection, and
//!   the call logs of the `grant reads` fixture) in pages of 1,000, then 20
//!   polls near the end. Each event names its grant and the grants above
//!   it, so a page also reads grants.

use std::fmt::Write as _;

use san_mateo::clock::ManualClock;
use san_mateo::store::{ConnectionFilter, GrantCallRow};
use san_mateo::{ConnectionKey, SanMateo};
use serde_json::{Value, json};

use super::{PROD, PROD_SECRET, Probe, Profile, Rng, call, digest, key, measure, render, t0};

/// The model of these workloads. The `records` workload has its own.
const FEED: &str = "feed-model";
/// The connections with records in [`FEED`].
const READERS: usize = 10;
/// Records of one save. All of them get the same time, so the id of the
/// cursor decides inside a batch.
const BATCH: usize = 250;
/// The records after the cursor of each poll.
const POLL_TAILS: [usize; 5] = [0, 3, 10, 25, 60];
/// The polls of the audit export.
const AUDIT_POLLS: usize = 20;
/// The prune calls of each connection in `record_prune_polls`.
const PRUNE_POLLS: usize = 5;
/// The most records between two of these calls.
const PRUNE_STEP: usize = 20;

/// One connection and what its app keeps.
struct Reader {
    key: String,
    connection: String,
    /// The cursors of the polls.
    polls: Vec<String>,
    /// The time and the cursor of the middle record.
    middle: (String, String),
    /// The cursors of `record_prune_polls`, after the middle record.
    prunes: Vec<String>,
}

/// The cost of the statements that this file is about.
#[derive(Default, Clone, Copy)]
pub struct Reads {
    pub calls: u64,
    pub cost: u64,
}

/// The statements of `profile` that read `table` in the order of a cursor.
fn cursor_reads(profile: &Profile, table: &str) -> Reads {
    let mut out = Reads::default();
    for (sql, s) in profile {
        if is_cursor_read(sql, table) {
            out.calls += s.calls;
            out.cost += s.cost;
        }
    }
    out
}

fn is_cursor_read(sql: &str, table: &str) -> bool {
    let t = sql.replace('"', "").to_lowercase();
    t.contains(table)
        && (t.starts_with("select exists") || (t.contains("order by") && t.contains("limit")))
}

/// The reads of grants by id in `profile`: one for each grant, or one for
/// each level of the grant chains of a page.
fn grant_reads(profile: &Profile) -> Reads {
    let mut out = Reads::default();
    for (_, s) in profile.iter().filter(|(sql, _)| is_grant_read(sql)) {
        out.calls += s.calls;
        out.cost += s.cost;
    }
    out
}

fn is_grant_read(sql: &str) -> bool {
    let t = sql.replace('"', "").to_lowercase();
    t.starts_with("select") && t.contains("sm_grants")
}

/// A cursor (base64url) or an RFC 3339 time as a query value.
fn encode(q: &str) -> String {
    q.replace('+', "%2B")
}

async fn get(san: &SanMateo, path: &str, reader: Option<&Reader>) -> (Value, Vec<u8>) {
    let mut req = http::Request::get(path).header("authorization", format!("Bearer {PROD_SECRET}"));
    if let Some(r) = reader {
        req = req
            .header("connection-id", &r.connection)
            .header("provider-config-key", &r.key);
    }
    let (status, body) = call(san, req.body(axum::body::Body::empty()).unwrap()).await;
    assert_eq!(status, 200, "GET {path} failed");
    (serde_json::from_slice(&body).unwrap(), body.to_vec())
}

fn item(n: usize, version: u32) -> Value {
    json!({
        "id": format!("f-{n:06}"),
        "name": format!("Contact {n}"),
        "email": format!("f{n}@example.com"),
        "company": (!n.is_multiple_of(3)).then(|| format!("Company {}", n % 97)),
        "v": version,
    })
}

/// Fills [`FEED`]. Of each connection, 8 % of the records changed later and
/// 4 % are deleted.
async fn seed_feed(san: &SanMateo, clock: &ManualClock, total: usize) -> (Vec<Reader>, Vec<usize>) {
    let mut rng = Rng(0xfeed + total as u64);
    let h: f64 = (1..=READERS).map(|k| 1.0 / k as f64).sum();
    let mut readers = Vec::new();
    let mut sizes = Vec::new();
    for n in 0..READERS {
        let integration = key(n % 4);
        let filter = ConnectionFilter {
            provider_config_key: Some(integration.clone()),
            ..Default::default()
        };
        let conns = san.store().list_connections(PROD, &filter).await.unwrap();
        let connection = conns[(n / 4) % conns.len()].connection_id.clone();
        let count = (((total * 2) as f64 / (n + 1) as f64 / h).round() as usize).max(80);
        let k = ConnectionKey::new(&integration, &connection);
        for start in (0..count).step_by(BATCH) {
            clock.advance(chrono::Duration::seconds(1));
            let batch = (start..(start + BATCH).min(count))
                .map(|i| item(i, 0))
                .collect();
            san.save_records(PROD, &k, FEED, batch).await.unwrap();
        }
        let changed: Vec<Value> = (0..count)
            .filter(|_| rng.chance(8))
            .map(|i| item(i, 1))
            .collect();
        for batch in changed.chunks(20) {
            clock.advance(chrono::Duration::seconds(1));
            san.save_records(PROD, &k, FEED, batch.to_vec())
                .await
                .unwrap();
        }
        let gone: Vec<Value> = (0..count)
            .filter(|_| rng.chance(4))
            .map(|i| item(i, 0))
            .collect();
        for batch in gone.chunks(20) {
            clock.advance(chrono::Duration::seconds(1));
            san.delete_records(PROD, &k, FEED, batch.to_vec())
                .await
                .unwrap();
        }
        let page = san
            .list_records(
                PROD,
                &k,
                san_mateo::RecordsRequest {
                    model: FEED.to_owned(),
                    limit: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(page.records.len(), count);
        let meta = |i: usize, f: &str| {
            page.records[i]["_nango_metadata"][f]
                .as_str()
                .unwrap()
                .to_owned()
        };
        readers.push(Reader {
            key: integration,
            connection,
            polls: POLL_TAILS
                .iter()
                .map(|tail| meta(count - 1 - tail, "cursor"))
                .collect(),
            middle: (
                meta(count / 2, "last_modified_at"),
                meta(count / 2, "cursor"),
            ),
            prunes: (1..=PRUNE_POLLS)
                .map(|p| {
                    let step = (count / 2 / (PRUNE_POLLS + 1)).min(PRUNE_STEP);
                    meta(count / 2 + p * step, "cursor")
                })
                .collect(),
        });
        sizes.push(count);
    }
    (readers, sizes)
}

/// Reads all pages of `query`. Returns the count of the pages.
async fn drain(san: &SanMateo, r: &Reader, query: &str, all: &mut Vec<u8>) -> usize {
    let mut cursor = String::new();
    let mut pages = 0;
    loop {
        let path = format!("/records?model={FEED}&limit=100{query}{cursor}");
        let (v, body) = get(san, &path, Some(r)).await;
        all.extend_from_slice(&body);
        pages += 1;
        match v["next_cursor"].as_str() {
            Some(c) => cursor = format!("&cursor={}", encode(c)),
            None => return pages,
        }
    }
}

async fn record_reads(san: &SanMateo, readers: &[Reader]) -> (String, String) {
    let mut all = Vec::new();
    let (mut first, mut polls, mut later) = (0, 0, 0);
    for r in readers {
        first += drain(san, r, "", &mut all).await;
        for c in &r.polls {
            polls += drain(san, r, &format!("&cursor={}", encode(c)), &mut all).await;
        }
        let since = format!("&modified_after={}", encode(&r.middle.0));
        later += drain(san, r, &since, &mut all).await;
    }
    (
        digest(&all),
        format!("first load pages: {first}; polls: {polls}; modified_after pages: {later}"),
    )
}

/// Sends one prune call. Returns the reply.
async fn prune(san: &SanMateo, r: &Reader, until: &str, limit: usize) -> Value {
    let body = json!({"model": FEED, "until_cursor": until, "limit": limit}).to_string();
    let req = http::Request::patch("/records/prune")
        .header("authorization", format!("Bearer {PROD_SECRET}"))
        .header("connection-id", &r.connection)
        .header("provider-config-key", &r.key)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    let (status, body) = call(san, req).await;
    assert_eq!(status, 200, "PATCH /records/prune failed");
    serde_json::from_slice(&body).unwrap()
}

async fn record_prunes(san: &SanMateo, readers: &[Reader]) -> (String, String) {
    let mut text = String::new();
    let mut calls = 0;
    for r in readers {
        loop {
            let v = prune(san, r, &r.middle.1, 500).await;
            calls += 1;
            writeln!(text, "{}/{} {v}", r.key, r.connection).unwrap();
            if v["has_more"] != json!(true) {
                break;
            }
        }
    }
    // The records after the prune are part of the result, but the caller
    // reads them after the measure: see `feed_state`.
    (digest(text.as_bytes()), format!("prune calls: {calls}"))
}

async fn record_prune_polls(san: &SanMateo, readers: &[Reader]) -> (String, String) {
    let mut text = String::new();
    let mut calls = 0;
    for r in readers {
        for until in &r.prunes {
            let v = prune(san, r, until, 1_000).await;
            calls += 1;
            writeln!(text, "{}/{} {v}", r.key, r.connection).unwrap();
        }
    }
    (digest(text.as_bytes()), format!("prune calls: {calls}"))
}

/// The reads that tell whether a prune left more records, in `profile`.
fn more_reads(profile: &Profile) -> Reads {
    let mut out = Reads::default();
    for (sql, s) in profile {
        let t = sql.replace('"', "").to_lowercase();
        let more = t.starts_with("select exists") || t.contains(" as more ");
        if t.starts_with("select") && more && t.contains("sm_records") {
            out.calls += s.calls;
            out.cost += s.cost;
        }
    }
    out
}

/// The statements that empty the records of a prune, in `profile`.
fn prune_writes(profile: &Profile) -> Reads {
    let mut out = Reads::default();
    for (sql, s) in profile {
        let t = sql.replace('"', "").to_lowercase();
        if t.contains("update sm_records set data") && t.contains("pruned_at") {
            out.calls += s.calls;
            out.cost += s.cost;
        }
    }
    out
}

/// A digest of all records of [`FEED`], in cursor order.
async fn feed_state(san: &SanMateo, readers: &[Reader]) -> String {
    let mut all = Vec::new();
    for r in readers {
        let path = format!("/records?model={FEED}&limit=10000");
        all.extend(get(san, &path, Some(r)).await.1);
    }
    digest(&all)
}

/// A year of grant calls: a Zipf-like share for each grant, some at the
/// same time, half with no intent.
async fn seed_calls(san: &SanMateo, count: usize) {
    let mut rng = Rng(0xca11 + count as u64);
    // The grants of the `grants` workload: the year of grants of the `grant
    // reads` workload makes no calls.
    let mut grants = san.store().list_grants(PROD).await.unwrap();
    grants.retain(|g| g.display_name.starts_with("agent for "));
    let mut at = t0() - chrono::Duration::days(365);
    let step = 365 * 86_400_000 / count as i64;
    for n in 0..count {
        if !rng.chance(20) {
            at += chrono::Duration::milliseconds(step);
        }
        let last = rng.below(grants.len() as u64) + 1;
        let grant = &grants[rng.below(last) as usize];
        let refused = rng.chance(6);
        san.store()
            .insert_grant_call(GrantCallRow {
                id: uuid::Uuid::from_u128(u128::from(rng.next()) << 64 | n as u128),
                environment: PROD.to_owned(),
                grant_id: grant.id,
                integration: grant.integrations[0].key.clone(),
                connection_id: (!refused).then(|| format!("acct-{:06}", rng.below(5_000))),
                method: ["GET", "GET", "GET", "POST"][n % 4].to_owned(),
                path: format!("/contacts/{}", rng.below(10_000)),
                status: (!refused).then_some(200),
                verdict: if refused {
                    san_mateo::policy::GRANT_READ_ONLY
                } else {
                    san_mateo::policy::GRANT_ALLOW
                },
                at,
                goal: rng.chance(60).then(|| "Clean the contact list".to_owned()),
                intent: rng.chance(50).then(|| "Read one contact".to_owned()),
            })
            .await
            .unwrap();
    }
}

async fn audit_export(san: &SanMateo) -> (String, String) {
    let mut all = Vec::new();
    let mut cursor = String::new();
    let mut last = String::new();
    let mut pages = 0;
    loop {
        let (v, body) = get(san, &format!("/audit/ocsf?limit=1000{cursor}"), None).await;
        all.extend_from_slice(&body);
        pages += 1;
        let Some(c) = v["next_cursor"].as_str() else {
            break;
        };
        cursor = format!("&cursor={}", encode(c));
        last.clone_from(&cursor);
    }
    for _ in 0..AUDIT_POLLS {
        all.extend(
            get(san, &format!("/audit/ocsf?limit=1000{last}"), None)
                .await
                .1,
        );
    }
    (
        digest(&all),
        format!("export pages: {pages}; polls: {AUDIT_POLLS}"),
    )
}

/// The report of these workloads, and the reads for the checks in `main`.
pub struct Outcome {
    pub report: String,
    /// The pages of `record_reads`.
    pub records: Reads,
    /// The pages of `audit_export`.
    pub audit: Reads,
    /// The grant reads of `audit_export`.
    pub audit_grants: Reads,
    /// The "has more" reads of `record_prunes` and `record_prune_polls`.
    pub prune_more: Reads,
    /// The writes of `record_prune_polls`: 20 records for each call.
    pub prune_writes: Reads,
}

/// Runs the workloads on a filled store. They come last: their rows are
/// not in the other profiles.
pub async fn run(
    probe: &Probe,
    san: &SanMateo,
    clock: &ManualClock,
    total: usize,
    unit: &str,
) -> Outcome {
    let (readers, sizes) = seed_feed(san, clock, total).await;
    seed_calls(san, total * 4).await;
    probe.analyze().await;
    clock.advance(chrono::Duration::minutes(5));
    let reads = measure(probe, san, || record_reads(san, &readers)).await;
    let prunes = measure(probe, san, || record_prunes(san, &readers)).await;
    let state = feed_state(san, &readers).await;
    probe.analyze().await;
    let prune_polls = measure(probe, san, || record_prune_polls(san, &readers)).await;
    let polls_state = feed_state(san, &readers).await;
    let audit = measure(probe, san, || audit_export(san)).await;
    let mut report = String::new();
    writeln!(
        report,
        "cursor fixture: {FEED} records by connection {sizes:?}; grant calls {}",
        total * 4
    )
    .unwrap();
    let mut plans = String::new();
    let mut tables = Vec::new();
    for (title, m, table) in [
        (
            "workload record reads: GET /records, first load + 5 polls + modified_after load, \
             10 connections",
            &reads,
            "sm_records",
        ),
        (
            "workload record prunes: PATCH /records/prune to the middle, 10 connections",
            &prunes,
            "sm_records",
        ),
        (
            "workload record prune polls: PATCH /records/prune after each sync, \
             10 connections x 5",
            &prune_polls,
            "sm_records",
        ),
        (
            "workload audit export: GET /audit/ocsf, full export + 20 polls",
            &audit,
            "sm_grant_calls",
        ),
    ] {
        let r = cursor_reads(&m.profile, table);
        report.push('\n');
        report.push_str(&render(title, m, unit));
        writeln!(
            report,
            "\ncursor reads of {table}: {} statements, {} {unit}",
            r.calls, r.cost
        )
        .unwrap();
        for sql in m.profile.keys().filter(|s| is_cursor_read(s, table)) {
            writeln!(plans, "-- {sql}\n{}", probe.plan_of(sql).await).unwrap();
        }
        tables.push(r);
    }
    let audit_grants = grant_reads(&audit.profile);
    writeln!(
        report,
        "\naudit export grant reads: {} statements, {} {unit}, for {} pages",
        audit_grants.calls, audit_grants.cost, tables[3].calls
    )
    .unwrap();
    for sql in audit.profile.keys().filter(|s| is_grant_read(s)) {
        writeln!(plans, "-- {sql}\n{}", probe.plan_of(sql).await).unwrap();
    }
    let (backlog, polls) = (
        more_reads(&prunes.profile),
        more_reads(&prune_polls.profile),
    );
    let writes = prune_writes(&prune_polls.profile);
    writeln!(
        report,
        "\nprune polls: {} statements that empty records, {} {unit}",
        writes.calls, writes.cost
    )
    .unwrap();
    writeln!(
        report,
        "\nprune \"has more\" reads: backlog {} statements, {} {unit}; \
         polls {} statements, {} {unit}\n\
         feed state digest after the prunes: {state}; after the prune polls: {polls_state}",
        backlog.calls, backlog.cost, polls.calls, polls.cost
    )
    .unwrap();
    writeln!(
        report,
        "\n## plans of the cursor reads and of the audit grant reads\n{plans}"
    )
    .unwrap();
    Outcome {
        report,
        records: tables[0],
        audit: tables[3],
        audit_grants,
        prune_more: Reads {
            calls: backlog.calls + polls.calls,
            cost: backlog.cost + polls.cost,
        },
        prune_writes: writes,
    }
}
