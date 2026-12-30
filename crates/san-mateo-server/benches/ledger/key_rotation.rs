//! The end of an encryption key rotation (ADR 0052), as an operator runs
//! it: `san-mateo keys` before, `san-mateo reseal`, `san-mateo keys` after.
//!
//! The other workloads have small records. The records of real models have
//! very different sizes (a contact is about 1 KB, an issue or a message with
//! its body can be 100 KB), and Postgres stores a value of more than about
//! 2 KB outside the row. So the fixture adds two records for each `prod`
//! connection, for ten connections in a Zipf share, with this mix of JSON
//! sizes: 55 % from 0.3 to 1 KB, 30 % from 1 to 4 KB, 12 % from 4 to 16 KB,
//! 3 % from 16 to 100 KB. The mix is an assumption, not a measurement.
//! One record of 16 is pruned.
//!
//! It is the last workload: it writes each sealed value again.

use std::fmt::Write as _;

use san_mateo::clock::ManualClock;
use san_mateo::store::ConnectionFilter;
use san_mateo::{ConnectionKey, RecordsRequest, SanMateo};
use serde_json::{Value, json};

use super::{Measured, PROD, Probe, Profile, Rng, digest, key, measure, render};

/// The model of the records with bodies.
const MODEL: &str = "document-model";
/// The connections with records in [`MODEL`].
const OWNERS: usize = 10;
/// Records of one save.
const BATCH: usize = 100;

/// A record with a JSON size from the mix.
fn document(rng: &mut Rng, n: usize) -> Value {
    let (low, high) = match rng.below(100) {
        0..55 => (300, 1_000),
        55..85 => (1_000, 4_000),
        85..97 => (4_000, 16_000),
        _ => (16_000, 100_000),
    };
    let size = (low + rng.below(high - low)) as usize;
    let mut body = String::with_capacity(size + 16);
    while body.len() < size {
        write!(body, "{:016x}", rng.next()).unwrap();
    }
    json!({ "id": format!("d-{n:06}"), "title": format!("Document {n}"), "body": body })
}

/// Seeds the documents. Returns their connections and a note.
async fn seed(san: &SanMateo, clock: &ManualClock, total: usize) -> (Vec<ConnectionKey>, String) {
    let mut rng = Rng(0xd0c5 + total as u64);
    let h: f64 = (1..=OWNERS).map(|k| 1.0 / k as f64).sum();
    let mut owners = Vec::new();
    let (mut count, mut bytes, mut pruned) = (0, 0, 0);
    for n in 0..OWNERS {
        let integration = key(n % 4);
        let filter = ConnectionFilter {
            provider_config_key: Some(integration.clone()),
            ..Default::default()
        };
        let conns = san.store().list_connections(PROD, &filter).await.unwrap();
        let k = ConnectionKey::new(&integration, &conns[(n / 4) % conns.len()].connection_id);
        let share = ((total * 2) as f64 / (n + 1) as f64 / h).round() as usize;
        for start in (0..share).step_by(BATCH) {
            clock.advance(chrono::Duration::seconds(1));
            let batch: Vec<Value> = (start..(start + BATCH).min(share))
                .map(|i| document(&mut rng, i))
                .collect();
            count += batch.len();
            bytes += batch.iter().map(|r| r.to_string().len()).sum::<usize>();
            san.save_records(PROD, &k, MODEL, batch).await.unwrap();
        }
        // The app pruned the oldest records.
        let part = share / 16;
        if part > 0 {
            let page = san
                .list_records(PROD, &k, request(Some(part as u32)))
                .await
                .unwrap();
            let until = page.records[part - 1]["_nango_metadata"]["cursor"]
                .as_str()
                .unwrap()
                .to_owned();
            pruned += san
                .prune_records(PROD, &k, MODEL, &until, Some(1_000))
                .await
                .unwrap()
                .count;
        }
        owners.push(k);
    }
    let note = format!("{count} documents of {bytes} JSON bytes, {pruned} pruned");
    (owners, note)
}

fn request(limit: Option<u32>) -> RecordsRequest {
    RecordsRequest {
        model: MODEL.to_owned(),
        limit,
        ..Default::default()
    }
}

/// A digest of the opened documents and of the opened credentials.
async fn state(san: &SanMateo, owners: &[ConnectionKey]) -> String {
    let mut text = String::new();
    for k in owners {
        let page = san
            .list_records(PROD, k, request(Some(10_000)))
            .await
            .unwrap();
        for r in page.records {
            writeln!(text, "{r}").unwrap();
        }
    }
    digest(text.as_bytes())
}

/// `san-mateo keys`.
async fn keys(san: &SanMateo) -> (String, String) {
    let text = san.encryption_keys().await.unwrap().to_string();
    (digest(text.as_bytes()), text.replace('\n', " | "))
}

/// `san-mateo reseal`. It ends with the same report as `san-mateo keys`.
async fn reseal(san: &SanMateo) -> (String, String) {
    let report = san.reseal().await.unwrap();
    assert_eq!((report.unreadable, report.busy, report.changed), (0, 0, 0));
    assert!(report.keys.all_active());
    let text = report.to_string();
    (digest(text.as_bytes()), text.replace('\n', " | "))
}

/// `true` for the statements of `Store::count_sealed`.
fn is_count(sql: &str) -> bool {
    sql.contains("AS key_id")
}

/// The statements and the cost of `Store::count_sealed` for the records.
fn record_counts(profile: &Profile) -> (u64, u64) {
    profile
        .iter()
        .filter(|(sql, _)| is_count(sql) && sql.contains("sm_records"))
        .fold((0, 0), |(calls, cost), (_, s)| {
            (calls + s.calls, cost + s.cost)
        })
}

/// What the workload gives to the report and to the checks.
pub struct Outcome {
    pub report: String,
    /// The record counts of `san-mateo keys` before the re-seal: statements
    /// and cost.
    pub counts: (u64, u64),
    /// The records in the store that are not pruned, or more.
    pub records: u64,
}

/// Seeds the documents and measures the rotation. `rotated` is a process on
/// the same store whose active key is new.
pub async fn run(
    probe: &Probe,
    san: &SanMateo,
    rotated: &SanMateo,
    clock: &ManualClock,
    total: usize,
    unit: &str,
) -> Outcome {
    let (owners, note) = seed(san, clock, total).await;
    probe.analyze().await;
    let before = state(san, &owners).await;
    let keys_m = measure(probe, rotated, || keys(rotated)).await;
    let reseal_m = measure(probe, rotated, || reseal(rotated)).await;
    let after = state(rotated, &owners).await;
    assert_eq!(before, after, "the re-seal changed a plaintext");
    let counts = record_counts(&keys_m.profile);
    let records = rotated
        .encryption_keys()
        .await
        .unwrap()
        .keys
        .iter()
        .filter_map(|k| k.sealed.get(&san_mateo::store::SealedColumn::Record))
        .sum();
    let mut report = format!("key rotation fixture: {note}; {records} records with data\n");
    let titles: [(&str, &Measured); 2] = [
        ("workload keys: san-mateo keys, before the re-seal", &keys_m),
        ("workload reseal: san-mateo reseal", &reseal_m),
    ];
    for (title, m) in titles {
        report.push('\n');
        report.push_str(&render(title, m, unit));
        let (calls, cost) = record_counts(&m.profile);
        writeln!(
            report,
            "\nrecord counts by key: {calls} statements, {cost} {unit}"
        )
        .unwrap();
    }
    writeln!(
        report,
        "\ndocument digest before and after the re-seal: {before} {after}\n\n\
         ## plans of the counts by key"
    )
    .unwrap();
    for sql in keys_m.profile.keys().filter(|s| is_count(s)) {
        writeln!(report, "-- {sql}\n{}", probe.plan_of(sql).await).unwrap();
    }
    Outcome {
        report,
        counts,
        records,
    }
}
