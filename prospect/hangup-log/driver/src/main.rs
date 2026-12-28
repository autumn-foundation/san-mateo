//! PROSPECT apparatus. NOT FOR PRODUCTION. See ../PREREG.md.
//! `driver ARM STORE SCENARIO` prints one JSON line.
//! STORE: sqlite | pg. SCENARIO: l1a | l1b | l2 | l3 | l4 | kill,
//! and x1 (exploratory, not registered: l1b with a hang-up after 0 to 60 ms).
use std::collections::HashSet;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

const SK: &str = "sk_dev_prospect000000000000000000";
const PG: &str = "postgres://sm:sm@localhost/sm_hang";

#[derive(Default)]
struct Provider {
    hits: Mutex<HashSet<String>>,
    sends: AtomicUsize,
    open: AtomicUsize,
}

/// Reads one HTTP message with an optional content-length body.
async fn read_msg(s: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(String, Vec<u8>)> {
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i]).to_string();
            let len = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
            if buf.len() >= i + 4 + len {
                let body = buf[i + 4..i + 4 + len].to_vec();
                buf.drain(..i + 4 + len);
                return Some((head, body));
            }
        }
        let mut b = [0_u8; 4096];
        match s.read(&mut b).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
            _ => return None,
        }
    }
}

async fn provider(l: TcpListener, p: Arc<Provider>, delay: Duration) {
    loop {
        let (mut s, _) = l.accept().await.unwrap();
        s.set_nodelay(true).unwrap();
        let p = p.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            while let Some((head, _)) = read_msg(&mut s, &mut buf).await {
                let path = head.split(' ').nth(1).unwrap().to_owned();
                p.hits.lock().unwrap().insert(path);
                p.sends.fetch_add(1, SeqCst);
                p.open.fetch_add(1, SeqCst);
                let gone = if delay.is_zero() {
                    false
                } else {
                    let mut b = [0_u8; 1];
                    tokio::select! { _ = sleep(delay) => false, _ = s.read(&mut b) => true }
                };
                p.open.fetch_sub(1, SeqCst);
                let r = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";
                if gone || s.write_all(r).await.is_err() {
                    return;
                }
            }
        });
    }
}

fn request(method: &str, path: &str, token: &str, body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

async fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.set_nodelay(true).unwrap();
    s
}

async fn api(port: u16, path: &str, body: Value) -> Value {
    let mut s = connect(port).await;
    s.write_all(request("POST", path, SK, &body.to_string()).as_bytes()).await.unwrap();
    let (head, body) = read_msg(&mut s, &mut Vec::new()).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
    serde_json::from_slice(&body).unwrap()
}

struct Server {
    child: Child,
    port: u16,
    db: String,
}

async fn start(arm: &str, store: &str, provider_port: u16, dir: &str) -> (Server, Vec<String>) {
    let cat = format!("{dir}/providers.yaml");
    std::fs::write(&cat, format!("p:\n  display_name: P\n  auth_mode: API_KEY\n  proxy:\n    base_url: http://127.0.0.1:{provider_port}\n")).unwrap();
    let db = if store == "pg" {
        let ok = Command::new("psql").args([PG, "-qc", "drop schema public cascade; create schema public"])
            .stderr(Stdio::null()).status().unwrap().success();
        assert!(ok);
        PG.to_owned()
    } else {
        for f in ["s.db", "s.db-wal", "s.db-shm"] {
            let _ = std::fs::remove_file(format!("{dir}/{f}"));
        }
        format!("{dir}/s.db")
    };
    let url = if store == "pg" { db.clone() } else { format!("sqlite://{db}") };
    let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let child = Command::new(std::env::var("SM_BIN").unwrap())
        .env("PROSPECT_HANGUP", arm)
        .env("RUST_LOG", "warn")
        .env("SAN_MATEO_DATABASE_URL", url)
        .env("SAN_MATEO_ENCRYPTION_KEY", format!("{}QUE=", "QUFB".repeat(10)))
        .env("SAN_MATEO_DEV_SECRET_KEY", SK)
        .env("SAN_MATEO_BIND", format!("127.0.0.1:{port}"))
        .env("SAN_MATEO_BACKGROUND", "false")
        .env("SAN_MATEO_PROVIDERS_FILE", cat)
        .env("SAN_MATEO_ALLOW_PRIVATE_HOSTS", "true")
        .env("SAN_MATEO_ALLOW_PLAIN_HTTP", "true")
        .stdout(std::fs::File::create(format!("{dir}/out.log")).unwrap())
        .stderr(std::fs::File::create(format!("{dir}/err.log")).unwrap())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() { break; }
        sleep(Duration::from_millis(50)).await;
    }
    api(port, "/integrations", json!({"unique_key": "p", "provider": "p"})).await;
    api(port, "/connections", json!({"connection_id": "c", "provider_config_key": "p",
        "credentials": {"type": "API_KEY", "apiKey": "x"}, "end_user": {"id": "u"}})).await;
    let mut tokens = Vec::new();
    for _ in 0..32 {
        let g = api(port, "/grants", json!({"display_name": "agent", "end_user_id": "u",
            "integrations": [{"key": "p", "write": false}], "expires_in_ms": 3_600_000})).await;
        tokens.push(g["data"]["token"].as_str().unwrap().to_owned());
    }
    (Server { child, port, db }, tokens)
}

/// Sends the call and hangs up after `after`.
async fn hang_up(port: u16, token: String, path: String, after: Duration) {
    let mut s = connect(port).await;
    s.write_all(request("GET", &format!("/grant/proxy/p{path}"), &token, "").as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(after, read_msg(&mut s, &mut buf)).await;
}

/// The log of the database against the provider hits. Run while the
/// server is still up, or after its end for `l4` and `kill`.
fn count(db: &str, p: &Provider) -> Value {
    let hits: Vec<String> = p.hits.lock().unwrap().iter().cloned().collect();
    let rows: Vec<(String, bool)> = {
        let sql = "select path || '|' || (status is null) from sm_grant_calls";
        let out = if db.starts_with("postgres") {
            Command::new("psql").args([db, "-Atc", sql]).output().unwrap()
        } else {
            Command::new("python3").args(["-c", "import sqlite3,sys\nfor r in sqlite3.connect(sys.argv[1]).execute(sys.argv[2]): print(r[0])", db, sql]).output().unwrap()
        };
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().lines()
            .map(|l| l.rsplit_once('|').unwrap())
            .map(|(a, b)| (a.to_owned(), b == "1" || b == "true")).collect()
    };
    // Added after the registered runs: the calls that the grants were charged.
    let sum = "select coalesce(sum(uses), 0) from sm_grants";
    let out = if db.starts_with("postgres") {
        Command::new("psql").args([db, "-Atc", sum]).output().unwrap()
    } else {
        Command::new("python3").args(["-c", "import sqlite3,sys\nprint(sqlite3.connect(sys.argv[1]).execute(sys.argv[2]).fetchone()[0])", db, sum]).output().unwrap()
    };
    let charged: usize = String::from_utf8(out.stdout).unwrap().trim().parse().unwrap();
    let logged: HashSet<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    let unlogged = hits.iter().filter(|h| !logged.contains(h.as_str())).count();
    let hit: HashSet<&str> = hits.iter().map(String::as_str).collect();
    json!({"provider_hits": hits.len(), "sends": p.sends.load(SeqCst), "rows": rows.len(),
        "unlogged": unlogged, "charged": charged,
        "entries_without_hit": logged.iter().filter(|l| !hit.contains(*l)).count(),
        "null_status": rows.iter().filter(|r| r.1).count(),
        "duplicate_rows": rows.len() - logged.len()})
}

/// xorshift64*, so a seed gives the same delays.
fn next(seed: &AtomicU64) -> u64 {
    let mut x = seed.load(SeqCst);
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    seed.store(x, SeqCst);
    x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (arm, store, sc) = (a[1].as_str(), a[2].as_str(), a[3].as_str());
    // A1 and A2 are both arm A: the server reads the first letter.
    let dir = format!("{}/{store}", std::env::var("OUT").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let ms = Duration::from_millis;
    let delay = match sc { "l1a" => ms(20), "l3" => ms(5000), "l4" | "kill" => ms(2000), _ => ms(0) };
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pport = l.local_addr().unwrap().port();
    let p = Arc::new(Provider::default());
    tokio::spawn(provider(l, p.clone(), delay));
    let (mut srv, tokens) = start(arm, store, pport, &dir).await;
    let port = srv.port;
    let mut out = json!({"arm": arm, "store": store, "scenario": sc});
    let add = |out: &mut Value, more: Value| {
        for (k, v) in more.as_object().unwrap() { out[k] = v.clone(); }
    };
    match sc {
        "l1a" | "l1b" | "x1" => {
            let max_us = match sc { "l1a" => 40_000, "l1b" => 8_000, _ => 60_000 };
            let seed = AtomicU64::new(190);
            let delays: Arc<Vec<u64>> = Arc::new((0..2000).map(|_| next(&seed) % max_us).collect());
            let mut set = tokio::task::JoinSet::new();
            for w in 0..32_usize {
                let (token, delays) = (tokens[w].clone(), delays.clone());
                set.spawn(async move {
                    for i in (w..2000).step_by(32) {
                        hang_up(port, token.clone(), format!("/c/{i}"), Duration::from_micros(delays[i])).await;
                    }
                });
            }
            while let Some(r) = set.join_next().await { r.unwrap(); }
            sleep(ms(5000)).await;
            add(&mut out, count(&srv.db, &p));
        }
        "l2" => {
            let calls = |n0: usize, n: usize| {
                let tokens = tokens.clone();
                async move {
                    let mut set = tokio::task::JoinSet::new();
                    let t = Instant::now();
                    for w in 0..16_usize {
                        let token = tokens[w].clone();
                        set.spawn(async move {
                            let mut lat = Vec::new();
                            let (mut s, mut buf) = (connect(port).await, Vec::new());
                            for i in (n0 + w..n0 + n).step_by(16) {
                                let t = Instant::now();
                                s.write_all(request("GET", &format!("/grant/proxy/p/c/{i}"), &token, "").as_bytes()).await.unwrap();
                                let (h, _) = read_msg(&mut s, &mut buf).await.unwrap();
                                assert!(h.starts_with("HTTP/1.1 200"), "{h}");
                                lat.push(t.elapsed().as_micros() as u64);
                            }
                            lat
                        });
                    }
                    let mut lat = Vec::new();
                    while let Some(r) = set.join_next().await { lat.extend(r.unwrap()); }
                    let rate = n as f64 / t.elapsed().as_secs_f64();
                    lat.sort_unstable();
                    (rate, lat[lat.len() / 2], lat[lat.len() * 99 / 100])
                }
            };
            calls(0, 320).await; // warm-up, not counted
            let (rate, p50, p99) = calls(10_000, 2000).await;
            add(&mut out, json!({"calls_per_s": rate, "p50_us": p50, "p99_us": p99}));
            add(&mut out, count(&srv.db, &p));
        }
        "l3" => {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..500_usize {
                set.spawn(hang_up(port, tokens[i % 32].clone(), format!("/c/{i}"), ms(300)));
            }
            while let Some(r) = set.join_next().await { r.unwrap(); }
            let at0 = p.open.load(SeqCst);
            sleep(ms(1000)).await;
            add(&mut out, json!({"open_at_end": at0, "open_after_1s": p.open.load(SeqCst)}));
            sleep(ms(6000)).await;
            add(&mut out, count(&srv.db, &p));
        }
        "l4" | "kill" => {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..50_usize {
                set.spawn(hang_up(port, tokens[i % 32].clone(), format!("/c/{i}"), ms(60_000)));
            }
            sleep(ms(1000)).await;
            let open = p.open.load(SeqCst);
            let t = Instant::now();
            let sig = if sc == "l4" { "-TERM" } else { "-KILL" };
            Command::new("kill").args([sig, &srv.child.id().to_string()]).status().unwrap();
            set.shutdown().await;
            while srv.child.try_wait().unwrap().is_none() && t.elapsed() < ms(40_000) { sleep(ms(20)).await; }
            add(&mut out, json!({"open_at_signal": open, "exit_ms": t.elapsed().as_millis() as u64}));
            add(&mut out, count(&srv.db, &p));
        }
        _ => panic!("scenario"),
    }
    let _ = srv.child.kill();
    let _ = srv.child.wait();
    let warns = std::fs::read_to_string(format!("{dir}/out.log")).unwrap() + &std::fs::read_to_string(format!("{dir}/err.log")).unwrap();
    out["log_write_warnings"] = json!(warns.matches("was not written").count());
    println!("{out}");
}
