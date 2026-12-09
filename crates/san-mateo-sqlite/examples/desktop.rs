//! Run San Mateo in a desktop app and on an edge node, on SQLite (ADR 0026).
//!
//! ```text
//! desktop app ─► SanMateo (in process) ─► SqliteStore ─► <data folder>/san-mateo.db
//!     │                                      key ring ─► OS key store (here: a key file)
//!     └─► system browser ─► provider ─► http://127.0.0.1:<port>/oauth/callback
//!
//! edge node ─► SanMateo ─► SqliteStore::with_connector ─► a copy of san-mateo.db
//!                              key ring ─► its own secret source
//! ```
//!
//! The example does these steps and checks each one:
//!
//! 1. The first start makes the database and the key in the data folder.
//! 2. The app connects an `OAuth2` account. The provider sends the browser
//!    back to a loopback listener (RFC 8252). The listener serves only the
//!    OAuth callback, never the management API.
//! 3. The app calls the provider in process.
//! 4. The database file holds no token and no client secret as plain text.
//! 5. A restart opens the same file and key. The connection still works.
//! 6. An edge node opens a copy of the file with the same key. The
//!    connection works there too. With another key, each call fails.
//!
//! `MemoryTransport` is the fake provider, so you need no account and no
//! network. For production: remove `.transport(..)` (the default is
//! `ReqwestTransport`), use the app data folder in place of the temporary
//! folder, and keep the key in the OS key store.
//!
//! ```sh
//! cargo run --locked -p san-mateo-sqlite --example desktop
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::get;
use san_mateo::clock::{Entropy, OsEntropy};
use san_mateo::store::ConnectionFilter;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    Catalog, ConnectOptions, ConnectSessionInput, ConnectionKey, EndUser, EnvironmentConfig,
    KeyRing, MemoryTransport, NewIntegration, ProxyRequest, SanMateo, Secret,
};
use san_mateo_sqlite::SqliteStore;
use san_mateo_sqlite::rusqlite::Connection;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The longest time for the scenario. CI must not hang.
const RUN_TIMEOUT: Duration = Duration::from_secs(60);

const ENV: &str = "local";
const INTEGRATION: &str = "acme-crm";
const TOKEN_URL: &str = "https://auth.acme-crm.example.com/token";
const CONTACTS_URL: &str = "https://api.acme-crm.example.com/v3/contacts";

/// The database file in the data folder of the app.
const DB_FILE: &str = "san-mateo.db";
/// The key file. A real app keeps the key in the OS key store.
const KEY_FILE: &str = "san-mateo.key";
const KEY_ID: &str = "k1";

/// The provider, in the Nango `providers.yaml` format.
const CATALOG: &str = r"
acme-crm:
    display_name: Acme CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.acme-crm.example.com/authorize
    token_url: https://auth.acme-crm.example.com/token
    default_scopes: [contacts.read]
    proxy:
        base_url: https://api.acme-crm.example.com
    docs: https://acme-crm.example.com/docs
";

/// Fake tokens. The check makes sure that the disk and the summary do not
/// show them.
const FAKE_SECRETS: [&str; 2] = ["at-desktop-1", "rt-desktop-1"];

/// The fake provider.
fn fake_network() -> MemoryTransport {
    let fake = MemoryTransport::new();
    fake.reply(
        "POST",
        TOKEN_URL,
        HttpResponse::json(
            200,
            &json!({"access_token": FAKE_SECRETS[0], "refresh_token": FAKE_SECRETS[1], "expires_in": 3600}),
        ),
    );
    fake.reply(
        "GET",
        CONTACTS_URL,
        HttpResponse::json(200, &contacts_json()),
    );
    fake
}

/// The contacts of the fake provider.
fn contacts_json() -> Value {
    json!({"results": [{"id": "c-1", "name": "Ada"}]})
}

/// Faults that the failure tests put in.
#[derive(Debug, Clone, Copy, Default)]
struct Faults {
    /// The restart gets a new key, as when the OS key store loses it.
    lose_key_on_restart: bool,
}

// ------------------------------------------------------------------ the key

/// Reads the key ring of this install, or makes it at the first start.
///
/// The key file is the simple stand-in for the OS key store. Any process of
/// the user can read it. A real app keeps the key in the Keychain, the
/// Credential Manager or the Secret Service, for example with the `keyring`
/// crate. Never keep the key in the database file: a backup of the file
/// then holds the tokens and the key together.
fn load_or_make_key(dir: &Path) -> Result<KeyRing, BoxError> {
    let path = dir.join(KEY_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => key_ring_from_hex(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let text = OsEntropy.hex(32);
            write_private(&path, &text)?;
            key_ring_from_hex(&text)
        }
        Err(e) => Err(e.into()),
    }
}

/// A key ring from the hex text of one 32-byte key.
fn key_ring_from_hex(text: &str) -> Result<KeyRing, BoxError> {
    let bytes = hex::decode(text.trim())?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| "the key must have 32 bytes")?;
    Ok(KeyRing::new(KEY_ID, key)?)
}

/// Makes a new file that only the user can read. It fails when the file
/// exists, so two starts at the same time cannot write two keys.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    // On Windows, the data folder of the user has an ACL for that user.
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// `true` when only the user can read and write the key file (mode 0600). `None` on a platform
/// with no Unix modes.
fn key_file_is_private(dir: &Path) -> Result<Option<bool>, BoxError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join(KEY_FILE))?.permissions().mode();
        Ok(Some(mode & 0o777 == 0o600))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(None)
    }
}

// ---------------------------------------------------------------- the app

/// Builds the service on a store. `server_url` is the loopback address of
/// the OAuth callback.
fn san_mateo(
    server_url: &str,
    store: SqliteStore,
    keys: KeyRing,
    fake: &MemoryTransport,
) -> Result<SanMateo, BoxError> {
    // The secret key of the environment never leaves the process: the app
    // calls `SanMateo` directly and serves no management API.
    let env = EnvironmentConfig::new(ENV, format!("sk_local_{}", OsEntropy.hex(16)));
    Ok(SanMateo::builder()
        .server_url(server_url)
        .environment(env)
        .key_ring(keys)
        .catalog(Catalog::from_yaml_str(CATALOG)?)
        .store(Arc::new(store))
        .transport(Arc::new(fake.clone()))
        .build()?)
}

/// Opens the database in the data folder and applies new migrations.
async fn open_store(dir: &Path) -> Result<SqliteStore, BoxError> {
    // `open` makes the file in WAL mode.
    let store = SqliteStore::open(dir.join(DB_FILE))?;
    store.migrate().await?;
    Ok(store)
}

/// The loopback listener of the OAuth redirect. It serves only
/// `/oauth/callback`.
struct Loopback {
    stop: tokio::sync::oneshot::Sender<()>,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Loopback {
    fn start(listener: TcpListener, san: SanMateo) -> Self {
        let app = Router::new()
            .route("/oauth/callback", get(callback))
            .with_state(san);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Self { stop, serving }
    }

    async fn stop(self) -> Result<(), BoxError> {
        let _ = self.stop.send(());
        self.serving.await??;
        Ok(())
    }
}

/// The OAuth callback. San Mateo checks the `state`, sends the PKCE
/// verifier and seals the tokens.
async fn callback(
    State(san): State<SanMateo>,
    Query(query): Query<BTreeMap<String, String>>,
) -> (StatusCode, Html<String>) {
    match san.oauth_callback(&query).await {
        Ok(_) => (
            StatusCode::OK,
            Html("Connected. You can close this window.".to_owned()),
        ),
        // The page shows the error code only, never a token.
        Err(e) => (
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST),
            Html(format!("The connect failed: {}", e.code())),
        ),
    }
}

/// The provider call of the app, as a summary: the status and the body, or
/// the error code.
async fn contacts(san: &SanMateo, connection_id: &str) -> Value {
    let key = ConnectionKey::new(INTEGRATION, connection_id);
    match san
        .proxy(ENV, &key, ProxyRequest::get("/v3/contacts"))
        .await
    {
        Ok(reply) => json!({"status": reply.status, "body": reply.json::<Value>().ok()}),
        Err(e) => json!({"error": e.code()}),
    }
}

// ----------------------------------------------------------- the scenario

/// What the scenario saw.
struct Seen {
    authorize: Url,
    server_url: String,
    management_api_status: u16,
    callback_status: u16,
    first_start: Value,
    restart: Value,
    edge: Value,
    edge_with_another_key: Value,
    key_file_private: Option<bool>,
    plain_secrets_on_disk: usize,
}

/// Runs the scenario in a new temporary data folder, and checks the result.
async fn run(fake: MemoryTransport, faults: Faults) -> Result<Value, BoxError> {
    // In a Tauri app: `app.path().app_data_dir()`.
    let data = tempfile::tempdir()?;
    let client_secret = OsEntropy.hex(16);
    let seen = tokio::time::timeout(
        RUN_TIMEOUT,
        scenario(data.path(), &fake, &client_secret, faults),
    )
    .await
    .map_err(|_| format!("the scenario did not end in {RUN_TIMEOUT:?}"))??;
    let summary = summarize(&seen, &fake);
    check(&summary)?;
    Ok(summary)
}

async fn scenario(
    dir: &Path,
    fake: &MemoryTransport,
    client_secret: &str,
    faults: Faults,
) -> Result<Seen, BoxError> {
    // 1. The first start. Bind first: the callback URL needs the port.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let keys = load_or_make_key(dir)?;
    let san = san_mateo(&server_url, open_store(dir).await?, keys, fake)?;
    let loopback = Loopback::start(listener, san.clone());
    let connected = connect(&san, &server_url, client_secret).await;
    // Stop the listener in all cases.
    loopback.stop().await?;
    let (authorize, callback_status, management_api_status) = connected?;

    // 3. The provider call, in process.
    let connection_id = only_connection(&san).await?;
    let first_start = contacts(&san, &connection_id).await;
    drop(san);

    // 4. The disk holds no secret as plain text.
    let mut secrets: Vec<&str> = FAKE_SECRETS.to_vec();
    secrets.push(client_secret);
    let plain_secrets_on_disk = plain_secrets_in(dir, &secrets)?;
    let key_file_private = key_file_is_private(dir)?;

    // 5. The restart: the same file and the same key.
    let keys = if faults.lose_key_on_restart {
        key_ring_from_hex(&OsEntropy.hex(32))?
    } else {
        load_or_make_key(dir)?
    };
    let san = san_mateo("http://127.0.0.1", open_store(dir).await?, keys, fake)?;
    let restart = contacts(&san, &connection_id).await;
    drop(san);

    // 6. The edge node: a copy of the file, and the key from its own secret
    // source. Here the key comes from the key file. On a real edge node it
    // comes from the secret store of the platform.
    let edge_db = dir.join("edge").join(DB_FILE);
    std::fs::create_dir_all(edge_db.parent().ok_or("no edge folder")?)?;
    snapshot(&dir.join(DB_FILE), &edge_db)?;
    let key_text = std::fs::read_to_string(dir.join(KEY_FILE))?;
    let edge = edge_call(&edge_db, key_ring_from_hex(&key_text)?, fake).await?;
    let other_key = key_ring_from_hex(&OsEntropy.hex(32))?;
    let edge_with_another_key = edge_call(&edge_db, other_key, fake).await?;

    Ok(Seen {
        authorize,
        server_url,
        management_api_status,
        callback_status,
        first_start,
        restart,
        edge,
        edge_with_another_key,
        key_file_private,
        plain_secrets_on_disk,
    })
}

/// The connect of step 2. Returns the authorize URL, the status of the
/// callback and the status of a management route on the loopback port.
async fn connect(
    san: &SanMateo,
    server_url: &str,
    client_secret: &str,
) -> Result<(Url, u16, u16), BoxError> {
    // 2. The connect. The integration seals the client secret.
    san.create_integration(
        ENV,
        NewIntegration {
            unique_key: INTEGRATION.to_owned(),
            provider: INTEGRATION.to_owned(),
            client_id: Some("acme-desktop".to_owned()),
            client_secret: Some(Secret::new(client_secret)),
            ..NewIntegration::default()
        },
    )
    .await?;
    let session = san
        .create_connect_session(
            ENV,
            ConnectSessionInput {
                end_user: Some(EndUser {
                    id: "me".to_owned(),
                    ..EndUser::default()
                }),
                allowed_integrations: vec![INTEGRATION.to_owned()],
                ..ConnectSessionInput::default()
            },
        )
        .await?;
    let authorize = Url::parse(
        &san.oauth_start(
            session.token.expose(),
            INTEGRATION,
            ConnectOptions::default(),
        )
        .await?,
    )?;
    // The app opens `authorize` in the system browser (in Tauri, the opener
    // plugin), never in a web view. The user agrees, and the provider sends
    // the browser to the loopback callback.
    let browser = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let redirect = query(&authorize, "redirect_uri").ok_or("no redirect_uri")?;
    let state = query(&authorize, "state").unwrap_or_default();
    let mut back = Url::parse(&redirect)?;
    back.query_pairs_mut()
        .append_pair("code", "code-1")
        .append_pair("state", &state);
    let callback_status = browser.get(back).send().await?.status().as_u16();
    // A local process finds no management API on the port.
    let management_api_status = browser
        .get(format!("{server_url}/connections"))
        .send()
        .await?
        .status()
        .as_u16();
    Ok((authorize, callback_status, management_api_status))
}

/// The one connection of the user. In a multi-user app, filter by the end
/// user of the session.
async fn only_connection(san: &SanMateo) -> Result<String, BoxError> {
    let filter = ConnectionFilter {
        provider_config_key: Some(INTEGRATION.to_owned()),
        ..ConnectionFilter::default()
    };
    let list = san.list_connections(ENV, &filter).await?;
    match list.as_slice() {
        [one] => Ok(one.connection_id.clone()),
        other => Err(format!("want 1 connection, got {}", other.len()).into()),
    }
}

/// Copies the database to `to` in one consistent step. A replica (for
/// example Litestream or an autumn fleet file) does the same job.
fn snapshot(from: &Path, to: &Path) -> Result<(), BoxError> {
    let c = Connection::open(from)?;
    c.execute("VACUUM INTO ?1", [to.to_string_lossy()])?;
    Ok(())
}

/// Opens the copy on the edge node, as a replicated file, and calls the
/// provider.
async fn edge_call(db: &Path, keys: KeyRing, fake: &MemoryTransport) -> Result<Value, BoxError> {
    // The node sets WAL mode once. Each connection then turns off the
    // automatic checkpoint, so only the replicator checkpoints (ADR 0008).
    let mode: String =
        Connection::open(db)?.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    if mode != "wal" {
        return Err(format!("the edge file is in {mode} mode").into());
    }
    let path: PathBuf = db.to_path_buf();
    let store = SqliteStore::with_connector(move || {
        let c = Connection::open(&path)?;
        c.pragma_update(None, "wal_autocheckpoint", 0)?;
        Ok(c)
    });
    store.migrate().await?;
    let san = san_mateo("http://127.0.0.1", store.clone(), keys, fake)?;
    let connection_id = only_connection(&san).await?;
    let reply = contacts(&san, &connection_id).await;
    drop(san);
    store.wait_idle().await;
    Ok(reply)
}

/// Counts the secrets that are in plain text in the database file, its WAL
/// file or its shared-memory file.
fn plain_secrets_in(dir: &Path, secrets: &[&str]) -> Result<usize, BoxError> {
    let mut bytes = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let path = dir.join(format!("{DB_FILE}{suffix}"));
        match std::fs::read(&path) {
            Ok(b) => bytes.extend(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(secrets
        .iter()
        .filter(|s| bytes.windows(s.len()).any(|w| w == s.as_bytes()))
        .count())
}

fn query(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Builds the summary from what the scenario saw and from the fake log.
fn summarize(seen: &Seen, fake: &MemoryTransport) -> Value {
    let redirect = query(&seen.authorize, "redirect_uri").unwrap_or_default();
    let upstream = fake.requests_to(CONTACTS_URL);
    let bearer = format!("Bearer {}", FAKE_SECRETS[0]);
    json!({
        "authorize": {
            "host": seen.authorize.host_str(),
            "redirect_uri": redirect.replace(&seen.server_url, "{loopback}"),
            "loopback": seen.server_url.starts_with("http://127.0.0.1:"),
            "code_challenge_method": query(&seen.authorize, "code_challenge_method"),
            "state_is_set": query(&seen.authorize, "state").is_some_and(|s| !s.is_empty()),
        },
        "callback_status": seen.callback_status,
        "management_api_status": seen.management_api_status,
        "first_start": seen.first_start,
        "plain_secrets_on_disk": seen.plain_secrets_on_disk,
        "key_file_private": seen.key_file_private,
        "restart": seen.restart,
        "edge": seen.edge,
        "edge_with_another_key": seen.edge_with_another_key,
        "token_requests": fake.requests_to(TOKEN_URL).len(),
        "upstream_used_the_token": !upstream.is_empty()
            && upstream.iter().all(|r| r.header_value("authorization") == Some(bearer.as_str())),
    })
}

/// Compares the summary with the expected values. The error starts with
/// `check failed:`.
fn check(summary: &Value) -> Result<(), String> {
    // Look for a secret first. Then the error message does not show it.
    let text = summary.to_string();
    if FAKE_SECRETS.iter().any(|s| text.contains(s)) {
        return Err("check failed: the summary shows a fake token".to_owned());
    }
    let ok = json!({"status": 200, "body": contacts_json()});
    let private = if cfg!(unix) { json!(true) } else { Value::Null };
    let expected = json!({
        "authorize": {
            "host": "auth.acme-crm.example.com",
            "redirect_uri": "{loopback}/oauth/callback",
            "loopback": true,
            "code_challenge_method": "S256",
            "state_is_set": true,
        },
        "callback_status": 200,
        "management_api_status": 404,
        "first_start": ok,
        "plain_secrets_on_disk": 0,
        "key_file_private": private,
        "restart": ok,
        "edge": ok,
        "edge_with_another_key": {"error": "decryption_failed"},
        // One code exchange. The restart and the edge node ask for no token.
        "token_requests": 1,
        "upstream_used_the_token": true,
    });
    if *summary != expected {
        return Err(format!(
            "check failed: the summary {summary} is not {expected}"
        ));
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let summary = run(fake_network(), Faults::default()).await?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_app_connects_restarts_and_runs_on_the_edge() {
        let summary = run(fake_network(), Faults::default())
            .await
            .expect("the example passes");
        check(&summary).expect("run checks the summary");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_key_fails_the_restart() {
        let faults = Faults {
            lose_key_on_restart: true,
        };
        let err = run(fake_network(), faults)
            .await
            .expect_err("the restart cannot open the tokens");
        let err = err.to_string();
        assert!(err.starts_with("check failed:"), "{err}");
        assert!(
            err.contains(r#""restart":{"error":"decryption_failed"}"#),
            "{err}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upstream_error_fails_the_check() {
        let fake = MemoryTransport::new();
        fake.reply(
            "POST",
            TOKEN_URL,
            HttpResponse::json(
                200,
                &json!({"access_token": FAKE_SECRETS[0], "refresh_token": FAKE_SECRETS[1], "expires_in": 3600}),
            ),
        );
        fake.reply(
            "GET",
            CONTACTS_URL,
            HttpResponse::json(500, &json!({"error": "down"})),
        );
        let err = run(fake, Faults::default())
            .await
            .expect_err("the provider is down");
        let err = err.to_string();
        assert!(err.starts_with("check failed:"), "{err}");
        assert!(err.contains(r#""status":500"#), "{err}");
    }

    #[test]
    fn the_disk_scan_finds_a_plain_secret() {
        let dir = tempfile::tempdir().expect("a temporary folder");
        let wal = dir.path().join(format!("{DB_FILE}-wal"));
        std::fs::write(wal, b"..at-desktop-1..").expect("a fake WAL file");
        let found = plain_secrets_in(dir.path(), &FAKE_SECRETS).expect("the scan");
        assert_eq!(found, 1);
    }

    #[test]
    fn a_second_key_file_is_never_written() {
        let dir = tempfile::tempdir().expect("a temporary folder");
        let path = dir.path().join(KEY_FILE);
        write_private(&path, "first").expect("the first write");
        let err = write_private(&path, "second").expect_err("the file exists");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(key_ring_from_hex("abcd").is_err(), "a short key");
    }
}
