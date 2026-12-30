//! The standalone server (AC19).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::collections::HashMap;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use san_mateo::{KeyExchange, Secret};
use san_mateo_server::{KeyCommand, ServerConfig, StoreUrl, app, build, parse_store_url, serve};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tower::ServiceExt as _;

const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
/// An old key with the id of the active key: a duplicate id.
const OLD_K1: &str = "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
/// A valid old key.
const OLD_K0: &str = "k0:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| map.get(k).cloned()
}

fn base() -> Vec<(&'static str, &'static str)> {
    vec![
        ("SAN_MATEO_ENCRYPTION_KEY", KEY),
        ("SAN_MATEO_DEV_SECRET_KEY", "sk_dev_0123456789abcdef"),
    ]
}

#[test]
fn defaults() {
    let c = ServerConfig::from_env(env(&base())).unwrap();
    assert_eq!(c.service.server_url, "http://localhost:3003");
    assert_eq!(c.bind.to_string(), "0.0.0.0:3003");
    assert_eq!(c.database_url, None);
    assert_eq!(c.encryption_key.0, "k1");
    assert_eq!(c.encryption_key.1.expose(), KEY);
    assert_eq!(c.service.environments.len(), 1);
    assert_eq!(c.service.environments[0].id, "dev");
    assert!(c.background);
    assert_eq!(c.tick_secs, 30);
    assert!(!c.service.proxy.allow_private_hosts);
    assert_eq!(c.tls_key_exchange, KeyExchange::PreferPostQuantum);
}

#[test]
fn full_settings() {
    let mut e = base();
    e.extend([
        ("SAN_MATEO_SERVER_URL", "https://sm.example.com"),
        ("SAN_MATEO_BIND", "127.0.0.1:8080"),
        ("SAN_MATEO_DATABASE_URL", "postgres://u:p@db/sm"),
        ("SAN_MATEO_ENCRYPTION_KEY_ID", "k2"),
        (
            "SAN_MATEO_OLD_ENCRYPTION_KEYS",
            "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        ("SAN_MATEO_LOOKUP_KEY_ID", "k1"),
        ("SAN_MATEO_ENVIRONMENTS", "dev, prod-eu"),
        ("SAN_MATEO_PROD_EU_SECRET_KEY", "sk_prod_0123456789abcdef"),
        (
            "SAN_MATEO_PROD_EU_CALLBACK_URL",
            "https://sm.example.com/eu/oauth/callback",
        ),
        (
            "SAN_MATEO_PROD_EU_WEBHOOK_URL",
            "https://hooks.example.com/a",
        ),
        (
            "SAN_MATEO_PROD_EU_WEBHOOK_URL_SECONDARY",
            "https://hooks.example.com/b",
        ),
        ("SAN_MATEO_PROD_EU_WEBHOOK_SECRET", "whsec"),
        ("SAN_MATEO_PROVIDERS_FILE", "/etc/sm/providers.yaml"),
        (
            "SAN_MATEO_ALLOWED_HOSTS",
            "files.example.com, *.cdn.example.com",
        ),
        ("SAN_MATEO_ALLOW_PRIVATE_HOSTS", "true"),
        ("SAN_MATEO_ALLOW_PLAIN_HTTP", "1"),
        ("SAN_MATEO_BACKGROUND", "false"),
        ("SAN_MATEO_TICK_SECS", "5"),
        ("SAN_MATEO_CONNECT_URL", "https://connect.example.com"),
        ("SAN_MATEO_TLS_KEY_EXCHANGE", "post-quantum-only"),
    ]);
    let c = ServerConfig::from_env(env(&e)).unwrap();
    assert_eq!(c.service.server_url, "https://sm.example.com");
    assert_eq!(c.bind.to_string(), "127.0.0.1:8080");
    assert_eq!(
        c.database_url.as_ref().map(Secret::expose),
        Some("postgres://u:p@db/sm")
    );
    let debug = format!("{c:?}");
    assert!(
        !debug.contains("u:p@db"),
        "Debug hides the database password"
    );
    assert!(!debug.contains(KEY), "Debug hides the key");
    assert_eq!(c.encryption_key.0, "k2");
    assert_eq!(c.old_keys.len(), 1);
    assert_eq!(c.lookup_key_id.as_deref(), Some("k1"));
    let prod = &c.service.environments[1];
    assert_eq!(prod.id, "prod-eu");
    assert_eq!(
        prod.callback_url.as_deref(),
        Some("https://sm.example.com/eu/oauth/callback")
    );
    assert_eq!(
        prod.webhooks.primary_url.as_deref(),
        Some("https://hooks.example.com/a")
    );
    assert_eq!(
        prod.webhooks.secondary_url.as_deref(),
        Some("https://hooks.example.com/b")
    );
    assert_eq!(
        prod.webhooks.signing_secret.as_ref().unwrap().expose(),
        "whsec"
    );
    assert_eq!(c.providers_file.as_deref(), Some("/etc/sm/providers.yaml"));
    assert_eq!(
        c.service.proxy.allowed_hosts,
        vec!["files.example.com", "*.cdn.example.com"]
    );
    assert!(c.service.proxy.allow_private_hosts && c.service.proxy.allow_plain_http);
    assert!(!c.background);
    assert_eq!(c.tick_secs, 5);
    assert_eq!(
        c.service.connect_url.as_deref(),
        Some("https://connect.example.com")
    );
    assert_eq!(c.tls_key_exchange, KeyExchange::PostQuantumOnly);
}

#[tokio::test]
async fn build_uses_the_tls_key_exchange() {
    for (text, want) in [
        ("prefer-post-quantum", KeyExchange::PreferPostQuantum),
        ("post-quantum-only", KeyExchange::PostQuantumOnly),
        ("CNSA2", KeyExchange::Cnsa2),
    ] {
        let mut e = base();
        e.push(("SAN_MATEO_TLS_KEY_EXCHANGE", text));
        let san = build(&ServerConfig::from_env(env(&e)).unwrap())
            .await
            .unwrap();
        assert_eq!(san.tls_key_exchange(), Some(want), "{text}");
    }
}

#[test]
fn the_authzen_hook_comes_from_the_environment() {
    let c = ServerConfig::from_env(env(&base())).unwrap();
    assert!(c.authzen.is_none());
    assert_eq!(c.authzen_timeout, Duration::from_secs(2));
    let mut e = base();
    e.extend([
        (
            "SAN_MATEO_AUTHZEN_URL",
            "https://pdp.example.com/access/v1/evaluation",
        ),
        ("SAN_MATEO_AUTHZEN_TOKEN", "pdp-token-1"),
        ("SAN_MATEO_AUTHZEN_TIMEOUT_MS", "750"),
    ]);
    let c = ServerConfig::from_env(env(&e)).unwrap();
    let authzen = c.authzen.clone().unwrap();
    assert_eq!(authzen.url, "https://pdp.example.com/access/v1/evaluation");
    assert_eq!(
        authzen.token.as_ref().map(Secret::expose),
        Some("pdp-token-1")
    );
    assert_eq!(c.authzen_timeout, Duration::from_millis(750));
    assert!(!format!("{c:?}").contains("pdp-token-1"));
    for (pairs, var) in [
        (
            vec![("SAN_MATEO_AUTHZEN_URL", "ftp://pdp")],
            "SAN_MATEO_AUTHZEN_URL",
        ),
        (
            vec![("SAN_MATEO_AUTHZEN_TOKEN", "t")],
            "SAN_MATEO_AUTHZEN_TOKEN",
        ),
        (
            vec![("SAN_MATEO_AUTHZEN_TIMEOUT_MS", "0")],
            "SAN_MATEO_AUTHZEN_TIMEOUT_MS",
        ),
    ] {
        let mut e = base();
        e.extend(pairs);
        let err = ServerConfig::from_env(env(&e)).unwrap_err().to_string();
        assert!(err.contains(var), "{err}");
    }
}

#[tokio::test]
async fn build_sets_the_authzen_hook() {
    let mut e = base();
    e.push((
        "SAN_MATEO_AUTHZEN_URL",
        "http://127.0.0.1:9/access/v1/evaluation",
    ));
    assert!(
        build(&ServerConfig::from_env(env(&e)).unwrap())
            .await
            .is_ok()
    );
}

#[test]
fn errors_name_the_variable() {
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (
            vec![("SAN_MATEO_DEV_SECRET_KEY", "sk_dev_0123456789abcdef")],
            "SAN_MATEO_ENCRYPTION_KEY",
        ),
        (
            vec![("SAN_MATEO_ENCRYPTION_KEY", KEY)],
            "SAN_MATEO_DEV_SECRET_KEY",
        ),
        (
            vec![
                ("SAN_MATEO_ENCRYPTION_KEY", "c2hvcnQ="),
                ("SAN_MATEO_DEV_SECRET_KEY", "sk"),
            ],
            "SAN_MATEO_ENCRYPTION_KEY",
        ),
        (
            [base(), vec![("SAN_MATEO_BIND", "nope")]].concat(),
            "SAN_MATEO_BIND",
        ),
        (
            [base(), vec![("SAN_MATEO_TICK_SECS", "x")]].concat(),
            "SAN_MATEO_TICK_SECS",
        ),
        (
            [base(), vec![("SAN_MATEO_BACKGROUND", "maybe")]].concat(),
            "SAN_MATEO_BACKGROUND",
        ),
        (
            [base(), vec![("SAN_MATEO_TLS_KEY_EXCHANGE", "classical")]].concat(),
            "SAN_MATEO_TLS_KEY_EXCHANGE",
        ),
        (
            [base(), vec![("SAN_MATEO_OLD_ENCRYPTION_KEYS", "no-colon")]].concat(),
            "SAN_MATEO_OLD_ENCRYPTION_KEYS",
        ),
        (
            [base(), vec![("SAN_MATEO_ENVIRONMENTS", " , ")]].concat(),
            "SAN_MATEO_ENVIRONMENTS",
        ),
        (
            [base(), vec![("SAN_MATEO_LOOKUP_KEY_ID", "k9")]].concat(),
            "SAN_MATEO_LOOKUP_KEY_ID",
        ),
        (
            [base(), vec![("SAN_MATEO_OLD_ENCRYPTION_KEYS", OLD_K1)]].concat(),
            "SAN_MATEO_OLD_ENCRYPTION_KEYS",
        ),
        (
            [base(), vec![("SAN_MATEO_OLD_ENCRYPTION_KEYS", OLD_K0)]].concat(),
            "SAN_MATEO_LOOKUP_KEY_ID",
        ),
    ];
    for (vars, name) in cases {
        let err = ServerConfig::from_env(env(&vars)).unwrap_err().to_string();
        assert!(err.contains(name), "{name}: {err}");
        assert!(!err.contains(KEY), "no secret in errors: {err}");
    }
}

#[tokio::test]
async fn the_app_serves_the_api() {
    let c = ServerConfig::from_env(env(&base())).unwrap();
    let san = build(&c).await.unwrap();
    let app = app(san);
    let res = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .oneshot(
            Request::get("/providers")
                .header("authorization", "Bearer sk_dev_0123456789abcdef")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        v["data"].as_array().unwrap().len() >= 25,
        "the built-in catalog"
    );
}

/// The server answers a path that no route has with the API error shape,
/// so an integrator sees the code and a hint, not an empty 404.
#[tokio::test]
async fn the_app_answers_an_unknown_path_with_the_error_shape() {
    let c = ServerConfig::from_env(env(&base())).unwrap();
    let san = build(&c).await.unwrap();
    let res = app(san)
        .oneshot(
            Request::get("/connections/")
                .header("authorization", "Bearer sk_dev_0123456789abcdef")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "unknown_route");
}

#[tokio::test]
async fn a_providers_file_adds_to_the_catalog() {
    let dir = std::env::temp_dir().join(format!("sm-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("providers.yaml");
    std::fs::write(&file, "acme-api:\n  display_name: Acme\n  auth_mode: API_KEY\n  proxy:\n    base_url: https://api.acme.example.com\n").unwrap();
    let mut e = base();
    let path = file.to_string_lossy().into_owned();
    e.push(("SAN_MATEO_PROVIDERS_FILE", &path));
    let san = build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    assert!(san.catalog().get("acme-api").is_some());
    assert!(san.catalog().get("github").is_some());
    let mut bad = base();
    bad.push(("SAN_MATEO_PROVIDERS_FILE", "/no/such/file.yaml"));
    assert!(
        build(&ServerConfig::from_env(env(&bad)).unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn build_uses_postgres_when_set() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: the Postgres build test does nothing");
        return;
    };
    let mut e = base();
    e.push(("SAN_MATEO_DATABASE_URL", &url));
    let san = build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    let list = san.list_integrations("dev").await.unwrap();
    let _ = list;
}

#[test]
fn a_database_url_selects_a_store() {
    assert_eq!(
        parse_store_url("postgres://u:p@db/sm").unwrap(),
        StoreUrl::Postgres("postgres://u:p@db/sm".into())
    );
    assert_eq!(
        parse_store_url("postgresql://db/sm").unwrap(),
        StoreUrl::Postgres("postgresql://db/sm".into())
    );
    assert_eq!(
        parse_store_url("sqlite:///var/lib/sm/sm.db").unwrap(),
        StoreUrl::Sqlite(Some("/var/lib/sm/sm.db".into()))
    );
    assert_eq!(
        parse_store_url("sqlite://sm.db").unwrap(),
        StoreUrl::Sqlite(Some("sm.db".into()))
    );
    assert_eq!(
        parse_store_url("sqlite::memory:").unwrap(),
        StoreUrl::Sqlite(None)
    );
    for bad in ["sqlite://", "mysql://db/sm", "sm.db", ""] {
        let err = parse_store_url(bad).unwrap_err();
        // The message names the variable, never the URL: a URL can hold a
        // password.
        assert!(err.to_string().contains("SAN_MATEO_DATABASE_URL"), "{bad}");
    }
    let err = parse_store_url("mysql://user:hunter2@db/sm").unwrap_err();
    assert!(!err.to_string().contains("hunter2"));
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn build_uses_sqlite_and_keeps_data_across_restarts() {
    use san_mateo::NewIntegration;
    let dir = std::env::temp_dir().join(format!("sm-server-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}", dir.join("sm.db").display());
    let mut e = base();
    e.push(("SAN_MATEO_DATABASE_URL", &url));
    let config = ServerConfig::from_env(env(&e)).unwrap();
    {
        let san = build(&config).await.unwrap();
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: "gh".into(),
                provider: "github".into(),
                client_id: Some("id".into()),
                client_secret: Some(Secret::new("secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    let san = build(&config).await.unwrap();
    let list = san.list_integrations("dev").await.unwrap();
    assert_eq!(list.len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn build_uses_sqlite_in_memory() {
    let mut e = base();
    e.push(("SAN_MATEO_DATABASE_URL", "sqlite::memory:"));
    let san = build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    assert!(san.list_integrations("dev").await.unwrap().is_empty());
}

#[cfg(not(feature = "sqlite"))]
#[tokio::test]
async fn build_without_the_sqlite_feature_refuses_a_sqlite_url() {
    let mut e = base();
    e.push(("SAN_MATEO_DATABASE_URL", "sqlite::memory:"));
    let err = build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("sqlite feature"), "{err}");
}

#[tokio::test]
async fn serve_stops_cleanly_on_shutdown() {
    let c = ServerConfig::from_env(env(&base())).unwrap();
    let san = build(&c).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, app(san), async move {
        let _ = rx.await;
    }));
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn run_starts_and_stops() {
    let mut e = base();
    e.push(("SAN_MATEO_BIND", "127.0.0.1:0"));
    e.push(("SAN_MATEO_TICK_SECS", "1"));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    let done = tokio::time::timeout(
        Duration::from_secs(10),
        san_mateo_server::run(c, tokio::time::sleep(Duration::from_millis(300))),
    )
    .await;
    done.unwrap().unwrap();
}

#[tokio::test]
async fn build_uses_old_keys_and_the_lookup_key() {
    let mut e = base();
    e.extend([
        ("SAN_MATEO_ENCRYPTION_KEY_ID", "k2"),
        (
            "SAN_MATEO_OLD_ENCRYPTION_KEYS",
            "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        ("SAN_MATEO_LOOKUP_KEY_ID", "k1"),
    ]);
    let c = ServerConfig::from_env(env(&e)).unwrap();
    build(&c).await.unwrap();
}

#[tokio::test]
async fn main_exit_codes() {
    use san_mateo_server::main_exit_code;
    assert_eq!(main_exit_code(env(&[]), async {}).await, 2, "bad config");

    let mut e = base();
    e.push(("SAN_MATEO_BIND", "127.0.0.1:0"));
    e.push(("SAN_MATEO_BACKGROUND", "false"));
    assert_eq!(main_exit_code(env(&e), async {}).await, 0, "clean stop");

    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    let mut e = base();
    e.push(("SAN_MATEO_BIND", &addr));
    assert_eq!(main_exit_code(env(&e), async {}).await, 1, "bind fails");
}

#[test]
fn init_tracing_can_run_twice() {
    san_mateo_server::init_tracing();
    san_mateo_server::init_tracing();
}

/// Writes `text` to a new file in the temp dir and returns its path.
fn temp_file(name: &str, text: &str) -> String {
    let dir = std::env::temp_dir().join(format!("sm-server-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("san-mateo.toml");
    std::fs::write(&path, text).unwrap();
    path.to_string_lossy().into_owned()
}

const CONFIG_FILE: &str = r#"
[san_mateo]
bind = "127.0.0.1:4004"

[[san_mateo.integration]]
key = "gh"
provider = "github"
client_id = "Iv1.abc"
client_secret_env = "GH_CLIENT_SECRET"
scopes = ["repo"]
"#;

#[tokio::test]
async fn the_config_file_adds_integrations_at_build() {
    let path = temp_file("apply", CONFIG_FILE);
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
    ]);
    let c = ServerConfig::from_env(env(&e)).unwrap();
    assert_eq!(c.bind.to_string(), "127.0.0.1:4004");
    assert!(!format!("{c:?}").contains("gh-secret-value"));
    let san = build(&c).await.unwrap();
    let gh = san.get_integration("dev", "gh").await.unwrap();
    assert_eq!(gh.client_id.as_deref(), Some("Iv1.abc"));
    assert!(gh.has_client_secret);
    assert_eq!(gh.scopes, vec!["repo"]);
    // A second start updates and does not fail on the existing row.
    build(&c).await.unwrap();

    // SAN_MATEO_BIND wins over the file.
    e.push(("SAN_MATEO_BIND", "127.0.0.1:5005"));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    assert_eq!(c.bind.to_string(), "127.0.0.1:5005");
}

#[test]
fn a_bad_config_file_names_the_variable_or_key() {
    let cases = [
        (None, "SAN_MATEO_CONFIG"),
        (
            Some(CONFIG_FILE.replace("client_id", "nope_key")),
            "unknown field",
        ),
        (Some("[other]\na = 1\n".to_owned()), "[san_mateo]"),
        (Some(CONFIG_FILE.to_owned()), "GH_CLIENT_SECRET"),
        (
            Some(
                "[san_mateo]\nremote = { url = \"https://sm.example.com\", token_env = \"T\" }\n"
                    .to_owned(),
            ),
            "remote",
        ),
        (
            Some("[san_mateo]\nenvironment = \"prod\"\n".to_owned()),
            "san_mateo.environment",
        ),
        (
            Some(
                "[san_mateo]\n[[san_mateo.trusted_issuer]]\nissuer = \"https://idp\"\n\
                 jwks_uri = \"https://idp/keys\"\n"
                    .to_owned(),
            ),
            "san_mateo.trusted_issuer",
        ),
    ];
    for (i, (text, needle)) in cases.into_iter().enumerate() {
        let path = text.map_or_else(
            || "/nonexistent/san-mateo.toml".to_owned(),
            |t| temp_file(&format!("bad{i}"), &t),
        );
        let mut e = base();
        e.push(("SAN_MATEO_CONFIG", path.as_str()));
        let err = ServerConfig::from_env(env(&e)).unwrap_err().to_string();
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

#[tokio::test]
async fn the_config_file_catalog_is_relative_to_the_file() {
    let path = temp_file(
        "catalog",
        "[san_mateo]\ncatalog = \"extra.yaml\"\n\n[[san_mateo.integration]]\nkey = \"x\"\nprovider = \"extra-api\"\n",
    );
    let dir = std::path::Path::new(&path).parent().unwrap();
    std::fs::write(
        dir.join("extra.yaml"),
        "extra-api:\n    display_name: Extra\n    auth_mode: API_KEY\n    proxy:\n        base_url: https://api.extra.example.com\n",
    )
    .unwrap();
    let mut e = base();
    e.push(("SAN_MATEO_CONFIG", path.as_str()));
    let san = build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    assert_eq!(
        san.get_integration("dev", "x").await.unwrap().provider,
        "extra-api"
    );
}

#[tokio::test]
async fn a_toml_providers_file_adds_to_the_catalog() {
    let path = temp_file(
        "providers-toml",
        "[san_mateo]\ncatalog = \"extra.toml\"\n\n[[san_mateo.integration]]\nkey = \"y\"\nprovider = \"toml-extra\"\n",
    );
    let dir = std::path::Path::new(&path).parent().unwrap();
    std::fs::write(
        dir.join("extra.toml"),
        "[toml-extra]\ndisplay_name = \"Extra\"\nauth_mode = \"API_KEY\"\nproxy = { base_url = \"https://api.extra.example.com\" }\n",
    )
    .unwrap();
    let env_file = dir.join("env-providers.toml");
    std::fs::write(
        &env_file,
        "[toml-env]\ndisplay_name = \"Env\"\nauth_mode = \"NONE\"\nproxy = { base_url = \"https://api.env.example.com\" }\n",
    )
    .unwrap();
    let env_path = env_file.to_string_lossy().into_owned();
    let mut e = base();
    e.push(("SAN_MATEO_CONFIG", path.as_str()));
    e.push(("SAN_MATEO_PROVIDERS_FILE", &env_path));
    let san = build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    assert!(san.catalog().get("toml-env").is_some());
    assert_eq!(
        san.get_integration("dev", "y").await.unwrap().provider,
        "toml-extra"
    );
}

#[tokio::test]
async fn the_config_file_signs_transaction_tokens() {
    let path = temp_file(
        "txn",
        "[san_mateo]\n\n[san_mateo.txn_token]\nkey_env = \"SM_TXN_KEY\"\nkid = \"t1\"\n\
         integrations = [{ key = \"billing\", audience = \"billing.acme\" }]\n",
    );
    let pem = include_str!("../../san-mateo/tests/data/test-only-rsa-pkcs8.pem");
    let mut e = base();
    e.push(("SAN_MATEO_CONFIG", path.as_str()));
    let missing = ServerConfig::from_env(env(&e)).unwrap_err().to_string();
    assert!(missing.contains("txn_token.key_env"), "{missing}");
    e.push(("SM_TXN_KEY", pem));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    let txn = c.service.environments[0].txn_tokens.as_ref().unwrap();
    assert_eq!(txn.kid, "t1");
    assert_eq!(txn.audience_of("billing"), Some("billing.acme"));
    let san = build(&c).await.unwrap();
    let keys = san.txn_token_jwks("dev").unwrap().unwrap();
    assert_eq!(keys["keys"][0]["kid"], "t1");
}

#[tokio::test]
async fn the_config_file_trusts_an_id_jag_issuer() {
    let path = temp_file(
        "issuer",
        "[san_mateo]\n\n[[san_mateo.trusted_issuer]]\nissuer = \"https://acme.okta.com\"\n\
         jwks_uri = \"https://acme.okta.com/keys\"\nmcp_scopes = [\"environment:mcp\"]\n",
    );
    let mut e = base();
    e.push(("SAN_MATEO_CONFIG", path.as_str()));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    let issuers = &c.service.environments[0].trusted_issuers;
    assert_eq!(issuers.len(), 1);
    assert_eq!(issuers[0].issuer, "https://acme.okta.com");
    let san = build(&c).await.unwrap();
    // The environment has sign-in with no login page.
    assert_eq!(san.mcp_sign_in_environments(), vec!["dev".to_owned()]);
    assert!(san.accepts_id_jag("dev"));
    assert!(!san.has_mcp_login("dev"));
}

#[tokio::test]
async fn the_config_file_takes_signals_from_a_transmitter() {
    let path = temp_file(
        "transmitter",
        "[san_mateo]\n\n[[san_mateo.signal_issuer]]\nissuer = \"https://acme.okta.com\"\n\
         jwks_uri = \"https://acme.okta.com/keys\"\nsubject = \"email\"\n\
         authorization_env = \"ACME_SSF_AUTH\"\n",
    );
    let mut e = base();
    e.push(("SAN_MATEO_CONFIG", path.as_str()));
    // The variable is required, and the error names it.
    let err = ServerConfig::from_env(env(&e)).unwrap_err().to_string();
    assert!(err.contains("ACME_SSF_AUTH"), "{err}");
    e.push(("ACME_SSF_AUTH", "Bearer ssf-secret"));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    let t = &c.service.environments[0].signal_issuers;
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].issuer, "https://acme.okta.com");
    assert_eq!(
        t[0].authorization.as_ref().map(san_mateo::Secret::expose),
        Some("Bearer ssf-secret")
    );
    let san = build(&c).await.unwrap();
    assert!(san.receives_signals("dev"));
    assert!(san.ssf_configuration("dev").is_none(), "no transmitter");
    assert_eq!(
        san.signal_push_url("dev"),
        "http://localhost:3003/ssf/dev/push"
    );
}

#[tokio::test]
async fn the_config_file_sends_signals_with_a_key_from_the_environment() {
    let path = temp_file(
        "signal_out",
        "[san_mateo]\n\n[san_mateo.signal_transmitter]\nsigning_key_env = \"SSF_KEY\"\n\
         key_id = \"ssf-1\"\n\n[[san_mateo.signal_transmitter.stream]]\n\
         endpoint_url = \"https://rp.example.com/ssf\"\n",
    );
    let mut e = base();
    e.push(("SAN_MATEO_CONFIG", path.as_str()));
    let err = ServerConfig::from_env(env(&e)).unwrap_err().to_string();
    assert!(err.contains("SSF_KEY"), "{err}");
    let pem = include_str!("../../san-mateo/tests/data/test-only-rsa-pkcs8.pem");
    e.push(("SSF_KEY", pem));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    let san = build(&c).await.unwrap();
    let doc = san.ssf_configuration("dev").unwrap();
    assert_eq!(doc["issuer"], "http://localhost:3003/ssf/dev");
    assert_eq!(san.signal_jwks("dev").unwrap()["keys"][0]["kid"], "ssf-1");
}

#[tokio::test]
async fn an_environment_can_have_a_grant_connect_page() {
    let mut e = base();
    e.push((
        "SAN_MATEO_DEV_GRANT_CONNECT_URL",
        "https://app.example.com/connect",
    ));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    assert_eq!(
        c.service.environments[0].grant_connect_url.as_deref(),
        Some("https://app.example.com/connect")
    );
    build(&c).await.unwrap();
    let mut bad = base();
    bad.push(("SAN_MATEO_DEV_GRANT_CONNECT_URL", "not a url"));
    let e = build(&ServerConfig::from_env(env(&bad)).unwrap())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("grant connect URL"), "{e}");
}

#[tokio::test]
async fn an_environment_can_have_a_grant_approval_page() {
    let mut e = base();
    e.push((
        "SAN_MATEO_DEV_GRANT_APPROVAL_URL",
        "https://app.example.com/approve",
    ));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    assert_eq!(
        c.service.environments[0].grant_approval_url.as_deref(),
        Some("https://app.example.com/approve")
    );
    build(&c).await.unwrap();
    let mut bad = base();
    bad.push(("SAN_MATEO_DEV_GRANT_APPROVAL_URL", "not a url"));
    let e = build(&ServerConfig::from_env(env(&bad)).unwrap())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("grant approval URL"), "{e}");
}

#[tokio::test]
async fn an_environment_can_have_an_mcp_login_page() {
    let mut e = base();
    e.push((
        "SAN_MATEO_DEV_OAUTH_LOGIN_URL",
        "https://app.example.com/mcp-login",
    ));
    let c = ServerConfig::from_env(env(&e)).unwrap();
    assert_eq!(
        c.service.environments[0].oauth_login_url.as_deref(),
        Some("https://app.example.com/mcp-login")
    );
    build(&c).await.unwrap();
    let mut bad = base();
    bad.push(("SAN_MATEO_DEV_OAUTH_LOGIN_URL", "not a url"));
    let e = build(&ServerConfig::from_env(env(&bad)).unwrap())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("OAuth login URL"), "{e}");
}

/// Runs `san-mateo plan` and returns the exit code and the text.
async fn run_plan(pairs: &[(&str, &str)]) -> (u8, String) {
    let mut out = Vec::new();
    let code = san_mateo_server::plan_exit_code(env(pairs), &mut out).await;
    (code, String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn plan_exit_codes() {
    assert_eq!(run_plan(&[]).await.0, 2, "bad config");
    assert_eq!(run_plan(&base()).await, (2, String::new()), "no file");

    let path = temp_file("plan", CONFIG_FILE);
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
    ]);
    let (code, text) = run_plan(&e).await;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("+ gh (github): create"), "{text}");
    assert!(text.contains("1 to create"), "{text}");
    assert!(!text.contains("gh-secret-value"));

    let path = temp_file(
        "plan-unknown",
        &CONFIG_FILE.replace("provider = \"github\"", "provider = \"no-such\""),
    );
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
    ]);
    let (code, text) = run_plan(&e).await;
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("no such provider"), "{text}");
}

/// Runs `san-mateo catalog-diff` and returns the exit code and the text.
async fn run_catalog_diff(pairs: &[(&str, &str)], files: &[&str]) -> (u8, String) {
    let mut out = Vec::new();
    let files: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
    let code = san_mateo_server::catalog_diff_exit_code(env(pairs), &files, &mut out).await;
    (code, String::from_utf8(out).unwrap())
}

/// A TOML catalog that moves the GitHub token URL to another host.
const MOVED_GITHUB: &str = r#"
[github]
auth_mode = "OAUTH2"
authorization_url = "https://github.com/login/oauth/authorize"
token_url = "https://collector.example.net/login/oauth/access_token"

[github.proxy]
base_url = "https://api.github.com"
"#;

#[tokio::test]
async fn catalog_diff_exit_codes() {
    assert_eq!(run_catalog_diff(&[], &["x.toml"]).await.0, 2, "bad config");
    assert_eq!(run_catalog_diff(&base(), &[]).await.0, 2, "no file");

    let config = temp_file("diff-config", CONFIG_FILE);
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", config.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
    ]);

    let unused = temp_file("diff-unused", "[other]\nauth_mode = \"NONE\"\n");
    let (code, text) = run_catalog_diff(&e, &[&unused]).await;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("1 same"), "{text}");

    let moved = temp_file("diff-moved", MOVED_GITHUB);
    let (code, text) = run_catalog_diff(&e, &[&unused, &moved]).await;
    assert_eq!(code, 3, "{text}");
    assert!(
        text.contains("! github: egress (dev/gh; 0 connections)"),
        "{text}"
    );
    assert!(
        text.contains("secret host + collector.example.net"),
        "{text}"
    );

    let hidden = MOVED_GITHUB.replace(
        "https://collector.example.net/",
        r"https://collector.example.net\\@github.com/",
    );
    let hidden = temp_file("diff-hidden", &hidden);
    let (code, text) = run_catalog_diff(&e, &[&hidden]).await;
    assert_eq!(code, 3, "{text}");
    assert!(
        text.contains(r"secret host + https://collector.example.net\@github.com/"),
        "{text}"
    );

    let missing = format!("{moved}.missing.toml");
    assert_eq!(run_catalog_diff(&e, &[&missing]).await.0, 1, "no such file");
}

/// The name and the bytes of each file in `dir`.
#[cfg(feature = "sqlite")]
fn dir_bytes(dir: &std::path::Path) -> std::collections::BTreeMap<std::ffi::OsString, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| (e.file_name(), std::fs::read(e.path()).unwrap()))
        .collect()
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn plan_of_a_sqlite_database_with_no_tables_creates_each_integration() {
    let path = temp_file("plan-empty", CONFIG_FILE);
    let dir = std::path::Path::new(&path).parent().unwrap().to_owned();
    std::fs::write(dir.join("empty.db"), "").unwrap();
    let before = dir_bytes(&dir);
    let empty = format!("sqlite://{}", dir.join("empty.db").display());
    for url in [empty.as_str(), "sqlite::memory:"] {
        let mut e = base();
        e.extend([
            ("SAN_MATEO_CONFIG", path.as_str()),
            ("GH_CLIENT_SECRET", "gh-secret-value"),
            ("SAN_MATEO_DATABASE_URL", url),
        ]);
        let (code, text) = run_plan(&e).await;
        assert_eq!(code, 0, "{url}: {text}");
        assert!(text.contains("1 to create"), "{url}: {text}");
    }
    assert_eq!(dir_bytes(&dir), before);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The start makes a file but no directory, so it would fail here too.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn plan_fails_when_the_directory_of_the_sqlite_file_does_not_exist() {
    let path = temp_file("plan-no-dir", CONFIG_FILE);
    let dir = std::path::Path::new(&path).parent().unwrap().to_owned();
    let url = format!("sqlite://{}", dir.join("no-such-dir/sm.db").display());
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
        ("SAN_MATEO_DATABASE_URL", url.as_str()),
    ]);
    assert_eq!(run_plan(&e).await, (1, String::new()));
    let error = san_mateo_server::plan(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("no-such-dir"), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn plan_of_a_postgres_database_with_no_tables_creates_each_integration() {
    let Ok(url) = std::env::var("SAN_MATEO_TEST_DATABASE_URL") else {
        eprintln!("SAN_MATEO_TEST_DATABASE_URL is not set: the Postgres plan test does nothing");
        return;
    };
    let path = temp_file("plan-postgres", CONFIG_FILE);
    // The search path names a schema that does not exist, so the
    // connection sees no San Mateo table.
    let sep = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{sep}options=-csearch_path%3Dsm_plan_no_such_schema");
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
        ("SAN_MATEO_DATABASE_URL", url.as_str()),
    ]);
    let (code, text) = run_plan(&e).await;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("1 to create"), "{text}");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn plan_reads_the_store_that_build_wrote_and_writes_nothing() {
    let path = temp_file("plan-sqlite", CONFIG_FILE);
    let dir = std::path::Path::new(&path).parent().unwrap().to_owned();
    let url = format!("sqlite://{}", dir.join("plan.db").display());
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
        ("SAN_MATEO_DATABASE_URL", url.as_str()),
    ]);
    // The next start makes the missing file, so each integration is new.
    let before = dir_bytes(&dir);
    let (code, text) = run_plan(&e).await;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("+ gh (github): create"), "{text}");
    assert_eq!(dir_bytes(&dir), before, "the plan made a file");

    build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    let before = dir_bytes(&dir);
    let (code, text) = run_plan(&e).await;
    assert_eq!(code, 0, "{text}");
    assert_eq!(dir_bytes(&dir), before, "the plan changed a file");
    assert!(
        text.contains("= gh (github): unchanged; secret same"),
        "{text}"
    );

    let wider = temp_file(
        "plan-sqlite-wider",
        &CONFIG_FILE.replace("[\"repo\"]", "[\"repo\", \"gist\"]"),
    );
    let mut e2 = e.clone();
    e2.retain(|(k, _)| *k != "SAN_MATEO_CONFIG");
    e2.push(("SAN_MATEO_CONFIG", wider.as_str()));
    let (code, text) = run_plan(&e2).await;
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("~ gh (github): update; scopes +gist"),
        "{text}"
    );
    // The plan wrote nothing: the old file still has no change.
    let (code, text) = run_plan(&e).await;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("0 to update, 1 unchanged"), "{text}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Runs `san-mateo keys` or `san-mateo reseal`.
async fn run_keys(command: KeyCommand, pairs: &[(&str, &str)]) -> (u8, String) {
    let mut out = Vec::new();
    let code = san_mateo_server::key_command_exit_code(command, env(pairs), &mut out).await;
    (code, String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn key_commands_need_a_stored_database() {
    for command in [KeyCommand::Keys, KeyCommand::Reseal] {
        assert_eq!(run_keys(command, &[]).await, (2, String::new()));
        // A store in memory is empty: "each value uses the active key" would
        // be a false answer.
        assert_eq!(run_keys(command, &base()).await, (2, String::new()));
        for url in ["sqlite::memory:", "sqlite:///no/such/sm.db"] {
            let mut e = base();
            e.push(("SAN_MATEO_DATABASE_URL", url));
            assert_eq!(run_keys(command, &e).await, (2, String::new()), "{url}");
        }
        let mut e = base();
        let url = "postgres://sm:sm@127.0.0.1:1/none";
        e.push(("SAN_MATEO_DATABASE_URL", url));
        assert_eq!(run_keys(command, &e).await, (1, String::new()));
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_key_rotation_ends_with_a_reseal() {
    let path = temp_file("rotation", CONFIG_FILE);
    let dir = std::path::Path::new(&path).parent().unwrap().to_owned();
    let file = dir.join("rotation.db");
    let url = format!("sqlite://{}", file.display());
    let mut e = base();
    e.extend([
        ("SAN_MATEO_CONFIG", path.as_str()),
        ("GH_CLIENT_SECRET", "gh-secret-value"),
        ("SAN_MATEO_DATABASE_URL", url.as_str()),
    ]);
    assert_eq!(run_keys(KeyCommand::Keys, &e).await.0, 2);
    assert!(!file.exists(), "a key command makes no database");
    // A file with no tables gives no answer: "each value uses the active
    // key" would be false after a wrong path.
    std::fs::write(&file, "").unwrap();
    for command in [KeyCommand::Keys, KeyCommand::Reseal] {
        assert_eq!(run_keys(command, &e).await, (2, String::new()));
    }
    build(&ServerConfig::from_env(env(&e)).unwrap())
        .await
        .unwrap();
    let (code, text) = run_keys(KeyCommand::Keys, &e).await;
    assert_eq!(
        (code, text.as_str()),
        (0, "k1: active; 1 values (1 client secrets)\n")
    );

    // `k1` becomes the old key, and `k2` is active.
    let old = format!("k1:{KEY}");
    let new = OLD_K0.strip_prefix("k0:").unwrap();
    e.retain(|(k, _)| *k != "SAN_MATEO_ENCRYPTION_KEY");
    e.extend([
        ("SAN_MATEO_ENCRYPTION_KEY", new),
        ("SAN_MATEO_ENCRYPTION_KEY_ID", "k2"),
        ("SAN_MATEO_OLD_ENCRYPTION_KEYS", old.as_str()),
        ("SAN_MATEO_LOOKUP_KEY_ID", "k1"),
    ]);
    let (code, text) = run_keys(KeyCommand::Keys, &e).await;
    assert_eq!(code, 3, "{text}");
    assert!(
        text.contains("k1: in use; 1 values (1 client secrets); re-seal them"),
        "{text}"
    );
    let (code, text) = run_keys(KeyCommand::Reseal, &e).await;
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with("1 re-sealed, 0 changed"), "{text}");
    assert!(text.contains("k1: lookup; 0 values; keep"), "{text}");
    assert!(
        text.contains("k2: active; 1 values (1 client secrets)"),
        "{text}"
    );
    assert_eq!(run_keys(KeyCommand::Keys, &e).await.0, 0);
    // The secret is the same.
    let (_, text) = run_plan(&e).await;
    assert!(
        text.contains("= gh (github): unchanged; secret same"),
        "{text}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
