//! The San Mateo server: the REST API with Postgres, SQLite or memory
//! storage.
//!
//! Configure it with environment variables:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `SAN_MATEO_SERVER_URL` | Public URL of the API. Default `http://localhost:3003`. |
//! | `SAN_MATEO_CONNECT_URL` | Base of `connect_link`. Default `<server URL>/connect`. |
//! | `SAN_MATEO_BIND` | Listen address. Default `0.0.0.0:3003`. |
//! | `SAN_MATEO_DATABASE_URL` | `postgres://...`, `sqlite://<path>` or `sqlite::memory:`. SQLite needs the `sqlite` feature. With no URL, data stays in memory. |
//! | `SAN_MATEO_ENCRYPTION_KEY` | Base64 32-byte key. Required. |
//! | `SAN_MATEO_ENCRYPTION_KEY_ID` | Id of that key. Default `k1`. |
//! | `SAN_MATEO_OLD_ENCRYPTION_KEYS` | Old keys for rotation: `id:base64,id:base64`. |
//! | `SAN_MATEO_LOOKUP_KEY_ID` | Key id for lookup hashes. Default: the active key. Required with old keys. |
//! | `SAN_MATEO_ENVIRONMENTS` | Environment ids, comma separated. Default `dev`. |
//! | `SAN_MATEO_<ENV>_SECRET_KEY` | Secret key of each environment. Required. |
//! | `SAN_MATEO_<ENV>_CALLBACK_URL` | OAuth callback URL of the environment. Default: `<server URL>/oauth/callback`. Another host or path must get to that route. |
//! | `SAN_MATEO_<ENV>_WEBHOOK_URL`, `..._WEBHOOK_URL_SECONDARY` | Webhook URLs. |
//! | `SAN_MATEO_<ENV>_WEBHOOK_SECRET` | Webhook signing secret. |
//! | `SAN_MATEO_<ENV>_GRANT_CONNECT_URL` | The page of the app where an end user connects an account for a grant. |
//! | `SAN_MATEO_<ENV>_GRANT_APPROVAL_URL` | The page of the app where a person approves a held grant call (ADR 0050). |
//! | `SAN_MATEO_<ENV>_OAUTH_LOGIN_URL` | The login page of the app for MCP sign-in (ADR 0018). |
//! | `SAN_MATEO_PROVIDERS_FILE` | A provider catalog file: TOML for a `.toml` name, else Nango-format YAML. It adds to the built-in catalog. |
//! | `SAN_MATEO_ALLOWED_HOSTS` | Extra hosts for `Base-Url-Override` and end-user host values, comma separated. |
//! | `SAN_MATEO_ALLOW_PRIVATE_HOSTS`, `SAN_MATEO_ALLOW_PLAIN_HTTP` | Development only. Default `false`. |
//! | `SAN_MATEO_BACKGROUND` | Run the refresh sweep, the sync scheduler and the session purge. Default `true`. |
//! | `SAN_MATEO_TICK_SECS` | Seconds between background ticks. Default `30`. |
//! | `SAN_MATEO_CONFIG` | A TOML file with a `[san_mateo]` table: integrations, `bind` and `catalog`. See below. |
//! | `SAN_MATEO_AUTHZEN_URL` | The AuthZEN Access Evaluation endpoint of a policy engine that can refuse a grant call, for example `https://pdp.example.com/access/v1/evaluation`. See ADR 0049. |
//! | `SAN_MATEO_AUTHZEN_TOKEN` | The bearer token for that endpoint. |
//! | `SAN_MATEO_AUTHZEN_TIMEOUT_MS` | The time limit of one decision. Default `2000`. A slower decision refuses the call. |
//! | `SAN_MATEO_TLS_KEY_EXCHANGE` | Outbound TLS key exchange: `prefer-post-quantum` (default), `post-quantum-only` or `cnsa2`. See ADR 0009. |
//!
//! ## The config file
//!
//! `SAN_MATEO_CONFIG` names a file in the format of
//! [`san_mateo::settings`]. At each start, the server adds the integrations
//! of the file and updates the existing ones. It never deletes one. A
//! `client_secret_env` key names a variable, and the server reads it at
//! start. `SAN_MATEO_BIND` wins over `bind`. A relative `catalog` path starts
//! at the directory of the file. The `catalog` adds to
//! `SAN_MATEO_PROVIDERS_FILE`. A server is not a client of another server,
//! so the file cannot have `remote`. A `[san_mateo.txn_token]` table
//! signs a transaction token on the grant calls to its integrations (ADR
//! 0045). Its `key_env` names the variable that holds the PEM key.
//!
//! `san-mateo plan` reads the same variables and writes the plan of the
//! file to stdout: what the next start would do to each integration, and
//! the connections that lack a scope of the file. It runs no migration and
//! writes nothing. When the SQLite file or the tables do not exist, a
//! warning says so and the plan is for an empty store. The exit code is 0 when apply can run, 3 when apply
//! would fail. See [`plan`] and ADR 0030.
//!
//! ## Key rotation
//!
//! `san-mateo keys` reads the same variables and writes each encryption key
//! with the number of stored values that need it. It writes nothing to the
//! database. `san-mateo reseal` seals each value of an old key again with
//! the active key. The exit code of both is 0 when the active key seals
//! each stored value, 3 when it does not. See [`keys`], [`reseal`] and
//! ADR 0052.
//!
//! `san-mateo catalog-diff <file>...` reads the same variables and writes
//! what a new catalog changes for the integrations in use: the built-in
//! catalog of this build with each file added in order, against the
//! catalog of the current settings. It shows each host that gets a secret,
//! the tokens or the end user under the new catalog and not under the
//! current one. It runs no migration and writes nothing. The exit code is
//! 0 when the new catalog can go live, 3 when a provider in use is gone,
//! changes its auth mode or gets a new host. See [`catalog_diff`] and ADR
//! 0050.
//!
//! ```toml
//! [san_mateo]
//! environment = "dev"
//! catalog = "providers.yaml"
//!
//! [[san_mateo.integration]]
//! key = "github"
//! provider = "github"
//! client_id = "Iv1.0123456789abcdef"
//! client_secret_env = "GITHUB_CLIENT_SECRET"
//! scopes = ["repo"]
//! ```
//! | `RUST_LOG` | Log level. Default `info`. |
//!
//! `<ENV>` is the environment id in upper case, with `-` as `_`.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use san_mateo::call_policy::{AuthzenConfig, DEFAULT_POLICY_TIMEOUT};
use san_mateo::{
    BackgroundSettings, Catalog, CatalogDiff, EnvironmentConfig, Error, IntegrationsPlan,
    KeyExchange, KeyReport, KeyRing, MemoryStore, ProxySettings, ResealReport, Result, SanMateo,
    Secret, Settings, Store, WebhookSettings,
};
use san_mateo_postgres::PgStore;

/// The largest request body: 25 MiB.
pub const MAX_BODY_BYTES: usize = 25 * 1024 * 1024;

/// The longest wait at shutdown for webhooks, refreshes, syncs and grant
/// calls.
pub const SHUTDOWN_DRAIN: Duration = Duration::from_secs(30);

/// A key id and its base64 value.
pub type NamedKey = (String, Secret);

/// Server settings from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// The service settings.
    pub service: san_mateo::Config,
    /// The listen address.
    pub bind: SocketAddr,
    /// The database URL, if any. It can contain a password. See
    /// [`parse_store_url`].
    pub database_url: Option<Secret>,
    /// The active key: (id, base64).
    pub encryption_key: NamedKey,
    /// Old keys: (id, base64).
    pub old_keys: Vec<NamedKey>,
    /// The key id for lookup hashes.
    pub lookup_key_id: Option<String>,
    /// An extra catalog file: TOML for a `.toml` name, else Nango YAML.
    pub providers_file: Option<String>,
    /// Run the background loops.
    pub background: bool,
    /// Seconds between background ticks.
    pub tick_secs: u64,
    /// The key exchange of outbound TLS.
    pub tls_key_exchange: KeyExchange,
    /// The AuthZEN policy engine that can refuse a grant call (ADR 0049).
    pub authzen: Option<AuthzenConfig>,
    /// The time limit of one decision of `authzen`.
    pub authzen_timeout: Duration,
    /// The `[san_mateo]` table of `SAN_MATEO_CONFIG`. Its `catalog` path
    /// is absolute or starts at the working directory.
    pub settings: Option<Settings>,
    /// The values of the `client_secret_env` variables of `settings`.
    pub integration_secrets: BTreeMap<String, Secret>,
}

/// Reads and checks variables. Errors name the variable, never the value.
struct Vars<F>(F);

impl<F: Fn(&str) -> Option<String>> Vars<F> {
    fn get(&self, name: &str) -> Option<String> {
        (self.0)(name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }

    /// The AuthZEN hook and its time limit (ADR 0049).
    fn authzen(&self) -> Result<(Option<AuthzenConfig>, Duration)> {
        let authzen = match self.get("SAN_MATEO_AUTHZEN_URL") {
            Some(url) => {
                let mut c = AuthzenConfig::new(url);
                c.token = self.get("SAN_MATEO_AUTHZEN_TOKEN").map(Secret::new);
                c.validate()
                    .map_err(|_| bad("SAN_MATEO_AUTHZEN_URL", "must be an http(s) URL"))?;
                Some(c)
            }
            None if self.get("SAN_MATEO_AUTHZEN_TOKEN").is_some() => {
                return Err(bad(
                    "SAN_MATEO_AUTHZEN_TOKEN",
                    "needs SAN_MATEO_AUTHZEN_URL",
                ));
            }
            None => None,
        };
        let name = "SAN_MATEO_AUTHZEN_TIMEOUT_MS";
        let timeout = self.get(name).map_or(Ok(DEFAULT_POLICY_TIMEOUT), |t| {
            t.parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .map(Duration::from_millis)
                .ok_or_else(|| bad(name, "must be a positive whole number"))
        })?;
        Ok((authzen, timeout))
    }

    fn required(&self, name: &str) -> Result<String> {
        self.get(name).ok_or_else(|| bad(name, "is required"))
    }

    fn flag(&self, name: &str, default: bool) -> Result<bool> {
        match self.get(name).as_deref() {
            None => Ok(default),
            Some("1" | "true" | "yes" | "on") => Ok(true),
            Some("0" | "false" | "no" | "off") => Ok(false),
            Some(_) => Err(bad(name, "must be true or false")),
        }
    }

    fn list(&self, name: &str) -> Option<Vec<String>> {
        self.get(name).map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
    }

    fn keys(&self) -> Result<(NamedKey, Vec<NamedKey>)> {
        let name = "SAN_MATEO_ENCRYPTION_KEY";
        let key = self.required(name)?;
        let id = self
            .get("SAN_MATEO_ENCRYPTION_KEY_ID")
            .unwrap_or_else(|| "k1".to_owned());
        KeyRing::from_base64(&id, &key)
            .map_err(|_| bad(name, "must be a base64 32-byte key with a valid id"))?;
        let name = "SAN_MATEO_OLD_ENCRYPTION_KEYS";
        let mut old = Vec::new();
        for item in self.list(name).unwrap_or_default() {
            let (old_id, k) = item
                .split_once(':')
                .ok_or_else(|| bad(name, "each item must be id:base64"))?;
            KeyRing::from_base64(old_id, k)
                .map_err(|_| bad(name, "each key must be a base64 32-byte key"))?;
            old.push((old_id.to_owned(), Secret::new(k)));
        }
        Ok(((id, Secret::new(key)), old))
    }

    /// Reads the file of `SAN_MATEO_CONFIG`, if any.
    fn settings(&self) -> Result<Option<Settings>> {
        const VAR: &str = "SAN_MATEO_CONFIG";
        let Some(path) = self.get(VAR).map(PathBuf::from) else {
            return Ok(None);
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|e| bad(VAR, &format!("cannot read the file: {}", e.kind())))?;
        let mut settings =
            Settings::from_document_str(&text).map_err(|e| bad(VAR, &e.to_string()))?;
        if settings.remote.is_some() {
            return Err(bad(
                VAR,
                "san_mateo.remote is for a client of a server, not for the server",
            ));
        }
        if let Some(catalog) = settings.catalog.take() {
            let base = path.parent().unwrap_or_else(|| std::path::Path::new(""));
            settings.catalog = Some(base.join(catalog));
        }
        Ok(Some(settings))
    }

    fn environments(&self) -> Result<Vec<EnvironmentConfig>> {
        let ids = self
            .list("SAN_MATEO_ENVIRONMENTS")
            .unwrap_or_else(|| vec!["dev".to_owned()]);
        if ids.is_empty() {
            return Err(bad("SAN_MATEO_ENVIRONMENTS", "has no environment id"));
        }
        ids.into_iter()
            .map(|id| {
                let p = format!("SAN_MATEO_{}_", id.to_ascii_uppercase().replace('-', "_"));
                let mut env = EnvironmentConfig::new(id, self.required(&format!("{p}SECRET_KEY"))?);
                env.callback_url = self.get(&format!("{p}CALLBACK_URL"));
                env.grant_connect_url = self.get(&format!("{p}GRANT_CONNECT_URL"));
                env.grant_approval_url = self.get(&format!("{p}GRANT_APPROVAL_URL"));
                env.oauth_login_url = self.get(&format!("{p}OAUTH_LOGIN_URL"));
                env.webhooks = WebhookSettings {
                    primary_url: self.get(&format!("{p}WEBHOOK_URL")),
                    secondary_url: self.get(&format!("{p}WEBHOOK_URL_SECONDARY")),
                    signing_secret: self.get(&format!("{p}WEBHOOK_SECRET")).map(Secret::new),
                    ..WebhookSettings::default()
                };
                Ok(env)
            })
            .collect()
    }
}

fn bad(name: &str, why: &str) -> Error {
    Error::Invalid(format!("{name}: {why}"))
}

impl ServerConfig {
    /// Reads the settings with `get`, for example `|k| std::env::var(k).ok()`.
    ///
    /// # Errors
    ///
    /// [`san_mateo::Error::Invalid`] that names the variable that is missing
    /// or wrong. The error never contains the value.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let v = Vars(get);
        let (encryption_key, old_keys) = v.keys()?;
        let settings = v.settings()?;
        let bind = match v.get("SAN_MATEO_BIND") {
            Some(b) => b
                .parse()
                .map_err(|_| bad("SAN_MATEO_BIND", "must be an address such as 0.0.0.0:3003"))?,
            None => settings
                .as_ref()
                .and_then(|s| s.bind)
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 3003))),
        };
        let mut integration_secrets = BTreeMap::new();
        for var in settings
            .iter()
            .flat_map(|s| &s.integrations)
            .filter_map(|i| i.client_secret_env.as_deref())
        {
            integration_secrets.insert(var.to_owned(), Secret::new(v.required(var)?));
        }
        let tick_secs = v.get("SAN_MATEO_TICK_SECS").map_or(Ok(30), |t| {
            t.parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| bad("SAN_MATEO_TICK_SECS", "must be a positive whole number"))
        })?;
        let (authzen, authzen_timeout) = v.authzen()?;
        let service = san_mateo::Config {
            server_url: v
                .get("SAN_MATEO_SERVER_URL")
                .unwrap_or_else(|| "http://localhost:3003".to_owned()),
            connect_url: v.get("SAN_MATEO_CONNECT_URL"),
            environments: v.environments()?,
            proxy: ProxySettings {
                allowed_hosts: v.list("SAN_MATEO_ALLOWED_HOSTS").unwrap_or_default(),
                allow_private_hosts: v.flag("SAN_MATEO_ALLOW_PRIVATE_HOSTS", false)?,
                allow_plain_http: v.flag("SAN_MATEO_ALLOW_PLAIN_HTTP", false)?,
                ..ProxySettings::default()
            },
            ..san_mateo::Config::default()
        };
        let config = Self {
            service,
            bind,
            database_url: v.get("SAN_MATEO_DATABASE_URL").map(Secret::new),
            encryption_key,
            old_keys,
            lookup_key_id: v.get("SAN_MATEO_LOOKUP_KEY_ID"),
            providers_file: v.get("SAN_MATEO_PROVIDERS_FILE"),
            background: v.flag("SAN_MATEO_BACKGROUND", true)?,
            tick_secs,
            tls_key_exchange: v
                .get("SAN_MATEO_TLS_KEY_EXCHANGE")
                .map(|t| t.parse::<KeyExchange>())
                .transpose()
                .map_err(|_| {
                    bad(
                        "SAN_MATEO_TLS_KEY_EXCHANGE",
                        "must be prefer-post-quantum, post-quantum-only or cnsa2",
                    )
                })?
                .unwrap_or_default(),
            authzen,
            authzen_timeout,
            settings,
            integration_secrets,
        };
        let mut config = config;
        config.check_keys()?;
        config.apply_file(&v)?;
        Ok(config)
    }

    /// Gives the environment of the config file its trusted issuers, its
    /// transaction tokens and its SSF parts. Each key comes from the
    /// variable that the file names.
    fn apply_file<F: Fn(&str) -> Option<String>>(&mut self, v: &Vars<F>) -> Result<()> {
        let Some(s) = &self.settings else {
            return Ok(());
        };
        let issuers = s
            .trusted_issuers()
            .map_err(|e| bad("SAN_MATEO_CONFIG", &e.to_string()))?;
        let workloads = s
            .trusted_workloads()
            .map_err(|e| bad("SAN_MATEO_CONFIG", &e.to_string()))?;
        // An `authorization_env` error names the variable, never its
        // value.
        let transmitters = s
            .signal_issuers(|k| v.get(k))
            .map_err(|e| bad("SAN_MATEO_CONFIG", &e.to_string()))?;
        let signal_out = s
            .signal_transmitter
            .as_ref()
            .map(|t| t.to_transmitter(|k| v.get(k)))
            .transpose()
            .map_err(|e| bad("SAN_MATEO_CONFIG", &e.to_string()))?;
        let Some(env) = self
            .service
            .environments
            .iter_mut()
            .find(|e| e.id == s.environment())
        else {
            return Err(bad(
                "SAN_MATEO_CONFIG",
                "san_mateo.environment must be in SAN_MATEO_ENVIRONMENTS",
            ));
        };
        // The ID-JAG issuers of the file go to its environment (ADR 0021).
        env.trusted_issuers = issuers;
        // The workload issuers of the file go there too (ADR 0048).
        env.trusted_workloads = workloads;
        // So do its transaction tokens (ADR 0045). The key comes from
        // the variable that `key_env` names.
        env.txn_tokens = s
            .txn_token
            .as_ref()
            .map(|t| t.to_config(|name| v.get(name)))
            .transpose()
            .map_err(|e| bad("SAN_MATEO_CONFIG", &e.to_string()))?;
        // The SSF transmitters of the file go there too (ADR 0044).
        env.signal_issuers = transmitters;
        env.signal_transmitter = signal_out;
        Ok(())
    }

    /// Checks that key ids are unique and that the lookup key id names a key.
    fn check_keys(&self) -> Result<()> {
        let mut ids: Vec<&str> = self.old_keys.iter().map(|(id, _)| id.as_str()).collect();
        ids.push(&self.encryption_key.0);
        ids.sort_unstable();
        if ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(bad(
                "SAN_MATEO_OLD_ENCRYPTION_KEYS",
                "key ids must be unique",
            ));
        }
        // With old keys, the lookup key must stay on the first key. A
        // default follows the new active key and breaks live sessions.
        match &self.lookup_key_id {
            None if !self.old_keys.is_empty() => Err(bad(
                "SAN_MATEO_LOOKUP_KEY_ID",
                "is required with old keys: use the id of the first key",
            )),
            Some(id) if !ids.contains(&id.as_str()) => {
                Err(bad("SAN_MATEO_LOOKUP_KEY_ID", "must name a configured key"))
            }
            _ => Ok(()),
        }
    }

    /// Builds the key ring.
    fn key_ring(&self) -> Result<KeyRing> {
        let (id, key) = &self.encryption_key;
        let mut keys = KeyRing::from_base64(id, key.expose())?;
        for (id, k) in &self.old_keys {
            keys = keys.with_base64_key(id, k.expose())?;
        }
        match &self.lookup_key_id {
            Some(id) => keys.lookup_with(id),
            None => Ok(keys),
        }
    }
}

/// The store that a database URL selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreUrl {
    /// `postgres://...` or `postgresql://...`: the full URL.
    Postgres(String),
    /// `sqlite://<path>`: a file. `sqlite::memory:`: `None`, a database in
    /// memory.
    Sqlite(Option<PathBuf>),
}

/// Reads `SAN_MATEO_DATABASE_URL`.
///
/// `sqlite://` comes before the path, so `sqlite:///var/lib/sm.db` is an
/// absolute path and `sqlite://sm.db` is relative to the work directory.
///
/// # Errors
///
/// [`Error::Invalid`] for another scheme or an empty path. The message does
/// not show the URL, because a URL can hold a password.
pub fn parse_store_url(url: &str) -> Result<StoreUrl> {
    const VAR: &str = "SAN_MATEO_DATABASE_URL";
    if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        return Ok(StoreUrl::Postgres(url.to_owned()));
    }
    if url == "sqlite::memory:" {
        return Ok(StoreUrl::Sqlite(None));
    }
    match url.strip_prefix("sqlite://") {
        Some("") => Err(bad(VAR, "the sqlite:// URL has no path")),
        Some(path) => Ok(StoreUrl::Sqlite(Some(PathBuf::from(path)))),
        None => Err(bad(
            VAR,
            "use postgres://, postgresql://, sqlite://<path> or sqlite::memory:",
        )),
    }
}

/// Builds the service from the settings. It runs the migrations when a
/// database is set.
///
/// # Errors
///
/// Fails when the key, the catalog file, the database or an integration of
/// `SAN_MATEO_CONFIG` is not valid. Fails
/// for a SQLite URL when the build has no `sqlite` feature.
pub async fn build(config: &ServerConfig) -> Result<SanMateo> {
    let san = open(config, true).await?;
    if let Some(settings) = &config.settings {
        let applied = san
            .apply_integrations(settings.environment(), &settings.integrations, |var| {
                integration_secret(config, var)
            })
            .await?;
        tracing::info!(
            count = applied.len(),
            "integrations from SAN_MATEO_CONFIG applied"
        );
    }
    Ok(san)
}

/// Returns what [`build`] would do to the integrations of
/// `SAN_MATEO_CONFIG`, and the connections that lack a scope of the file.
/// It runs no migration and writes nothing. `None` when no file is set.
///
/// When the SQLite file or the tables do not exist, the plan is for an
/// empty store, because [`build`] makes them.
///
/// # Errors
///
/// The errors of [`build`] other than those of apply, and the errors of
/// [`SanMateo::plan_integrations`].
pub async fn plan(config: &ServerConfig) -> Result<Option<IntegrationsPlan>> {
    let Some(settings) = &config.settings else {
        return Ok(None);
    };
    let san = open(config, false).await?;
    san.plan_integrations(settings.environment(), &settings.integrations, |var| {
        integration_secret(config, var)
    })
    .await
    .map(Some)
}

/// Returns what the catalog of `files` changes for the integrations in
/// use.
///
/// The integrations in use are the stored integrations of each
/// environment, and the integrations of `SAN_MATEO_CONFIG`. The new catalog is the built-in catalog with each
/// file added in order. It runs no migration and writes nothing.
///
/// # Errors
///
/// The errors of [`build`] other than those of apply, a file that does not
/// parse, and the errors of [`SanMateo::catalog_diff`].
pub async fn catalog_diff(
    config: &ServerConfig,
    files: &[impl AsRef<std::path::Path> + Sync],
) -> Result<CatalogDiff> {
    let mut next = Catalog::builtin()?;
    for file in files {
        next = next.merge(Catalog::from_file(file)?);
    }
    let san = open(config, false).await?;
    san.catalog_diff(&next, config.settings.as_ref()).await
}

fn integration_secret(config: &ServerConfig, var: &str) -> Option<String> {
    config
        .integration_secrets
        .get(var)
        .map(|s| s.expose().to_owned())
}

/// The error for a SQLite URL in a build with no SQLite store.
#[cfg(not(feature = "sqlite"))]
fn no_sqlite() -> Error {
    bad(
        "SAN_MATEO_DATABASE_URL",
        "this build has no SQLite store: build san-mateo-server with the sqlite feature",
    )
}

/// Opens the store of `url` and applies the database migrations.
async fn open_store(url: Option<StoreUrl>) -> Result<Arc<dyn Store>> {
    match url {
        Some(StoreUrl::Postgres(url)) => {
            let pg = PgStore::connect(&url, 16)?;
            let applied = pg.migrate().await?;
            tracing::info!(count = applied.len(), "database migrations applied");
            Ok(Arc::new(pg))
        }
        #[cfg(feature = "sqlite")]
        Some(StoreUrl::Sqlite(path)) => {
            let sqlite = if let Some(path) = &path {
                san_mateo_sqlite::SqliteStore::open(path)?
            } else {
                tracing::warn!("sqlite::memory: data stays in memory and is lost at exit");
                san_mateo_sqlite::SqliteStore::open_in_memory()?
            };
            let applied = sqlite.migrate().await?;
            tracing::info!(count = applied.len(), "database migrations applied");
            Ok(Arc::new(sqlite))
        }
        #[cfg(not(feature = "sqlite"))]
        Some(StoreUrl::Sqlite(_)) => Err(no_sqlite()),
        None => {
            tracing::warn!("no SAN_MATEO_DATABASE_URL: data stays in memory and is lost at exit");
            Ok(Arc::new(MemoryStore::new()))
        }
    }
}

/// Opens the store of `url` for [`plan`]. It writes nothing.
///
/// The next start makes a missing SQLite file and the missing tables. So
/// the plan of a database with no San Mateo tables is the plan of an empty
/// store. A warning names the missing file, because the cause can also be
/// a wrong path.
async fn open_plan_store(url: Option<StoreUrl>) -> Result<Arc<dyn Store>> {
    match url {
        Some(StoreUrl::Postgres(url)) => {
            let pg = PgStore::connect(&url, 16)?;
            if pg.is_migrated().await? {
                return Ok(Arc::new(pg));
            }
            tracing::warn!(
                "the Postgres database has no San Mateo tables: the plan is for an empty store"
            );
        }
        #[cfg(feature = "sqlite")]
        Some(StoreUrl::Sqlite(Some(path))) => {
            // A start cannot make the file when its directory is missing.
            // Then the open below gives the error.
            let start_makes_it = !path.exists()
                && path
                    .parent()
                    .is_some_and(|dir| dir.as_os_str().is_empty() || dir.is_dir());
            if start_makes_it {
                tracing::warn!(
                    path = %path.display(),
                    "the SQLite file does not exist: the plan is for an empty store"
                );
            } else {
                let sqlite = san_mateo_sqlite::SqliteStore::open_read_only(&path)?;
                if sqlite.is_migrated().await? {
                    return Ok(Arc::new(sqlite));
                }
                tracing::warn!(
                    path = %path.display(),
                    "the SQLite file has no San Mateo tables: the plan is for an empty store"
                );
            }
        }
        #[cfg(not(feature = "sqlite"))]
        Some(StoreUrl::Sqlite(_)) => return Err(no_sqlite()),
        // Each start with a store in memory is empty.
        #[cfg(feature = "sqlite")]
        Some(StoreUrl::Sqlite(None)) => {}
        None => {}
    }
    Ok(Arc::new(MemoryStore::new()))
}

/// Opens the service: the catalog, the store and the key ring. With
/// `migrate`, it applies the database migrations. Without it, it writes
/// nothing.
async fn open(config: &ServerConfig, migrate: bool) -> Result<SanMateo> {
    let url = store_url(config)?;
    let store = if migrate {
        open_store(url).await?
    } else {
        open_plan_store(url).await?
    };
    service(config, store)
}

/// Reads the database URL of `config`.
fn store_url(config: &ServerConfig) -> Result<Option<StoreUrl>> {
    config
        .database_url
        .as_ref()
        .map(|u| parse_store_url(u.expose()))
        .transpose()
}

/// Builds the service of `config` on `store`: the catalog and the key ring.
fn service(config: &ServerConfig, store: Arc<dyn Store>) -> Result<SanMateo> {
    let mut catalog = Catalog::builtin()?;
    if let Some(path) = &config.providers_file {
        catalog = catalog.merge(Catalog::from_file(path)?);
    }
    if let Some(path) = config.settings.as_ref().and_then(|s| s.catalog.as_ref()) {
        catalog = catalog.merge(Catalog::from_file(path)?);
    }
    tracing::info!(key_exchange = %config.tls_key_exchange, "outbound TLS key exchange");
    let mut builder = SanMateo::builder()
        .config(config.service.clone())
        .catalog(catalog)
        .store(store)
        .key_ring(config.key_ring()?)
        .tls_key_exchange(config.tls_key_exchange)
        .call_policy_timeout(config.authzen_timeout);
    if let Some(authzen) = &config.authzen {
        tracing::info!("grant calls ask an AuthZEN policy engine");
        builder = builder.authzen(authzen.clone());
    }
    let san = builder.build()?;
    Ok(san)
}

/// Returns the HTTP app: the API with a body limit, and the API error
/// shape for a path that no route has.
pub fn app(san: SanMateo) -> axum::Router {
    san_mateo::api::router(san)
        .fallback(san_mateo::api::unknown_route)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
}

/// Serves `app` on `listener` until `shutdown` ends.
///
/// # Errors
///
/// [`san_mateo::Error::Internal`] when the server fails.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| Error::Internal(format!("server: {e}")))
}

/// Builds the service, starts the background loops, and serves until
/// `shutdown` ends. Then it stops the loops and waits for webhooks,
/// refreshes, syncs and grant calls, for [`SHUTDOWN_DRAIN`] at most.
///
/// # Errors
///
/// The errors of [`build`] and [`serve`], and a bind failure.
pub async fn run(
    config: ServerConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let san = build(&config).await?;
    let background = config.background.then(|| {
        san.start_background(BackgroundSettings {
            tick: Duration::from_secs(config.tick_secs),
            ..BackgroundSettings::default()
        })
    });
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|e| Error::Internal(format!("bind {}: {e}", config.bind)))?;
    tracing::info!(addr = %listener.local_addr().map_or_else(|_| config.bind.to_string(), |a| a.to_string()), "san-mateo listens");
    let served = serve(listener, app(san.clone()), shutdown).await;
    if let Some(bg) = background {
        bg.stop().await;
    }
    if !san.flush_within(SHUTDOWN_DRAIN).await {
        tracing::warn!("webhooks, refreshes, syncs or grant calls still ran at the drain time");
    }
    tracing::info!("san-mateo stopped");
    served
}

/// Runs the binary: reads the settings with `get`, then runs until
/// `shutdown` ends. Returns the exit code: 0 after a clean stop, 1 when the
/// server fails, 2 when the settings are wrong.
pub async fn main_exit_code(
    get: impl Fn(&str) -> Option<String>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> u8 {
    let config = match ServerConfig::from_env(get) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("san-mateo: {e}");
            return 2;
        }
    };
    match run(config, shutdown).await {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(code = e.code(), error = %e, "the server stopped with an error");
            1
        }
    }
}

/// Runs `san-mateo plan`.
///
/// Reads the settings with `get`, then writes the plan of
/// `SAN_MATEO_CONFIG` to `out`. Returns the exit code: 0 when apply
/// can run, 3 when apply would fail (a provider conflict, an unknown
/// provider), 1 when the plan fails, 2 when the settings are wrong or no
/// file is set.
pub async fn plan_exit_code(
    get: impl Fn(&str) -> Option<String>,
    out: &mut impl std::io::Write,
) -> u8 {
    let config = match ServerConfig::from_env(get) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("san-mateo: {e}");
            return 2;
        }
    };
    match plan(&config).await {
        Ok(Some(p)) => {
            if writeln!(out, "{p}").is_err() {
                return 1;
            }
            if p.can_apply() { 0 } else { 3 }
        }
        Ok(None) => {
            eprintln!("san-mateo: set SAN_MATEO_CONFIG to plan its integrations");
            2
        }
        Err(e) => {
            eprintln!("san-mateo: the plan failed: {e}");
            1
        }
    }
}

/// Opens the database of `config` for a key command. It runs no migration
/// and makes no database file. [`KeyCommand::Keys`] opens a SQLite file
/// read-only.
///
/// A database that is not there or has no San Mateo tables is an error. An
/// empty store in its place would give the false answer that no value needs
/// an old key.
#[cfg_attr(not(feature = "sqlite"), allow(unused_variables))]
async fn open_for_keys(config: &ServerConfig, command: KeyCommand) -> Result<SanMateo> {
    const VAR: &str = "SAN_MATEO_DATABASE_URL";
    let (store, migrated): (Arc<dyn Store>, bool) = match store_url(config)? {
        None | Some(StoreUrl::Sqlite(None)) => {
            return Err(bad(VAR, "a key command needs a stored database"));
        }
        Some(StoreUrl::Postgres(url)) => {
            let pg = PgStore::connect(&url, 16)?;
            let migrated = pg.is_migrated().await?;
            (Arc::new(pg), migrated)
        }
        Some(StoreUrl::Sqlite(Some(path))) if !path.exists() => {
            return Err(bad(VAR, "the SQLite file does not exist"));
        }
        #[cfg(feature = "sqlite")]
        Some(StoreUrl::Sqlite(Some(path))) => {
            let sqlite = match command {
                KeyCommand::Keys => san_mateo_sqlite::SqliteStore::open_read_only(&path)?,
                KeyCommand::Reseal => san_mateo_sqlite::SqliteStore::open(&path)?,
            };
            let migrated = sqlite.is_migrated().await?;
            (Arc::new(sqlite), migrated)
        }
        #[cfg(not(feature = "sqlite"))]
        Some(StoreUrl::Sqlite(_)) => return Err(no_sqlite()),
    };
    if !migrated {
        return Err(bad(VAR, "the database has no San Mateo tables"));
    }
    service(config, store)
}

/// Returns the encryption keys and the number of stored values of each
/// key. See [`SanMateo::encryption_keys`].
///
/// # Errors
///
/// [`Error::Invalid`] when the settings name no database that exists. The
/// errors of [`build`] other than those of apply, and store errors.
pub async fn keys(config: &ServerConfig) -> Result<KeyReport> {
    open_for_keys(config, KeyCommand::Keys)
        .await?
        .encryption_keys()
        .await
}

/// Seals each stored value of an old key again, with the active key. See
/// [`SanMateo::reseal`].
///
/// # Errors
///
/// The errors of [`keys`].
pub async fn reseal(config: &ServerConfig) -> Result<ResealReport> {
    open_for_keys(config, KeyCommand::Reseal)
        .await?
        .reseal()
        .await
}

/// A command on the encryption keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCommand {
    /// `san-mateo keys`: [`keys`].
    Keys,
    /// `san-mateo reseal`: [`reseal`].
    Reseal,
}

/// Runs `san-mateo keys` or `san-mateo reseal`.
///
/// Reads the settings with `get`, then writes the report to `out`. Returns
/// the exit code: 0 when the active key seals each stored value, 3 when it
/// does not, 1 when the command fails, 2 when the settings are wrong.
pub async fn key_command_exit_code(
    command: KeyCommand,
    get: impl Fn(&str) -> Option<String>,
    out: &mut impl std::io::Write,
) -> u8 {
    let config = match ServerConfig::from_env(get) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("san-mateo: {e}");
            return 2;
        }
    };
    let report = match command {
        KeyCommand::Keys => keys(&config).await.map(|r| (r.to_string(), r.all_active())),
        KeyCommand::Reseal => reseal(&config)
            .await
            .map(|r| (r.to_string(), r.keys.all_active())),
    };
    match report {
        Ok((text, all_active)) => {
            if writeln!(out, "{text}").is_err() {
                return 1;
            }
            if all_active { 0 } else { 3 }
        }
        Err(e @ Error::Invalid(_)) => {
            eprintln!("san-mateo: {e}");
            2
        }
        Err(e) => {
            eprintln!("san-mateo: the key command failed: {e}");
            1
        }
    }
}

/// Runs `san-mateo catalog-diff <file>...`.
///
/// Reads the settings with `get`, then writes what the catalog of `files`
/// changes to `out`. Returns the exit code: 0 when the new catalog can go
/// live, 3 when it blocks (a provider in use is gone, changes its auth
/// mode, or sends a secret, the tokens or the end user to a new host), 1
/// when the diff fails, 2 when the settings are wrong or no file is given.
pub async fn catalog_diff_exit_code(
    get: impl Fn(&str) -> Option<String>,
    files: &[String],
    out: &mut impl std::io::Write,
) -> u8 {
    let config = match ServerConfig::from_env(get) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("san-mateo: {e}");
            return 2;
        }
    };
    if files.is_empty() {
        eprintln!("san-mateo: usage: san-mateo catalog-diff <catalog file>...");
        return 2;
    }
    match catalog_diff(&config, files).await {
        Ok(diff) => {
            if writeln!(out, "{diff}").is_err() {
                return 1;
            }
            if diff.blocks() { 3 } else { 0 }
        }
        Err(e) => {
            eprintln!("san-mateo: the catalog diff failed: {e}");
            1
        }
    }
}

/// Ends on Ctrl-C or, on Unix, on `SIGTERM`.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}

/// Starts logs on stderr. `RUST_LOG` sets the level (default `info`).
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
