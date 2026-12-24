//! `SanMateo`: an embedded San Mateo for a Python app.
//!
//! The class holds one environment. Its methods give asyncio awaitables.
//! The work runs on the tokio runtime of `pyo3-async-runtimes`, without
//! the GIL.

use std::path::PathBuf;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyDict;
use san_mateo::call_policy::AuthzenConfig;
use san_mateo::service::{ConnectSessionInput, GrantSpec, ImportConnection};
use san_mateo::settings::Applied;
use san_mateo::store::{ConnectionFilter, GrantCallRow};
use san_mateo::{
    Catalog, ConnectionKey, Credentials, EndUser, EnvironmentConfig, Grant, KeyRing, MemoryStore,
    Secret, Store,
};
use san_mateo_sqlite::SqliteStore;
use uuid::Uuid;

use crate::caller::GrantCaller;
use crate::convert::{grant_integrations, integrations_dict, millis, to_json, to_object};
use crate::errors::{invalid, to_py};
use crate::http::{FakeTransport, Response, body_arg, request};
use crate::server::Server;
use crate::settings::{Settings, snapshot_env};

/// The options of a new San Mateo, read while the GIL is held.
struct Options {
    server_url: String,
    environment: String,
    secret_key: String,
    key_id: String,
    key: String,
    sqlite: Option<PathBuf>,
    catalog: Option<PathBuf>,
    catalog_yaml: Option<String>,
    catalog_toml: Option<String>,
    grant_connect_url: Option<String>,
    /// The AuthZEN endpoint and token of a call policy (ADR 0049).
    authzen: Option<AuthzenConfig>,
    transport: Option<Arc<san_mateo::MemoryTransport>>,
}

impl Options {
    /// Builds the service and runs the store migrations.
    async fn build(self) -> san_mateo::Result<san_mateo::SanMateo> {
        let mut catalog = Catalog::builtin()?;
        if let Some(path) = &self.catalog {
            catalog = catalog.merge(Catalog::from_file(path)?);
        }
        if let Some(yaml) = &self.catalog_yaml {
            catalog = catalog.merge(Catalog::from_yaml_str(yaml)?);
        }
        if let Some(toml) = &self.catalog_toml {
            catalog = catalog.merge(Catalog::from_toml_str(toml)?);
        }
        let store: Arc<dyn Store> = match &self.sqlite {
            Some(path) => {
                let sqlite = SqliteStore::open(path)?;
                sqlite.migrate().await?;
                Arc::new(sqlite)
            }
            None => Arc::new(MemoryStore::new()),
        };
        let mut environment =
            EnvironmentConfig::new(self.environment, Secret::new(self.secret_key));
        environment.grant_connect_url = self.grant_connect_url;
        let mut builder = san_mateo::SanMateo::builder()
            .server_url(self.server_url)
            .environment(environment)
            .catalog(catalog)
            .store(store)
            .key_ring(KeyRing::from_base64(&self.key_id, &self.key)?);
        if let Some(fake) = self.transport {
            builder = builder.transport(fake);
        }
        if let Some(authzen) = self.authzen {
            builder = builder.authzen(authzen);
        }
        builder.build()
    }
}

/// The variables that the integrations of `settings` name.
fn secret_names(settings: &san_mateo::Settings) -> Vec<&str> {
    settings
        .integrations
        .iter()
        .filter_map(|i| i.client_secret_env.as_deref())
        .collect()
}

/// The pair that `apply_integrations` gives for one integration.
fn applied_pair(applied: Applied) -> (&'static str, String) {
    match applied {
        Applied::Created(key) => ("created", key),
        Applied::Updated(key) => ("updated", key),
    }
}

/// A San Mateo in this process, with one environment.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct SanMateo {
    pub(crate) inner: san_mateo::SanMateo,
    env: String,
}

impl SanMateo {
    fn key(integration: String, connection_id: String) -> ConnectionKey {
        ConnectionKey::new(integration, connection_id)
    }
}

#[pymethods]
impl SanMateo {
    /// Opens a San Mateo. Returns an awaitable of a `SanMateo`.
    ///
    /// - `server_url`: the public URL of the API and of the OAuth callback.
    /// - `secret_key`: the secret key of the REST API of the environment.
    /// - `key`: 32 random bytes in base64 (`generate_key()`). It seals the
    ///   tokens. `key_id` names it in each sealed value.
    /// - `sqlite`: the database file. `None` keeps the data in memory.
    /// - `catalog`, `catalog_yaml`, `catalog_toml`: providers that join the
    ///   built-in catalog. `catalog` is a file: a `.toml` name reads TOML, and
    ///   each other name reads the Nango YAML format. `catalog_yaml` and
    ///   `catalog_toml` are the text of a catalog in that format.
    /// - `authzen_url`, `authzen_token`: the AuthZEN Access Evaluation
    ///   endpoint of a policy engine that can refuse a grant call, and its
    ///   bearer token (ADR 0049).
    /// - `transport`: a `FakeTransport` for tests.
    ///
    /// # Errors
    ///
    /// The awaitable raises `InvalidInput` for a wrong key or catalog, and
    /// `SanMateoError` when the store fails.
    #[staticmethod]
    #[pyo3(signature = (*, server_url, secret_key, key, key_id = "k1".to_owned(), environment = "dev".to_owned(), sqlite = None, catalog = None, catalog_yaml = None, catalog_toml = None, grant_connect_url = None, authzen_url = None, authzen_token = None, transport = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn open<'py>(
        py: Python<'py>,
        server_url: String,
        secret_key: String,
        key: String,
        key_id: String,
        environment: String,
        sqlite: Option<PathBuf>,
        catalog: Option<PathBuf>,
        catalog_yaml: Option<String>,
        catalog_toml: Option<String>,
        grant_connect_url: Option<String>,
        authzen_url: Option<String>,
        authzen_token: Option<String>,
        transport: Option<&Bound<'py, FakeTransport>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let authzen = match (authzen_url, authzen_token) {
            (Some(url), token) => Some(AuthzenConfig {
                url,
                token: token.map(Secret::new),
            }),
            (None, Some(_)) => return Err(invalid("authzen_token needs authzen_url")),
            (None, None) => None,
        };
        let options = Options {
            server_url,
            environment: environment.clone(),
            secret_key,
            key_id,
            key,
            sqlite,
            catalog,
            catalog_yaml,
            catalog_toml,
            grant_connect_url,
            authzen,
            transport: transport.map(|t| t.get().inner.clone()),
        };
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let inner = options.build().await.map_err(|e| to_py(&e))?;
            Ok(Self {
                inner,
                env: environment,
            })
        })
    }

    /// Opens a San Mateo for `settings` and applies its integrations. It
    /// reads each `client_secret_env` variable from `env`, a mapping, or
    /// from `os.environ`. Returns an awaitable of a `SanMateo`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for remote settings: use `RemoteClient.from_settings`.
    /// The awaitable raises the errors of `open` and `apply_integrations`.
    #[staticmethod]
    #[pyo3(signature = (settings, *, server_url, secret_key, key, key_id = "k1".to_owned(), sqlite = None, grant_connect_url = None, env = None, transport = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn from_settings<'py>(
        py: Python<'py>,
        settings: &Settings,
        server_url: String,
        secret_key: String,
        key: String,
        key_id: String,
        sqlite: Option<PathBuf>,
        grant_connect_url: Option<String>,
        env: Option<&Bound<'py, PyAny>>,
        transport: Option<&Bound<'py, FakeTransport>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let settings = settings.inner.clone();
        if settings.remote.is_some() {
            return Err(invalid(
                "the settings name a remote: use RemoteClient.from_settings",
            ));
        }
        let vars = snapshot_env(py, env, secret_names(&settings))?;
        let environment = settings.environment().to_owned();
        let options = Options {
            server_url,
            environment: environment.clone(),
            secret_key,
            key_id,
            key,
            sqlite,
            catalog: settings.catalog.clone(),
            catalog_yaml: None,
            catalog_toml: None,
            grant_connect_url,
            authzen: None,
            transport: transport.map(|t| t.get().inner.clone()),
        };
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let inner = options.build().await.map_err(|e| to_py(&e))?;
            inner
                .apply_integrations(&environment, &settings.integrations, |v| {
                    vars.get(v).cloned()
                })
                .await
                .map_err(|e| to_py(&e))?;
            Ok(Self {
                inner,
                env: environment,
            })
        })
    }

    /// The environment id.
    #[getter]
    fn environment(&self) -> String {
        self.env.clone()
    }

    /// Creates or updates the integrations of `settings`. It never deletes
    /// one. Returns an awaitable of a list of `(action, key)` pairs, where
    /// the action is `"created"` or `"updated"`.
    ///
    /// # Errors
    ///
    /// The awaitable raises `InvalidInput` that names a variable that is
    /// unset. Then nothing changes.
    #[pyo3(signature = (settings, *, env = None))]
    fn apply_integrations<'py>(
        &self,
        py: Python<'py>,
        settings: &Settings,
        env: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let settings = settings.inner.clone();
        let vars = snapshot_env(py, env, secret_names(&settings))?;
        let san = self.inner.clone();
        let target = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let applied = san
                .apply_integrations(&target, &settings.integrations, |v| vars.get(v).cloned())
                .await
                .map_err(|e| to_py(&e))?;
            Ok(applied.into_iter().map(applied_pair).collect::<Vec<_>>())
        })
    }

    /// Stores a connection with known credentials, in the Nango JSON form,
    /// for example `{"type": "API_KEY", "apiKey": "..."}`. Returns an
    /// awaitable of a dict with no credentials.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for credentials that do not parse. The awaitable
    /// raises `NotFound` for an unknown integration.
    #[pyo3(signature = (integration, credentials, *, connection_id = None, end_user_id = None, metadata = None))]
    fn import_connection<'py>(
        &self,
        py: Python<'py>,
        integration: String,
        credentials: &Bound<'py, PyAny>,
        connection_id: Option<String>,
        end_user_id: Option<String>,
        metadata: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let credentials: Credentials = serde_json::from_value(to_json(credentials)?)
            .map_err(|e| invalid(format!("credentials: {e}")))?;
        let input = ImportConnection {
            connection_id,
            provider_config_key: integration,
            credentials,
            connection_config: serde_json::Map::new(),
            metadata: to_object(metadata)?,
            tags: san_mateo::Tags::default(),
            end_user: end_user_id.map(|id| EndUser {
                id,
                ..EndUser::default()
            }),
            webhook_url_override: None,
        };
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let c = san
                .import_connection(&env, input)
                .await
                .map_err(|e| to_py(&e))?;
            Ok(ConnectionInfo {
                provider_config_key: c.provider_config_key,
                connection_id: c.connection_id,
                provider: c.provider,
                end_user_id: c.end_user.map(|u| u.id),
                created_at: c.created_at,
            })
        })
    }

    /// Lists the connections, with no credentials. Returns an awaitable of
    /// a list of dicts.
    #[pyo3(signature = (*, integration = None, end_user_id = None))]
    fn list_connections<'py>(
        &self,
        py: Python<'py>,
        integration: Option<String>,
        end_user_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let filter = ConnectionFilter {
            provider_config_key: integration,
            end_user_id,
            ..ConnectionFilter::default()
        };
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let rows = san
                .list_connections(&env, &filter)
                .await
                .map_err(|e| to_py(&e))?;
            Ok(rows
                .into_iter()
                .map(|c| ConnectionInfo {
                    provider_config_key: c.provider_config_key,
                    connection_id: c.connection_id,
                    provider: c.provider,
                    end_user_id: c.end_user.map(|u| u.id),
                    created_at: c.created_at,
                })
                .collect::<Vec<_>>())
        })
    }

    /// Deletes a connection. Returns an awaitable of `None`.
    fn delete_connection<'py>(
        &self,
        py: Python<'py>,
        integration: String,
        connection_id: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            san.delete_connection(&env, &Self::key(integration, connection_id))
                .await
                .map_err(|e| to_py(&e))
        })
    }

    /// Makes a connect session for an end user. Returns an awaitable of a
    /// dict with `token`, `connect_link` and `expires_at`. Give the token
    /// and the link to that end user only.
    #[pyo3(signature = (end_user_id, *, allowed_integrations = None, email = None, display_name = None))]
    fn create_connect_session<'py>(
        &self,
        py: Python<'py>,
        end_user_id: String,
        allowed_integrations: Option<Vec<String>>,
        email: Option<String>,
        display_name: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let input = ConnectSessionInput {
            end_user: Some(EndUser {
                id: end_user_id,
                email,
                display_name,
                ..EndUser::default()
            }),
            allowed_integrations: allowed_integrations.unwrap_or_default(),
            ..ConnectSessionInput::default()
        };
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let s = san
                .create_connect_session(&env, input)
                .await
                .map_err(|e| to_py(&e))?;
            Ok(ConnectSessionInfo {
                token: s.token.expose().to_owned(),
                connect_link: s.connect_link,
                expires_at: s.expires_at,
            })
        })
    }

    /// Calls a provider for one connection, as the app. Agents use a
    /// grant and `GrantCaller` instead. Returns an awaitable of a
    /// `Response`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for wrong arguments.
    #[pyo3(signature = (integration, connection_id, method, endpoint, *, headers = None, params = None, body = None, json = None, retries = 0))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn proxy<'py>(
        &self,
        py: Python<'py>,
        integration: String,
        connection_id: String,
        method: &str,
        endpoint: &str,
        headers: Option<&Bound<'py, PyAny>>,
        params: Option<&Bound<'py, PyAny>>,
        body: Option<&Bound<'py, PyAny>>,
        json: Option<&Bound<'py, PyAny>>,
        retries: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let req = request(
            method,
            endpoint,
            headers,
            params,
            body_arg(body)?,
            json,
            retries,
        )?;
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            san.proxy(&env, &Self::key(integration, connection_id), req)
                .await
                .map(Response::from)
                .map_err(|e| to_py(&e))
        })
    }

    /// Makes a root grant for one end user. `integrations` maps each
    /// integration key to `"read"` or `"write"`. `display_name` names the
    /// agent (1 to 255 chars). `expires_in` is seconds or a `timedelta`.
    /// `require_purpose` refuses each call with no goal or no intent.
    /// `require_dpop` takes only DPoP requests, and `dpop_jkt` binds the
    /// grant to the key with that RFC 7638 thumbprint (ADR 0046).
    /// Returns an awaitable of a `GrantCreated`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for wrong arguments.
    #[pyo3(signature = (end_user_id, integrations, *, expires_in, display_name, max_uses = None, require_purpose = false, require_dpop = false, dpop_jkt = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn create_grant<'py>(
        &self,
        py: Python<'py>,
        end_user_id: String,
        integrations: &Bound<'py, PyAny>,
        expires_in: &Bound<'py, PyAny>,
        display_name: String,
        max_uses: Option<u64>,
        require_purpose: bool,
        require_dpop: bool,
        dpop_jkt: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let spec = GrantSpec {
            display_name,
            end_user_id,
            integrations: grant_integrations(integrations)?,
            expires_in_ms: millis(expires_in)?,
            max_uses,
            require_purpose,
            approval: san_mateo::store::ApprovalMode::None,
            require_dpop,
            dpop_jkt,
        };
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let made = san.create_grant(&env, spec).await.map_err(|e| to_py(&e))?;
            Ok(GrantCreated {
                grant: made.grant,
                token: made.token,
            })
        })
    }

    /// Lists the grants. Returns an awaitable of a list of `Grant`.
    fn list_grants<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let grants = san.list_grants(&env).await.map_err(|e| to_py(&e))?;
            Ok(grants
                .into_iter()
                .map(|inner| PyGrant { inner })
                .collect::<Vec<_>>())
        })
    }

    /// Reads one grant. Returns an awaitable of a `Grant`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for an id that is not a UUID.
    fn get_grant<'py>(&self, py: Python<'py>, grant_id: &str) -> PyResult<Bound<'py, PyAny>> {
        let id = parse_id(grant_id)?;
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let inner = san.get_grant(&env, id).await.map_err(|e| to_py(&e))?;
            Ok(PyGrant { inner })
        })
    }

    /// Revokes a grant and each grant under it. Returns an awaitable of
    /// `None`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for an id that is not a UUID.
    fn revoke_grant<'py>(&self, py: Python<'py>, grant_id: &str) -> PyResult<Bound<'py, PyAny>> {
        let id = parse_id(grant_id)?;
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            san.revoke_grant(&env, id).await.map_err(|e| to_py(&e))
        })
    }

    /// The newest calls of a grant from the call log, newest first. Each
    /// one is a dict. Returns an awaitable of a list.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for an id that is not a UUID.
    #[pyo3(signature = (grant_id, *, limit = 100))]
    fn grant_calls<'py>(
        &self,
        py: Python<'py>,
        grant_id: &str,
        limit: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let id = parse_id(grant_id)?;
        let san = self.inner.clone();
        let env = self.env.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let rows = san
                .grant_calls(&env, id, limit)
                .await
                .map_err(|e| to_py(&e))?;
            Ok(rows.into_iter().map(CallInfo).collect::<Vec<_>>())
        })
    }

    /// A `GrantCaller` for the grant with `token`.
    fn caller(&self, token: String) -> GrantCaller {
        GrantCaller::of(&self.inner, Secret::new(token))
    }

    /// Serves the REST API, the connect pages and the OAuth callback on
    /// `host:port`. Port 0 takes a free port. Returns an awaitable of a
    /// `Server`.
    #[pyo3(signature = (host = "127.0.0.1".to_owned(), port = 0))]
    fn serve<'py>(&self, py: Python<'py>, host: String, port: u16) -> PyResult<Bound<'py, PyAny>> {
        let san = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            Server::start(san, &host, port).await
        })
    }

    /// Waits for the webhooks and other background work to end. Returns an
    /// awaitable of `None`.
    fn flush<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let san = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            san.flush().await;
            Ok(())
        })
    }

    fn __repr__(&self) -> String {
        format!("<SanMateo environment={:?}>", self.env)
    }
}

/// Parses a grant id.
fn parse_id(id: &str) -> PyResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| invalid("a grant id is a UUID"))
}

/// A connection, with no credentials. Python sees a dict.
struct ConnectionInfo {
    provider_config_key: String,
    connection_id: String,
    provider: String,
    end_user_id: Option<String>,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl<'py> IntoPyObject<'py> for ConnectionInfo {
    type Target = PyDict;
    type Output = Bound<'py, PyDict>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        let d = PyDict::new(py);
        d.set_item("integration", self.provider_config_key)?;
        d.set_item("connection_id", self.connection_id)?;
        d.set_item("provider", self.provider)?;
        d.set_item("end_user_id", self.end_user_id)?;
        d.set_item("created_at", self.created_at)?;
        Ok(d)
    }
}

/// A connect session. Python sees a dict.
struct ConnectSessionInfo {
    token: String,
    connect_link: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

impl<'py> IntoPyObject<'py> for ConnectSessionInfo {
    type Target = PyDict;
    type Output = Bound<'py, PyDict>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        let d = PyDict::new(py);
        d.set_item("token", self.token)?;
        d.set_item("connect_link", self.connect_link)?;
        d.set_item("expires_at", self.expires_at)?;
        Ok(d)
    }
}

/// One entry of the call log. Python sees a dict.
struct CallInfo(GrantCallRow);

impl<'py> IntoPyObject<'py> for CallInfo {
    type Target = PyDict;
    type Output = Bound<'py, PyDict>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        let r = self.0;
        let d = PyDict::new(py);
        d.set_item("id", r.id.to_string())?;
        d.set_item("grant_id", r.grant_id.to_string())?;
        d.set_item("integration", r.integration)?;
        d.set_item("connection_id", r.connection_id)?;
        d.set_item("method", r.method)?;
        d.set_item("path", r.path)?;
        d.set_item("status", r.status)?;
        d.set_item("verdict", r.verdict)?;
        d.set_item("at", r.at)?;
        d.set_item("goal", r.goal)?;
        d.set_item("intent", r.intent)?;
        Ok(d)
    }
}

/// A grant, with no token.
#[pyclass(name = "Grant", module = "san_mateo._native", frozen)]
pub struct PyGrant {
    inner: Grant,
}

#[pymethods]
impl PyGrant {
    /// The id.
    #[getter]
    fn id(&self) -> String {
        self.inner.id.to_string()
    }

    /// The id of the parent grant, or `None` for a root grant.
    #[getter]
    fn parent_id(&self) -> Option<String> {
        self.inner.parent_id.map(|p| p.to_string())
    }

    /// The name to show.
    #[getter]
    fn display_name(&self) -> String {
        self.inner.display_name.clone()
    }

    /// The end user whose connections the grant reaches.
    #[getter]
    fn end_user_id(&self) -> String {
        self.inner.end_user_id.clone()
    }

    /// The integrations: a dict from the key to `"read"` or `"write"`.
    ///
    /// # Errors
    ///
    /// A Python error when the dict cannot be made.
    #[getter]
    fn integrations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        integrations_dict(py, &self.inner.integrations)
    }

    /// The expiry time (UTC).
    #[getter]
    const fn expires_at(&self) -> chrono::DateTime<chrono::Utc> {
        self.inner.expires_at
    }

    /// The most calls, or `None` for no limit.
    #[getter]
    const fn max_uses(&self) -> Option<u64> {
        self.inner.max_uses
    }

    /// `True` when the grant refuses a call with no goal or no intent.
    #[getter]
    const fn require_purpose(&self) -> bool {
        self.inner.require_purpose
    }

    /// `True` when the grant takes only DPoP requests (ADR 0046).
    #[getter]
    const fn require_dpop(&self) -> bool {
        self.inner.require_dpop
    }

    /// The key thumbprint of the holder, or `None`.
    #[getter]
    fn dpop_jkt(&self) -> Option<String> {
        self.inner.dpop_jkt.clone()
    }

    /// The calls so far.
    #[getter]
    const fn uses(&self) -> u64 {
        self.inner.uses
    }

    /// The time of the revoke, or `None`.
    #[getter]
    const fn revoked_at(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.inner.revoked_at
    }

    /// The creation time (UTC).
    #[getter]
    const fn created_at(&self) -> chrono::DateTime<chrono::Utc> {
        self.inner.created_at
    }

    fn __repr__(&self) -> String {
        format!(
            "<Grant id={} end_user_id={:?}>",
            self.inner.id, self.inner.end_user_id
        )
    }
}

/// A new grant and its token. San Mateo keeps only a hash of the token, so
/// this is the only time that it is readable.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct GrantCreated {
    grant: Grant,
    token: Secret,
}

#[pymethods]
impl GrantCreated {
    /// The grant.
    #[getter]
    fn grant(&self) -> PyGrant {
        PyGrant {
            inner: self.grant.clone(),
        }
    }

    /// The grant token (`smg_...`). Do not log it.
    #[getter]
    fn token(&self) -> String {
        self.token.expose().to_owned()
    }

    fn __repr__(&self) -> String {
        format!("<GrantCreated id={}>", self.grant.id)
    }
}
