//! `GrantCaller` and `RemoteClient`: one call surface for an embedded and
//! a hosted San Mateo (ADR 0017).
//!
//! Python has no Rust trait objects, so each class wraps the same
//! `Arc<dyn ProviderCaller>`. The type stub declares a `ProviderCaller`
//! protocol that both classes meet. Agent code takes a `ProviderCaller` and
//! does not change when the app moves from embedded to hosted.

use std::sync::Arc;

use pyo3::prelude::*;
use san_mateo::caller::{GrantCaller as RustGrantCaller, ProviderCaller, RemoteClient as Rust};
use san_mateo::transport::TransportConfig;
use san_mateo::{HttpTransport, NarrowSpec, ReqwestTransport, Secret};

use crate::convert::{grant_integrations, millis};
use crate::errors::{invalid, py_result, to_py};
use crate::http::{FakeTransport, Response, body_arg, request};
use crate::service::SanMateo;
use crate::settings::{Settings, read_env};

/// Builds the narrow spec from the arguments of `narrow`.
fn narrow_spec(
    display_name: String,
    integrations: Option<&Bound<'_, PyAny>>,
    expires_in: Option<&Bound<'_, PyAny>>,
    max_uses: Option<u64>,
    require_purpose: bool,
    (require_dpop, dpop_jkt): (bool, Option<String>),
) -> PyResult<NarrowSpec> {
    Ok(NarrowSpec {
        display_name,
        integrations: integrations.map(grant_integrations).transpose()?,
        expires_in_ms: expires_in.map(millis).transpose()?,
        max_uses,
        require_purpose,
        approval: san_mateo::store::ApprovalMode::None,
        require_dpop,
        dpop_jkt,
    })
}

/// Sets the goal and the intent of a call. The grant call checks them.
fn with_purpose(
    mut request: san_mateo::ProxyRequest,
    goal: Option<String>,
    intent: Option<String>,
) -> san_mateo::ProxyRequest {
    request.purpose = san_mateo::CallPurpose { goal, intent };
    request
}

/// Sends one call in a Python awaitable.
fn call_async(
    py: Python<'_>,
    caller: Arc<dyn ProviderCaller>,
    integration: String,
    request: san_mateo::ProxyRequest,
) -> PyResult<Bound<'_, PyAny>> {
    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        caller
            .call(&integration, request)
            .await
            .map(Response::from)
            .map_err(|e| to_py(&e))
    })
}

/// Calls the providers of one grant on a San Mateo in this process.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct GrantCaller {
    inner: Arc<dyn ProviderCaller>,
}

impl GrantCaller {
    /// Wraps a Rust caller for `token`.
    pub(crate) fn of(san: &san_mateo::SanMateo, token: Secret) -> Self {
        Self {
            inner: Arc::new(RustGrantCaller::new(san.clone(), token)),
        }
    }
}

#[pymethods]
impl GrantCaller {
    /// Makes a caller for the grant with `token` on `san`.
    #[new]
    fn new(san: &SanMateo, token: String) -> Self {
        Self::of(&san.inner, Secret::new(token))
    }

    /// Calls `integration` for the end user of the grant. `goal` and
    /// `intent` tell why. The call log keeps them. Returns an
    /// awaitable of a `Response`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for wrong arguments. The awaitable raises
    /// `GrantRefused`, `UnknownGrant`, `RefreshExhausted`, `UpstreamError`
    /// and the other San Mateo errors.
    #[pyo3(signature = (integration, method, endpoint, *, headers = None, params = None, body = None, json = None, retries = 0, goal = None, intent = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn call<'py>(
        &self,
        py: Python<'py>,
        integration: String,
        method: &str,
        endpoint: &str,
        headers: Option<&Bound<'py, PyAny>>,
        params: Option<&Bound<'py, PyAny>>,
        body: Option<&Bound<'py, PyAny>>,
        json: Option<&Bound<'py, PyAny>>,
        retries: u32,
        goal: Option<String>,
        intent: Option<String>,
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
        call_async(
            py,
            self.inner.clone(),
            integration,
            with_purpose(req, goal, intent),
        )
    }

    /// Makes a child grant that narrows this grant. Returns an awaitable of
    /// a `GrantCaller` with the child token. Give it to a sub-agent.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for wrong arguments. The awaitable raises the errors
    /// of a narrow, for example `GrantRefused` for a wider child.
    #[pyo3(signature = (*, display_name = String::new(), integrations = None, expires_in = None, max_uses = None, require_purpose = false, require_dpop = false, dpop_jkt = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn narrow<'py>(
        &self,
        py: Python<'py>,
        display_name: String,
        integrations: Option<&Bound<'py, PyAny>>,
        expires_in: Option<&Bound<'py, PyAny>>,
        max_uses: Option<u64>,
        require_purpose: bool,
        require_dpop: bool,
        dpop_jkt: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let spec = narrow_spec(
            display_name,
            integrations,
            expires_in,
            max_uses,
            require_purpose,
            (require_dpop, dpop_jkt),
        )?;
        let caller = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let child = caller.narrow(spec).await.map_err(|e| to_py(&e))?;
            Ok(Self { inner: child })
        })
    }

    /// The grant token (`smg_...`). Give it to a process that makes its
    /// own caller. Do not log it.
    #[getter]
    fn token(&self) -> String {
        self.inner.token().expose().to_owned()
    }

    #[allow(clippy::unused_self, reason = "a Python method takes self")]
    const fn __repr__(&self) -> &'static str {
        "<GrantCaller>"
    }
}

/// Calls the providers of one grant through the `/grant/proxy` route of a
/// hosted San Mateo.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct RemoteClient {
    inner: Arc<dyn ProviderCaller>,
    url: String,
}

impl RemoteClient {
    fn build(url: &str, token: String, transport: Option<&FakeTransport>) -> PyResult<Self> {
        let transport: Arc<dyn HttpTransport> = match transport {
            Some(fake) => fake.inner.clone(),
            None => Arc::new(
                ReqwestTransport::new(TransportConfig::default())
                    .map_err(|e| to_py(&san_mateo::Error::Internal(format!("transport: {e}"))))?,
            ),
        };
        let client = py_result(Rust::new(url, Secret::new(token), transport))?;
        Ok(Self {
            inner: Arc::new(client),
            url: url.trim_end_matches('/').to_owned(),
        })
    }
}

#[pymethods]
impl RemoteClient {
    /// Makes a client for the San Mateo API at `url` (`https` only) with a
    /// grant token. `transport` is a `FakeTransport` for tests.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a URL that is not `https` with a host, or that has
    /// a user, a query or a fragment.
    #[new]
    #[pyo3(signature = (url, token, *, transport = None))]
    fn new(
        url: &str,
        token: String,
        transport: Option<&Bound<'_, FakeTransport>>,
    ) -> PyResult<Self> {
        Self::build(url, token, transport.map(Bound::get))
    }

    /// Makes a client from the `remote` of `settings`. It reads the token
    /// variable from `env`, a mapping, or from `os.environ`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the settings have no remote, or when the token
    /// variable is unset or empty.
    #[staticmethod]
    #[pyo3(signature = (settings, *, env = None, transport = None))]
    fn from_settings(
        py: Python<'_>,
        settings: &Settings,
        env: Option<&Bound<'_, PyAny>>,
        transport: Option<&Bound<'_, FakeTransport>>,
    ) -> PyResult<Self> {
        let Some(remote) = &settings.inner.remote else {
            return Err(invalid("the settings have no san_mateo.remote"));
        };
        let token = read_env(py, env, &remote.token_env)?.ok_or_else(|| {
            invalid(format!(
                "san_mateo.remote: the variable {} is unset",
                remote.token_env
            ))
        })?;
        Self::build(
            &remote.url,
            token.trim().to_owned(),
            transport.map(Bound::get),
        )
    }

    /// Calls `integration` for the end user of the grant. `goal` and
    /// `intent` tell why. The call log keeps them. Returns an
    /// awaitable of a `Response`. The errors are those of
    /// `GrantCaller.call`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for wrong arguments.
    #[pyo3(signature = (integration, method, endpoint, *, headers = None, params = None, body = None, json = None, retries = 0, goal = None, intent = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn call<'py>(
        &self,
        py: Python<'py>,
        integration: String,
        method: &str,
        endpoint: &str,
        headers: Option<&Bound<'py, PyAny>>,
        params: Option<&Bound<'py, PyAny>>,
        body: Option<&Bound<'py, PyAny>>,
        json: Option<&Bound<'py, PyAny>>,
        retries: u32,
        goal: Option<String>,
        intent: Option<String>,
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
        call_async(
            py,
            self.inner.clone(),
            integration,
            with_purpose(req, goal, intent),
        )
    }

    /// Makes a child grant on the remote. Returns an awaitable of a
    /// `RemoteClient` with the child token.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for wrong arguments.
    #[pyo3(signature = (*, display_name = String::new(), integrations = None, expires_in = None, max_uses = None, require_purpose = false, require_dpop = false, dpop_jkt = None))]
    #[allow(
        clippy::too_many_arguments,
        reason = "the keyword arguments of the Python method"
    )]
    fn narrow<'py>(
        &self,
        py: Python<'py>,
        display_name: String,
        integrations: Option<&Bound<'py, PyAny>>,
        expires_in: Option<&Bound<'py, PyAny>>,
        max_uses: Option<u64>,
        require_purpose: bool,
        require_dpop: bool,
        dpop_jkt: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let spec = narrow_spec(
            display_name,
            integrations,
            expires_in,
            max_uses,
            require_purpose,
            (require_dpop, dpop_jkt),
        )?;
        let caller = self.inner.clone();
        let url = self.url.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let child = caller.narrow(spec).await.map_err(|e| to_py(&e))?;
            Ok(Self { inner: child, url })
        })
    }

    /// The grant token (`smg_...`). Do not log it.
    #[getter]
    fn token(&self) -> String {
        self.inner.token().expose().to_owned()
    }

    /// The base URL of the remote.
    #[getter]
    fn url(&self) -> String {
        self.url.clone()
    }

    fn __repr__(&self) -> String {
        format!("<RemoteClient url={:?}>", self.url)
    }
}
