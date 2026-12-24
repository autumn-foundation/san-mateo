//! The `[san_mateo]` TOML table (ADR 0017).

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use san_mateo::Settings as Inner;

use crate::errors::py_result;

/// The `[san_mateo]` settings: the environment, the integrations and, for a
/// client of a hosted San Mateo, the remote.
#[pyclass(module = "san_mateo._native", frozen)]
#[derive(Clone)]
pub struct Settings {
    pub(crate) inner: Inner,
}

#[pymethods]
impl Settings {
    /// Parses text that is the section itself, with no `[san_mateo]`
    /// header.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for TOML that does not parse and for settings that
    /// are not valid.
    #[staticmethod]
    fn from_toml(text: &str) -> PyResult<Self> {
        Ok(Self {
            inner: py_result(Inner::from_toml_str(text))?,
        })
    }

    /// Reads the `[san_mateo]` table of a whole file. The file can hold
    /// other tables for the app.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for TOML that does not parse, for a file with no
    /// `[san_mateo]` table, and for settings that are not valid.
    #[staticmethod]
    fn from_document(text: &str) -> PyResult<Self> {
        Ok(Self {
            inner: py_result(Inner::from_document_str(text))?,
        })
    }

    /// Reads the `[san_mateo]` table of the file at `path`.
    ///
    /// # Errors
    ///
    /// `OSError` when the file does not open, and the errors of
    /// `from_document`.
    #[staticmethod]
    fn load(path: &Bound<'_, PyAny>) -> PyResult<Self> {
        let path: std::path::PathBuf = path.extract()?;
        let text = std::fs::read_to_string(&path)?;
        Self::from_document(&text)
    }

    /// The environment of the integrations. Default `"dev"`.
    #[getter]
    fn environment(&self) -> String {
        self.inner.environment().to_owned()
    }

    /// The `bind` address as text, or `None`.
    #[getter]
    fn bind(&self) -> Option<String> {
        self.inner.bind.map(|b| b.to_string())
    }

    /// The path of the provider catalog file, or `None`.
    #[getter]
    fn catalog(&self) -> Option<std::path::PathBuf> {
        self.inner.catalog.clone()
    }

    /// `True` when the settings name a hosted San Mateo.
    #[getter]
    const fn is_remote(&self) -> bool {
        self.inner.remote.is_some()
    }

    /// The remote as a dict with `url` and `token_env`, or `None`.
    ///
    /// # Errors
    ///
    /// A Python error when the dict cannot be made.
    #[getter]
    fn remote<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        let Some(remote) = &self.inner.remote else {
            return Ok(None);
        };
        let d = PyDict::new(py);
        d.set_item("url", &remote.url)?;
        d.set_item("token_env", &remote.token_env)?;
        Ok(Some(d))
    }

    /// The integrations. Each one is a dict with `key`, `provider`,
    /// `client_id`, `client_secret_env`, `scopes` and `app_link`.
    ///
    /// # Errors
    ///
    /// A Python error when a dict cannot be made.
    #[getter]
    fn integrations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let list = PyList::empty(py);
        for i in &self.inner.integrations {
            let d = PyDict::new(py);
            d.set_item("key", &i.key)?;
            d.set_item("provider", &i.provider)?;
            d.set_item("client_id", &i.client_id)?;
            d.set_item("client_secret_env", &i.client_secret_env)?;
            d.set_item("scopes", &i.scopes)?;
            d.set_item("app_link", &i.app_link)?;
            list.append(d)?;
        }
        Ok(list)
    }

    fn __repr__(&self) -> String {
        format!(
            "<Settings environment={:?} integrations={} remote={}>",
            self.inner.environment(),
            self.inner.integrations.len(),
            self.inner.remote.is_some()
        )
    }
}

/// Reads a variable from `env`, a mapping, or from `os.environ` when `env`
/// is `None`. An empty value counts as unset.
///
/// # Errors
///
/// A Python error of the mapping.
pub fn read_env(
    py: Python<'_>,
    env: Option<&Bound<'_, PyAny>>,
    name: &str,
) -> PyResult<Option<String>> {
    let environ;
    let map = if let Some(map) = env {
        map
    } else {
        environ = py.import("os")?.getattr("environ")?;
        &environ
    };
    let value: Option<String> = map.call_method1("get", (name,))?.extract()?;
    Ok(value.filter(|v| !v.trim().is_empty()))
}

/// Reads each variable in `names` while the GIL is held, so that the San
/// Mateo code can read them later without Python.
///
/// # Errors
///
/// A Python error of the mapping.
pub fn snapshot_env<'a>(
    py: Python<'_>,
    env: Option<&Bound<'_, PyAny>>,
    names: impl IntoIterator<Item = &'a str>,
) -> PyResult<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    for name in names {
        if let Some(value) = read_env(py, env, name)? {
            out.insert(name.to_owned(), value);
        }
    }
    Ok(out)
}
