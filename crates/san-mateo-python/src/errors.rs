//! The Python exception for each San Mateo error.
//!
//! The exception classes are Python classes in `san_mateo/_errors.py`. A
//! `#[pyclass]` cannot extend `Exception` on abi3 before Python 3.12. Each
//! class takes `(message, code, status)`, so Python code reads `e.code` and
//! `e.status` with the same values as the REST API.

use pyo3::prelude::*;
use pyo3::types::PyTuple;
use san_mateo::Error;

/// The module that holds the exception classes.
const ERRORS_MODULE: &str = "san_mateo._errors";

/// The name of the Python class for `error`.
///
/// An agent acts on these classes: a grant refusal, a missing grant, a
/// refresh that stopped, and a provider that does not answer.
#[must_use]
pub const fn class_of(error: &Error) -> &'static str {
    match error {
        Error::Unauthorized(_)
        | Error::InvalidConnectSession
        | Error::InvalidOAuthState
        | Error::DpopRefused(_) => "Unauthorized",
        Error::GrantRefused(_) => "GrantRefused",
        Error::UnknownGrant(_) => "UnknownGrant",
        Error::UnknownProvider(_)
        | Error::UnknownIntegration(_)
        | Error::UnknownConnection(_)
        | Error::UnknownApiKey(_)
        | Error::UnknownSignIn(_)
        | Error::UnknownFunction(_) => "NotFound",
        Error::Invalid(_)
        | Error::MissingField(_)
        | Error::Template(_)
        | Error::AmbiguousConnection(_)
        | Error::UnsupportedAuthMode(_) => "InvalidInput",
        Error::Forbidden(_) | Error::ForbiddenHost(_) | Error::IntegrationNotAllowed(_) => {
            "Forbidden"
        }
        Error::Conflict(_) => "Conflict",
        Error::RefreshExhausted => "RefreshExhausted",
        Error::Provider { .. } | Error::RefreshCooldown => "ProviderError",
        Error::Upstream(_) | Error::UpstreamTooLarge => "UpstreamError",
        _ => "SanMateoError",
    }
}

/// Converts a San Mateo error to a Python exception. It takes the GIL.
#[must_use]
pub fn to_py(error: &Error) -> PyErr {
    Python::attach(|py| {
        build(
            py,
            class_of(error),
            &error.to_string(),
            error.code(),
            error.status(),
        )
    })
}

/// Converts a San Mateo result to a Python result.
///
/// # Errors
///
/// The Python exception of the San Mateo error.
pub fn py_result<T>(result: san_mateo::Result<T>) -> PyResult<T> {
    result.map_err(|e| to_py(&e))
}

/// An `InvalidInput` exception for a wrong argument of a binding.
#[must_use]
pub fn invalid(message: impl Into<String>) -> PyErr {
    to_py(&Error::Invalid(message.into()))
}

/// Makes an instance of the class `name` of the errors module.
fn build(py: Python<'_>, name: &str, message: &str, code: &str, status: u16) -> PyErr {
    let made = py.import(ERRORS_MODULE).and_then(|m| {
        let class = m.getattr(name)?;
        let args = PyTuple::new(
            py,
            [
                message.into_pyobject(py)?.into_any(),
                code.into_pyobject(py)?.into_any(),
                status.into_pyobject(py)?.into_any(),
            ],
        )?;
        class.call1(args)
    });
    match made {
        Ok(instance) => PyErr::from_value(instance),
        Err(e) => e,
    }
}
