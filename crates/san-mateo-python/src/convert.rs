//! Conversions between Python values and San Mateo types.
//!
//! JSON values cross the boundary as text through the `json` module of
//! Python. That keeps the bindings on the stable ABI and gives the same
//! numbers and strings as the REST API.

use std::collections::BTreeMap;
use std::time::Duration;

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyMapping};
use san_mateo::store::GrantIntegration;
use serde_json::{Map, Value};

use crate::errors::invalid;

/// The access class of a grant integration with all methods.
pub const WRITE: &str = "write";
/// The access class of a grant integration with `GET`, `HEAD` and
/// `OPTIONS` only.
pub const READ: &str = "read";

/// Converts a Python value to JSON with `json.dumps`.
///
/// # Errors
///
/// The error of `json.dumps`, for example for a value that is not JSON.
pub fn to_json(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    let text: String = value
        .py()
        .import("json")?
        .call_method1("dumps", (value,))?
        .extract()?;
    serde_json::from_str(&text).map_err(|e| invalid(format!("not JSON: {e}")))
}

/// Converts a Python mapping to a JSON object. `None` gives an empty object.
///
/// # Errors
///
/// `InvalidInput` when the value is not a JSON object.
pub fn to_object(value: Option<&Bound<'_, PyAny>>) -> PyResult<Map<String, Value>> {
    match value {
        None => Ok(Map::new()),
        Some(v) => match to_json(v)? {
            Value::Object(map) => Ok(map),
            _ => Err(invalid("expected a mapping")),
        },
    }
}

/// Reads name and value pairs from a mapping or from a sequence of pairs.
/// `None` gives no pairs.
///
/// # Errors
///
/// A Python error when the value is neither.
pub fn pairs(value: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<(String, String)>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if let Ok(map) = value.cast::<PyMapping>() {
        let mut out = Vec::new();
        for item in map.items()?.iter() {
            out.push(item.extract::<(String, String)>()?);
        }
        return Ok(out);
    }
    value.extract()
}

/// Reads a life from seconds (`int` or `float`) or from a
/// `datetime.timedelta`, as milliseconds.
///
/// # Errors
///
/// `InvalidInput` for a value that is not positive or not finite.
pub fn millis(value: &Bound<'_, PyAny>) -> PyResult<u64> {
    let seconds = if let Ok(delta) = value.extract::<chrono::TimeDelta>() {
        delta.as_seconds_f64()
    } else {
        value.extract::<f64>()?
    };
    seconds_to_millis(seconds)
}

/// Converts seconds to whole milliseconds.
///
/// # Errors
///
/// `InvalidInput` for a value that is not positive, not finite, or longer
/// than a `u64` of milliseconds.
pub fn seconds_to_millis(seconds: f64) -> PyResult<u64> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return Err(invalid("a life must be a positive number of seconds"));
    }
    let ms = Duration::try_from_secs_f64(seconds)
        .map_err(|_| invalid("a life is too long"))?
        .as_millis();
    u64::try_from(ms).map_err(|_| invalid("a life is too long"))
}

/// Reads the integrations of a grant: a mapping from the integration key to
/// `"read"` or `"write"`.
///
/// # Errors
///
/// `InvalidInput` for another access class.
pub fn grant_integrations(value: &Bound<'_, PyAny>) -> PyResult<Vec<GrantIntegration>> {
    let map: BTreeMap<String, String> = value.extract()?;
    map.into_iter()
        .map(|(key, access)| {
            Ok(GrantIntegration {
                key,
                write: write_access(&access)?,
            })
        })
        .collect()
}

/// Whether the access class is `write`.
///
/// # Errors
///
/// `InvalidInput` when the class is not `read` or `write`.
pub fn write_access(access: &str) -> PyResult<bool> {
    match access {
        WRITE => Ok(true),
        READ => Ok(false),
        other => Err(invalid(format!(
            "the access of a grant integration is \"read\" or \"write\", not {other:?}"
        ))),
    }
}

/// The access class of a grant integration.
#[must_use]
pub const fn access(write: bool) -> &'static str {
    if write { WRITE } else { READ }
}

/// Makes a dict of the integrations of a grant.
///
/// # Errors
///
/// A Python error when an item cannot be set.
pub fn integrations_dict<'py>(
    py: Python<'py>,
    integrations: &[GrantIntegration],
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for i in integrations {
        dict.set_item(&i.key, access(i.write))?;
    }
    Ok(dict)
}
