//! Requests, replies and the fake network.

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use san_mateo::transport::{HttpResponse, TransportError};
use san_mateo::{MemoryTransport, ProxyRequest, ProxyResponse};

use crate::convert::{pairs, to_json};
use crate::errors::invalid;

/// The most retries of one call.
const MAX_RETRIES: u32 = 10;

/// Builds a proxy request from the arguments of a `call` method.
///
/// # Errors
///
/// `InvalidInput` when both `body` and `json` are given, or for too many
/// retries.
pub fn request(
    method: &str,
    endpoint: &str,
    headers: Option<&Bound<'_, PyAny>>,
    params: Option<&Bound<'_, PyAny>>,
    body: Option<Vec<u8>>,
    json: Option<&Bound<'_, PyAny>>,
    retries: u32,
) -> PyResult<ProxyRequest> {
    if retries > MAX_RETRIES {
        return Err(invalid(format!("retries must be {MAX_RETRIES} or less")));
    }
    let mut request = ProxyRequest::new(method, endpoint);
    request.headers = pairs(headers)?;
    request.params = pairs(params)?;
    request.retries = retries;
    match (body, json) {
        (Some(_), Some(_)) => return Err(invalid("give body or json, not both")),
        (Some(bytes), None) => request.body = bytes,
        (None, Some(value)) => request = request.json(&to_json(value)?),
        (None, None) => {}
    }
    Ok(request)
}

/// A reply of a provider, also with a 4xx or a 5xx status. A refusal of San
/// Mateo is an exception, never a `Response`.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl From<ProxyResponse> for Response {
    fn from(r: ProxyResponse) -> Self {
        Self {
            status: r.status,
            headers: r.headers,
            body: r.body,
        }
    }
}

#[pymethods]
impl Response {
    /// The HTTP status.
    #[getter]
    const fn status(&self) -> u16 {
        self.status
    }

    /// `True` for a 2xx status.
    #[getter]
    const fn ok(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    /// The headers, as a list of `(name, value)` pairs.
    #[getter]
    fn headers(&self) -> Vec<(String, String)> {
        self.headers.clone()
    }

    /// The body bytes.
    #[getter]
    fn body<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.body)
    }

    /// The first value of the header `name`, in any case, or `None`.
    fn header(&self, name: &str) -> Option<String> {
        san_mateo::transport::header_value(&self.headers, name).map(str::to_owned)
    }

    /// The body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// `UnicodeDecodeError` when the body is not UTF-8.
    fn text<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        PyBytes::new(py, &self.body).call_method1("decode", ("utf-8",))
    }

    /// The body parsed as JSON.
    ///
    /// # Errors
    ///
    /// `ValueError` when the body is not JSON.
    fn json<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py.import("json")?
            .call_method1("loads", (PyBytes::new(py, &self.body),))
    }

    fn __repr__(&self) -> String {
        format!("<Response status={}>", self.status)
    }
}

/// A fake network for tests. It answers each request with a reply that you
/// queue, and it records each request.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct FakeTransport {
    pub(crate) inner: Arc<MemoryTransport>,
}

#[pymethods]
impl FakeTransport {
    #[new]
    fn new() -> Self {
        Self {
            inner: Arc::new(MemoryTransport::new()),
        }
    }

    /// Queues a reply to `method url`. Give `body` (bytes or text) or
    /// `json`. The fake gives each queued reply once, in order.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when both `body` and `json` are given.
    #[pyo3(signature = (method, url, status = 200, *, body = None, json = None, headers = None))]
    fn reply(
        &self,
        method: &str,
        url: &str,
        status: u16,
        body: Option<&Bound<'_, PyAny>>,
        json: Option<&Bound<'_, PyAny>>,
        headers: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        let mut reply = match (body, json) {
            (Some(_), Some(_)) => return Err(invalid("give body or json, not both")),
            (Some(b), None) => HttpResponse::new(status, body_bytes(b)?),
            (None, Some(v)) => HttpResponse::json(status, &to_json(v)?),
            (None, None) => HttpResponse::new(status, Vec::new()),
        };
        for (name, value) in pairs(headers)? {
            reply = reply.header(&name, value);
        }
        self.inner.reply(method, url, reply);
        Ok(())
    }

    /// Queues a network failure for `method url`.
    fn fail(&self, method: &str, url: &str, message: &str) {
        self.inner
            .fail(method, url, TransportError::Connect(message.to_owned()));
    }

    /// The requests so far, oldest first. Each one is a dict with `method`,
    /// `url`, `headers` and `body`.
    ///
    /// # Errors
    ///
    /// A Python error when a dict cannot be made.
    fn requests<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let list = PyList::empty(py);
        for r in self.inner.requests() {
            let d = PyDict::new(py);
            d.set_item("method", &r.method)?;
            d.set_item("url", &r.url)?;
            d.set_item("headers", r.headers.clone())?;
            d.set_item("body", PyBytes::new(py, &r.body))?;
            list.append(d)?;
        }
        Ok(list)
    }

    fn __repr__(&self) -> String {
        format!("<FakeTransport requests={}>", self.inner.requests().len())
    }
}

/// Reads a body from `bytes` or from `str`.
fn body_bytes(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }
    value.extract::<String>().map(String::into_bytes)
}

/// Reads an optional `body` argument: `bytes` or `str`.
///
/// # Errors
///
/// `TypeError` for another type.
pub fn body_arg(body: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Vec<u8>>> {
    body.map(body_bytes).transpose()
}
