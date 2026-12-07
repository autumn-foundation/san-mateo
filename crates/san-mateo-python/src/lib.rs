//! Python bindings of San Mateo (ADR 0019).
//!
//! The wheel is `san-mateo` on PyPI. Its native module is
//! `san_mateo._native`, and `python/san_mateo/__init__.py` re-exports it.
//! The surface is what an agent builder needs:
//!
//! - `SanMateo`: an embedded San Mateo with the SQLite or memory store.
//!   Grants, connections, connect sessions and the HTTP server.
//! - `GrantCaller` and `RemoteClient`: the two `ProviderCaller` classes.
//! - `Settings`: the shared `[san_mateo]` TOML table.
//! - `FakeTransport`: a fake network for tests.
//!
//! The Rust core does not change for the bindings. Each method that waits
//! gives an asyncio awaitable.

use pyo3::prelude::*;

mod caller;
mod convert;
mod errors;
mod http;
mod server;
mod service;
mod settings;

/// Makes a new random key for `SanMateo.open`: 32 bytes in base64. Keep it
/// in a secret store. A lost key makes the stored tokens unreadable.
#[pyfunction]
fn generate_key() -> String {
    use base64::Engine as _;
    use rand::RngCore as _;
    let mut key = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// The native module `san_mateo._native`.
#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("GRANT_TOKEN_PREFIX", san_mateo::GRANT_TOKEN_PREFIX)?;
    m.add("MAX_GRANT_DEPTH", san_mateo::MAX_GRANT_DEPTH)?;
    m.add_function(wrap_pyfunction!(generate_key, m)?)?;
    m.add_class::<settings::Settings>()?;
    m.add_class::<service::SanMateo>()?;
    m.add_class::<service::PyGrant>()?;
    m.add_class::<service::GrantCreated>()?;
    m.add_class::<caller::GrantCaller>()?;
    m.add_class::<caller::RemoteClient>()?;
    m.add_class::<http::Response>()?;
    m.add_class::<http::FakeTransport>()?;
    m.add_class::<server::Server>()?;
    Ok(())
}
