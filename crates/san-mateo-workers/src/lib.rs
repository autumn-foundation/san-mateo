//! San Mateo in a Cloudflare Worker (ADR 0029).
//!
//! - [`DoStore`]: a [`san_mateo::Store`] on the SQL storage of a Durable
//!   Object. It comes from `san-mateo-sqlite`, which compiles one body for
//!   it and for `SqliteStore` (ADR 0036).
//! - `DoExec` (Worker only): runs the statements of a [`DoStore`] on
//!   `ctx.storage.sql`, with each write in `transactionSync`.
//! - `FetchTransport` (Worker only): outbound HTTP with `fetch`. It never
//!   follows a redirect.
//! - `WorkerRuntime` (Worker only): tasks and timers of the isolate.
//!
//! The core builds with `default-features = false, features =
//! ["rustcrypto"]` (ADR 0028). The `workers` example shows the Worker.

pub mod http;

#[cfg(target_arch = "wasm32")]
mod durable;
#[cfg(target_arch = "wasm32")]
mod fetch;
#[cfg(target_arch = "wasm32")]
mod runtime;

#[cfg(target_arch = "wasm32")]
pub use durable::DoExec;
#[cfg(target_arch = "wasm32")]
pub use fetch::FetchTransport;
#[cfg(target_arch = "wasm32")]
pub use runtime::WorkerRuntime;
pub use san_mateo_sqlite::{DoStore, exec as sql, params};
