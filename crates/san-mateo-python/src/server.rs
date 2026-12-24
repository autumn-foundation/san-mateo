//! `Server`: the REST API, the connect pages and the OAuth callback of an
//! embedded San Mateo, on a port of the Python process.

use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};

use pyo3::prelude::*;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::errors::to_py;

/// The largest request body of the API, the same as `san-mateo-server`.
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// The running state: the stop signal and the server task.
type Running = (oneshot::Sender<()>, JoinHandle<std::io::Result<()>>);

/// A running San Mateo HTTP server.
#[pyclass(module = "san_mateo._native", frozen)]
pub struct Server {
    addr: SocketAddr,
    running: Mutex<Option<Running>>,
}

impl Server {
    /// Binds `host:port` and serves the API of `san` on the runtime.
    ///
    /// # Errors
    ///
    /// `SanMateoError` when the bind fails.
    pub async fn start(san: san_mateo::SanMateo, host: &str, port: u16) -> PyResult<Self> {
        let listener = tokio::net::TcpListener::bind((host, port))
            .await
            .map_err(|e| {
                to_py(&san_mateo::Error::Internal(format!(
                    "bind {host}:{port}: {e}"
                )))
            })?;
        let addr = listener
            .local_addr()
            .map_err(|e| to_py(&san_mateo::Error::Internal(format!("bind: {e}"))))?;
        let app = san_mateo::api::router(san)
            .fallback(san_mateo::api::unknown_route)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES));
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            addr,
            running: Mutex::new(Some((stop, task))),
        })
    }
}

#[pymethods]
impl Server {
    /// The base URL, for example `http://127.0.0.1:41234`.
    #[getter]
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The port.
    #[getter]
    const fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Stops the server after the open requests end. Returns an awaitable
    /// of `None`. A second call does nothing.
    fn stop<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let running = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            if let Some((stop, task)) = running {
                let _ = stop.send(());
                task.await
                    .map_err(|e| to_py(&san_mateo::Error::Internal(format!("server: {e}"))))?
                    .map_err(|e| to_py(&san_mateo::Error::Internal(format!("server: {e}"))))?;
            }
            Ok(())
        })
    }

    fn __repr__(&self) -> String {
        format!("<Server url=\"http://{}\">", self.addr)
    }
}
