//! [`FetchTransport`]: outbound HTTP with the `fetch` of the Worker.

use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt as _;
use futures::future::{Either, select};
use san_mateo::transport::{
    HttpRequest, HttpResponse, HttpTransport, TransportConfig, TransportError,
};
use worker::send::SendFuture;
use worker::{
    AbortController, Delay, Fetch, Headers, Method, Request, RequestInit, RequestRedirect,
};

use crate::http;

/// Sends requests with `fetch`. It never follows a redirect.
///
/// A 3xx is a reply. It stops a request after `timeout` and refuses a body
/// over `max_body_bytes`. The Worker does the TLS. `connect_timeout` has
/// no use here.
#[derive(Debug, Clone, Copy)]
pub struct FetchTransport {
    timeout: Duration,
    max_body_bytes: usize,
}

impl FetchTransport {
    /// Makes a transport with the limits of `config`.
    #[must_use]
    pub const fn new(config: TransportConfig) -> Self {
        Self {
            timeout: config.timeout,
            max_body_bytes: config.max_body_bytes,
        }
    }
}

impl Default for FetchTransport {
    fn default() -> Self {
        Self::new(TransportConfig::default())
    }
}

fn invalid(e: impl std::fmt::Display) -> TransportError {
    TransportError::Invalid(e.to_string())
}

fn connect(e: impl std::fmt::Display) -> TransportError {
    TransportError::Connect(e.to_string())
}

impl FetchTransport {
    #[expect(
        clippy::future_not_send,
        reason = "fetch futures are not Send; `send` wraps this one in SendFuture"
    )]
    async fn send_now(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = http::method(&request.method)?;
        let url = worker::Url::parse(&request.url).map_err(|_| invalid("bad URL"))?;
        let headers = Headers::new();
        for (k, v) in &request.headers {
            headers.append(k, v).map_err(|_| invalid("bad header"))?;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::from(method.to_owned()))
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        if !request.body.is_empty() {
            let body = js_sys::Uint8Array::from(request.body.as_slice());
            init.with_body(Some(body.into()));
        }
        let req = Request::new_with_init(url.as_str(), &init).map_err(invalid)?;
        let abort = AbortController::default();
        let signal = abort.signal();
        let call = Box::pin(async move {
            let mut resp = Fetch::Request(req)
                .send_with_signal(&signal)
                .await
                .map_err(connect)?;
            let status = resp.status_code();
            let content_length = resp.headers().get("content-length").ok().flatten();
            if http::too_long(content_length.as_deref(), self.max_body_bytes) {
                return Err(TransportError::BodyTooLarge);
            }
            let headers = resp.headers().entries().collect();
            let mut body = Vec::new();
            let mut stream = resp.stream().map_err(connect)?;
            while let Some(chunk) = stream.next().await {
                http::push_chunk(&mut body, &chunk.map_err(connect)?, self.max_body_bytes)?;
            }
            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        });
        match select(call, Box::pin(Delay::from(self.timeout))).await {
            Either::Left((out, _)) => out,
            Either::Right(((), _)) => {
                abort.abort();
                Err(TransportError::Timeout)
            }
        }
    }
}

#[async_trait]
impl HttpTransport for FetchTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        // The isolate has one thread, so the future is safe to mark `Send`.
        SendFuture::new(self.send_now(request)).await
    }
}
