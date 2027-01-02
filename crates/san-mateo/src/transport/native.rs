//! [`ReqwestTransport`]: real HTTPS with `reqwest` and rustls (feature
//! `reqwest`).

use async_trait::async_trait;

use super::KeyExchange;
use super::{HttpRequest, HttpResponse, HttpTransport, TransportConfig, TransportError, tls};

/// Real HTTPS with `reqwest` and rustls. It never follows redirects.
///
/// TLS uses the aws-lc-rs provider and the Mozilla roots of `webpki-roots`.
/// The [`KeyExchange`] sets the key exchange groups. The default offers
/// `X25519MLKEM768` first. See ADR 0009.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    max_body_bytes: usize,
    key_exchange: KeyExchange,
}

impl ReqwestTransport {
    /// Makes a transport with the default [`KeyExchange`]: hybrid ML-KEM
    /// first, then classical groups.
    ///
    /// # Errors
    ///
    /// Fails when the TLS setup fails.
    pub fn new(config: TransportConfig) -> Result<Self, TransportError> {
        Self::with_key_exchange(config, KeyExchange::default())
    }

    /// Makes a transport that offers the key exchange groups of
    /// `key_exchange`.
    ///
    /// # Errors
    ///
    /// Fails when the TLS setup fails.
    pub fn with_key_exchange(
        config: TransportConfig,
        key_exchange: KeyExchange,
    ) -> Result<Self, TransportError> {
        Self::build(config, key_exchange, tls::webpki_roots())
    }

    /// Returns the key exchange policy of the transport.
    #[must_use]
    pub const fn key_exchange(&self) -> KeyExchange {
        self.key_exchange
    }

    pub(super) fn build(
        config: TransportConfig,
        key_exchange: KeyExchange,
        roots: rustls::RootCertStore,
    ) -> Result<Self, TransportError> {
        let tls = tls::client_config(key_exchange, roots)?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .use_preconfigured_tls(tls)
            .build()
            .map_err(|e| TransportError::Invalid(e.without_url().to_string()))?;
        Ok(Self {
            client,
            max_body_bytes: config.max_body_bytes,
            key_exchange,
        })
    }

    fn map_error(e: reqwest::Error) -> TransportError {
        if e.is_timeout() {
            TransportError::Timeout
        } else if e.is_builder() || e.is_request() && !e.is_connect() {
            TransportError::Invalid(e.without_url().to_string())
        } else {
            TransportError::Connect(e.without_url().to_string())
        }
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| TransportError::Invalid("bad HTTP method".to_owned()))?;
        let url = reqwest::Url::parse(&request.url)
            .map_err(|_| TransportError::Invalid("bad URL".to_owned()))?;
        let mut builder = self.client.request(method, url);
        for (k, v) in &request.headers {
            let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| TransportError::Invalid("bad header name".to_owned()))?;
            // `from_str` refuses text that is not ASCII, from `http` 1.6 on.
            let value = reqwest::header::HeaderValue::from_bytes(v.as_bytes())
                .map_err(|_| TransportError::Invalid("bad header value".to_owned()))?;
            builder = builder.header(name, value);
        }
        // hyper sends no length for an empty body, and some servers answer 411.
        if request.body.is_empty() && matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
            builder = builder.header(reqwest::header::CONTENT_LENGTH, 0);
        }
        let mut response = builder
            .body(request.body)
            .send()
            .await
            .map_err(Self::map_error)?;
        if response
            .content_length()
            .is_some_and(|n| n > self.max_body_bytes as u64)
        {
            return Err(TransportError::BodyTooLarge);
        }
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Self::map_error)? {
            if body.len() + chunk.len() > self.max_body_bytes {
                return Err(TransportError::BodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn reqwest_transport_reports_connect_errors() {
        let t = ReqwestTransport::new(TransportConfig {
            timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
            max_body_bytes: 1024,
        })
        .unwrap();
        let err = t
            .send(HttpRequest::new("GET", "http://127.0.0.1:9/"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransportError::Connect(_) | TransportError::Timeout),
            "{err:?}"
        );
        let err = t
            .send(HttpRequest::new("GET", "not a url"))
            .await
            .unwrap_err();
        assert!(matches!(err, TransportError::Invalid(_)), "{err:?}");
        let err = t
            .send(HttpRequest::new("BAD METHOD", "http://127.0.0.1:9/"))
            .await
            .unwrap_err();
        assert!(matches!(err, TransportError::Invalid(_)), "{err:?}");
    }
}
