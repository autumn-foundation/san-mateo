//! `operation=webhook`: an exchange goes into the inbound webhook path of
//! San Mateo, with the same checks as `POST /webhook/{env}/{key}`
//! (ADR 0024).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use camel_api::{Body, CamelError, Exchange, Value};
use san_mateo::{InboundReply, InboundRequest, SanMateo};
use serde_json::json;

use crate::error::to_camel_error;
use crate::options::EndpointOptions;
use crate::producer::prefixed_headers;
use crate::{HEADER_RESPONSE_CODE, HEADER_WEBHOOK_PREFIX, SCHEME};

/// Sends exchanges into the inbound webhook path.
#[derive(Debug, Clone)]
pub(crate) struct WebhookProducer {
    san: SanMateo,
    options: Arc<EndpointOptions>,
}

impl WebhookProducer {
    /// Makes a producer for one endpoint.
    pub(crate) const fn new(san: SanMateo, options: Arc<EndpointOptions>) -> Self {
        Self { san, options }
    }

    /// Sends one exchange and puts the report into it.
    pub(crate) async fn send(&self, mut exchange: Exchange) -> Result<Exchange, CamelError> {
        let options = &self.options;
        let headers = webhook_headers(&exchange.input.headers)?;
        let body = std::mem::take(&mut exchange.input.body);
        // `into_bytes` applies the limit, also for a stream body.
        let body = body.into_bytes(options.max_body_size).await?.to_vec();
        let query: BTreeMap<String, String> = options
            .connection_id
            .iter()
            .map(|id| ("connectionId".to_owned(), id.clone()))
            .collect();
        let url = format!("{SCHEME}:{}?operation=webhook", options.integration);
        let reply = self
            .san
            .receive_webhook(
                &options.environment,
                &options.integration,
                InboundRequest {
                    headers,
                    query,
                    body,
                },
            )
            .await
            .map_err(|e| to_camel_error(&e, "POST", &url))?;
        let message = &mut exchange.input;
        message.body = match reply {
            InboundReply::Accepted(report) => {
                tracing::debug!(
                    integration = %options.integration,
                    connections = report.connections.len(),
                    unverified = report.unverified,
                    "san-mateo camel event accepted"
                );
                Body::Json(json!({
                    "connections": report.connections,
                    "unverified": report.unverified,
                    "event_type": report.event_type,
                }))
            }
            InboundReply::Challenge(text) => Body::Text(text),
        };
        message.set_header(HEADER_RESPONSE_CODE, Value::from(200));
        exchange.output = None;
        Ok(exchange)
    }
}

/// Returns the `SanMateoWebhook-<Name>` headers as the request headers,
/// with lower-case names. No other camel header goes in.
pub(crate) fn webhook_headers(
    headers: &HashMap<String, Value>,
) -> Result<BTreeMap<String, String>, CamelError> {
    // The proxy header rules apply: a token name, a scalar value and no
    // control character.
    Ok(prefixed_headers(headers, HEADER_WEBHOOK_PREFIX)?
        .into_iter()
        .collect())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn only_prefixed_headers_go_in() {
        let headers: HashMap<String, Value> = [
            ("SanMateoWebhook-X-Hub-Event", json!("issues")),
            ("sanmateowebhook-x-count", json!(3)),
            ("CamelKafkaKey", json!("k")),
            ("x-hub-event", json!("push")),
            ("SanMateoProxy-Authorization", json!("Bearer x")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        let got = webhook_headers(&headers).unwrap();
        assert_eq!(
            got.into_iter().collect::<Vec<_>>(),
            vec![
                ("x-count".to_owned(), "3".to_owned()),
                ("x-hub-event".to_owned(), "issues".to_owned()),
            ]
        );
    }

    #[test]
    fn bad_headers_fail_validation() {
        for (k, v) in [
            ("SanMateoWebhook-X", json!("a\nb")),
            ("SanMateoWebhook-Bad Name", json!("v")),
            ("SanMateoWebhook-X", json!({"a": 1})),
        ] {
            let headers = HashMap::from([(k.to_owned(), v)]);
            assert!(
                matches!(
                    webhook_headers(&headers),
                    Err(CamelError::ValidationError(_))
                ),
                "{k}"
            );
        }
    }
}
