//! Inbound provider webhooks: check, route, forward and handle.

use serde_json::Value;

use super::SanMateo;
use crate::error::{Error, Result};
use crate::inbound::{self, InboundRequest, SignatureFacts};
use crate::model::ConnectionKey;
use crate::policy::{self, WebhookCheck};
use crate::provider::InboundWebhook;
use crate::secret::Secret;
use crate::store::{ConnectionFilter, ConnectionRow, IntegrationRow};
use crate::webhook::{ForwardEvent, WebhookEvent};

/// The query parameters that name the connection of an inbound webhook.
pub const CONNECTION_QUERY: [&str; 2] = ["connectionId", "nangoConnectionId"];

/// What San Mateo did with an inbound webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundReply {
    /// The webhook went to the product backend.
    Accepted(InboundReport),
    /// The webhook was a URL check. Send this text back.
    Challenge(String),
}

/// The result of an accepted inbound webhook.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundReport {
    /// The connection ids that the webhook is for. Empty when San Mateo
    /// found no connection: one event goes with no connection id.
    pub connections: Vec<String>,
    /// `true` when San Mateo did not check a signature for one or more
    /// connections.
    pub unverified: bool,
    /// The number of webhook handlers that San Mateo started.
    pub handlers: usize,
    /// The event type, when the provider config tells where it is.
    pub event_type: Option<String>,
}

const fn decide(facts: SignatureFacts, allow_unverified: bool) -> WebhookCheck {
    policy::webhook_check(
        facts.secret_set,
        facts.signature_present,
        facts.signature_valid,
        facts.fresh,
        allow_unverified,
    )
}

/// Returns `Ok(true)` for an unverified webhook, `Ok(false)` for a verified
/// webhook, and [`Error::WebhookRejected`] for a refused webhook.
const fn verdict(facts: SignatureFacts, allow_unverified: bool) -> Result<bool> {
    match decide(facts, allow_unverified) {
        WebhookCheck::Verified => Ok(false),
        WebhookCheck::Unverified => Ok(true),
        WebhookCheck::Reject => Err(Error::WebhookRejected),
    }
}

impl SanMateo {
    /// Receives a webhook from a provider for one integration, as `POST
    /// /webhook/{env}/{key}`.
    ///
    /// The steps:
    ///
    /// 1. With a provider signature config, check the HMAC with the webhook
    ///    secret of the integration.
    /// 2. Answer a URL check of the provider.
    /// 3. Find the connections: the `connectionId` query parameter, else
    ///    the routing rules of the provider.
    /// 4. With no provider signature config, check the shared secret of each
    ///    connection (`webhookSecret` in its metadata).
    /// 5. Send one `forward` event for each connection, and start the
    ///    webhook handlers of the syncs that subscribe to the event type.
    ///
    /// [`policy::webhook_check`] makes each accept decision. A wrong or
    /// stale signature is always refused. A webhook with no signature or no
    /// secret goes through only when the integration allows unverified
    /// webhooks, and the event then has `unverified: true`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownIntegration`], [`Error::UnknownConnection`] for an
    /// unknown `connectionId` after a signature check,
    /// [`Error::WebhookRejected`].
    pub async fn receive_webhook(
        &self,
        env: &str,
        key: &str,
        request: InboundRequest,
    ) -> Result<InboundReply> {
        self.environment(env)?;
        let row = self.integration_row(env, key).await?;
        let provider = self.catalog().require(&row.provider)?;
        let config = provider.inbound_webhook.clone().unwrap_or_default();
        // The body goes into a plain JSON value through the axum JSON
        // reader. A body that is not JSON is a string.
        let payload = axum::Json::<Value>::from_bytes(&request.body).map_or_else(
            |_| Value::String(String::from_utf8_lossy(&request.body).into_owned()),
            |axum::Json(v)| v,
        );
        let now_ms = u64::try_from(self.now().timestamp_millis()).unwrap_or(0);

        let integration_unverified = if let Some(sig) = &config.signature {
            let secret = self.webhook_secret(&row)?;
            let facts =
                inbound::hmac_facts(sig, secret.as_ref().map(Secret::expose), &request, now_ms);
            verdict(facts, row.allow_unverified_webhooks)?
        } else {
            false
        };
        if let Some(reply) = config
            .challenge
            .as_ref()
            .and_then(|c| inbound::challenge_reply(c, &payload))
        {
            return Ok(InboundReply::Challenge(reply));
        }

        let targets = match self
            .webhook_targets(env, &row, &config, &request, &payload)
            .await
        {
            // With no signature, the caller is not known yet: an unknown
            // connection gives the same error as a wrong secret, so the
            // route does not tell which connection ids exist.
            Err(Error::UnknownConnection(_)) if config.signature.is_none() => {
                return Err(Error::WebhookRejected);
            }
            other => other?,
        };
        let mut checked: Vec<(Option<ConnectionRow>, bool)> = Vec::new();
        if config.signature.is_some() {
            checked.extend(
                targets
                    .into_iter()
                    .map(|c| (Some(c), integration_unverified)),
            );
            if checked.is_empty() {
                checked.push((None, integration_unverified));
            }
        } else if targets.is_empty() {
            let facts = inbound::shared_secret_facts(None, &request);
            checked.push((None, verdict(facts, row.allow_unverified_webhooks)?));
        } else {
            // Check all connections before any event goes out.
            for conn in targets {
                let secret = conn
                    .metadata
                    .get(inbound::SHARED_SECRET_METADATA)
                    .and_then(Value::as_str);
                let facts = inbound::shared_secret_facts(secret, &request);
                let unverified = verdict(facts, row.allow_unverified_webhooks)?;
                checked.push((Some(conn), unverified));
            }
        }

        let event_type = inbound::event_type(config.event_type.as_ref(), &request, &payload);
        let mut report = InboundReport {
            event_type: event_type.clone(),
            ..InboundReport::default()
        };
        for (conn, unverified) in checked {
            report.unverified |= unverified;
            self.spawn_webhook(
                env,
                conn.as_ref().and_then(|c| c.webhook_url_override.clone()),
                WebhookEvent::Forward(ForwardEvent {
                    provider: row.provider.clone(),
                    provider_config_key: row.unique_key.clone(),
                    connection_id: conn.as_ref().map(|c| c.connection_id.clone()),
                    payload: payload.clone(),
                    unverified,
                }),
            );
            let Some(conn) = conn else { continue };
            for sync in self.registry().syncs_for(&row.unique_key) {
                if inbound::subscribed(&sync.webhook_subscriptions(), event_type.as_deref()) {
                    self.spawn_webhook_handler(env, &conn, sync, payload.clone())
                        .await?;
                    report.handlers += 1;
                }
            }
            report.connections.push(conn.connection_id);
        }
        Ok(InboundReply::Accepted(report))
    }

    /// Finds the connections of an inbound webhook.
    async fn webhook_targets(
        &self,
        env: &str,
        row: &IntegrationRow,
        config: &InboundWebhook,
        request: &InboundRequest,
        payload: &Value,
    ) -> Result<Vec<ConnectionRow>> {
        if let Some(id) = CONNECTION_QUERY
            .iter()
            .find_map(|n| request.query(n))
            .filter(|id| !id.is_empty())
        {
            let key = ConnectionKey::new(&row.unique_key, id);
            return Ok(vec![self.connection_row(env, &key).await?]);
        }
        for route in &config.routing {
            let Some(value) = payload
                .pointer(&route.pointer)
                .and_then(inbound::scalar_text)
            else {
                continue;
            };
            let filter = ConnectionFilter {
                provider_config_key: Some(row.unique_key.clone()),
                connection_config: Some((route.connection_config.clone(), value)),
                ..ConnectionFilter::default()
            };
            return self.inner.store.list_connections(env, &filter).await;
        }
        Ok(Vec::new())
    }
}
