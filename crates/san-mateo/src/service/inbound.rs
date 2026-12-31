//! Inbound provider webhooks: check, route, forward and handle.

use serde::Serialize;
use serde_json::Value;

use super::SanMateo;
use super::access_end::{AccessEnd, EndEvent};
use crate::error::{Error, Result};
use crate::inbound::{self, InboundRequest, SignatureFacts};
use crate::model::ConnectionKey;
use crate::policy::{self, WebhookCheck};
use crate::provider::{InboundWebhook, SignatureAlgorithm, WebhookSharedSecret};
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
    /// The webhook was a URL check. Send this text back. An empty text is a
    /// 204 with no body.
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
    /// The connection ids whose access this webhook ended: the provider
    /// told of an uninstall. See
    /// [`WEBHOOK_ENDS_ACCESS`](super::WEBHOOK_ENDS_ACCESS).
    pub access_ended: Vec<String>,
    /// `true` when the provider wants an empty 204 as the reply.
    pub empty_reply: bool,
}

/// Returns the payload for one use. With no use after this one
/// (`uses_after` is 0), it takes the payload and leaves `Value::Null`. Else
/// it gives a copy.
fn take_if_last(payload: &mut Value, uses_after: usize) -> Value {
    if uses_after == 0 {
        std::mem::take(payload)
    } else {
        payload.clone()
    }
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

/// How San Mateo found the connections of an inbound webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutedBy {
    /// The `connectionId` query parameter.
    Query,
    /// A routing rule of the provider: a body value that a connection
    /// config has.
    Payload,
    /// No query parameter and no routing rule value. One event goes with no
    /// connection id.
    None,
}

/// One connection that an inbound webhook goes to, as the plan has it.
pub(super) struct PlannedTarget {
    /// The connection. `None` for one event with no connection id.
    pub(super) conn: Option<ConnectionRow>,
    /// The facts of the shared-secret check of this target. `None` when the
    /// signature check of the integration covers the target.
    pub(super) facts: Option<SignatureFacts>,
    /// The decision for this target.
    pub(super) check: WebhookCheck,
}

impl PlannedTarget {
    /// Returns `true` when the webhook handlers of the syncs start for this
    /// target: a connection and a verified webhook. A handler gets only
    /// the body, with no unverified flag, and its records go to the product
    /// as provider data. So an unverified webhook starts no handler. Its
    /// forward event has `unverified: true`, and the product decides.
    pub(super) fn starts_handlers(&self) -> bool {
        self.conn.is_some() && self.check == WebhookCheck::Verified
    }
}

/// All the decisions about an inbound webhook, before San Mateo does
/// anything. [`SanMateo::receive_webhook`] carries out the plan and
/// [`SanMateo::explain_webhook`] shows it, so the two cannot differ.
pub(super) struct WebhookPlan {
    pub(super) row: IntegrationRow,
    pub(super) payload: Value,
    /// `true` when the body is JSON.
    pub(super) body_json: bool,
    /// The algorithm, the facts and the decision of the signature check of the integration.
    /// `None` when the provider has no signature config.
    pub(super) integration: Option<(SignatureAlgorithm, SignatureFacts, WebhookCheck)>,
    /// The reply to a URL check.
    pub(super) challenge: Option<String>,
    /// How San Mateo found the targets. `None` when it stopped before the
    /// routing.
    pub(super) routed_by: Option<RoutedBy>,
    /// The targets, in order. On a refusal, the last target is the one that
    /// failed.
    pub(super) targets: Vec<PlannedTarget>,
    pub(super) event_type: Option<String>,
    /// Set when the webhook tells of the end of an access.
    pub(super) end_event: Option<EndEvent>,
    /// `true` when the provider wants an empty 204 as the reply.
    pub(super) empty_reply: bool,
    /// The error that the webhook route gives. `None` when San Mateo takes
    /// the webhook.
    pub(super) refusal: Option<Error>,
}

impl WebhookPlan {
    /// What the webhook does to the access of a target. `None` when it does
    /// not tell of the end of an access.
    pub(super) fn access_end(&self, target: &PlannedTarget) -> Option<AccessEnd> {
        let conn = target.conn.as_ref()?;
        Some(self.end_event.as_ref()?.decide(conn, target.check))
    }
}

/// Returns the webhook secret of a connection.
fn connection_secret(conn: &ConnectionRow) -> Option<&str> {
    conn.metadata
        .get(inbound::SHARED_SECRET_METADATA)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Adds the checked targets to the plan. With a provider signature config,
/// the signature check of the integration covers each target. Else each target
/// gets its shared-secret check, and all are checked before any event goes
/// out. Returns `false` at the first refused target.
fn plan_targets(
    plan: &mut WebhookPlan,
    targets: Vec<ConnectionRow>,
    request: &InboundRequest,
    shared: Option<&WebhookSharedSecret>,
    allow: bool,
) -> bool {
    if let Some((_, _, check)) = plan.integration {
        plan.targets
            .extend(targets.into_iter().map(|c| PlannedTarget {
                conn: Some(c),
                facts: None,
                check,
            }));
        if plan.targets.is_empty() {
            plan.targets.push(PlannedTarget {
                conn: None,
                facts: None,
                check,
            });
        }
    } else {
        let conns: Vec<Option<ConnectionRow>> = if targets.is_empty() {
            vec![None]
        } else {
            targets.into_iter().map(Some).collect()
        };
        // Check all connections before any event goes out.
        for conn in conns {
            let secret = conn.as_ref().and_then(connection_secret);
            let facts = inbound::shared_secret_facts(shared, secret, request, &plan.payload);
            let check = decide(facts, allow);
            plan.targets.push(PlannedTarget {
                conn,
                facts: Some(facts),
                check,
            });
            if check == WebhookCheck::Reject {
                plan.refusal = Some(Error::WebhookRejected);
                return false;
            }
        }
    }
    true
}

impl SanMateo {
    /// Receives a webhook from a provider for one integration, as `POST
    /// /webhook/{env}/{key}`.
    ///
    /// The steps:
    ///
    /// 1. With a provider signature config, check the signature with the
    ///    webhook secret of the integration, or of the connection when the
    ///    config has `connection_secret`.
    /// 2. Answer a URL check of the provider.
    /// 3. Find the connections: the `connectionId` query parameter, else
    ///    the routing rules of the provider.
    /// 4. With no provider signature config, check the shared secret of each
    ///    connection (`webhookSecret` in its metadata).
    /// 5. When a verified webhook tells of an uninstall and the integration
    ///    has [`WEBHOOK_ENDS_ACCESS`](super::WEBHOOK_ENDS_ACCESS), stop the
    ///    refresh of each connection. Each one then needs a reconnect.
    /// 6. Send one `forward` event for each connection. For a verified
    ///    webhook, start the webhook handlers of the syncs that subscribe to
    ///    the event type. An unverified webhook starts no handler.
    ///
    /// [`policy::webhook_check`] makes each accept decision. A wrong or
    /// stale signature is always refused. A webhook with no signature or no
    /// secret goes through only when the integration allows unverified
    /// webhooks, and the event then has `unverified: true`. It starts no
    /// webhook handler.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownIntegration`], [`Error::UnknownConnection`] for an
    /// unknown `connectionId` after a signature check,
    /// [`Error::WebhookRejected`]. Store errors: then no `forward` event went
    /// out, and the provider can send the webhook again.
    pub async fn receive_webhook(
        &self,
        env: &str,
        key: &str,
        request: InboundRequest,
    ) -> Result<InboundReply> {
        let plan = self.plan_webhook(env, key, &request).await?;
        if let Some(e) = plan.refusal {
            return Err(e);
        }
        if let Some(reply) = plan.challenge {
            return Ok(InboundReply::Challenge(reply));
        }
        let WebhookPlan {
            row,
            mut payload,
            targets,
            event_type,
            end_event,
            empty_reply,
            ..
        } = plan;
        let mut report = InboundReport {
            event_type: event_type.clone(),
            empty_reply,
            ..InboundReport::default()
        };
        // Before any forward event: a store error then has no effect that a
        // second delivery repeats.
        if let Some(event) = &end_event {
            for target in &targets {
                if let Some(conn) = &target.conn
                    && self.end_access(conn, event, target.check).await?
                {
                    report.access_ended.push(conn.connection_id.clone());
                }
            }
        }
        let last = targets.len().saturating_sub(1);
        for (i, target) in targets.into_iter().enumerate() {
            let unverified = matches!(target.check, WebhookCheck::Unverified);
            let syncs = if target.starts_handlers() {
                self.webhook_syncs(&row.unique_key, event_type.as_deref())
            } else {
                Vec::new()
            };
            let conn = target.conn;
            report.unverified |= unverified;
            // The last use of the payload takes it. Each use before it gets
            // a copy.
            let uses_after = if i == last { syncs.len() } else { usize::MAX };
            self.spawn_webhook(
                env,
                conn.as_ref().and_then(|c| c.webhook_url_override.clone()),
                WebhookEvent::Forward(ForwardEvent {
                    provider: row.provider.clone(),
                    provider_config_key: row.unique_key.clone(),
                    connection_id: conn.as_ref().map(|c| c.connection_id.clone()),
                    payload: take_if_last(&mut payload, uses_after),
                    unverified,
                }),
            );
            let Some(conn) = conn else { continue };
            for (j, sync) in syncs.into_iter().enumerate() {
                let payload = take_if_last(&mut payload, uses_after.saturating_sub(j + 1));
                self.spawn_webhook_handler(env, &conn, sync, payload)
                    .await?;
                report.handlers += 1;
            }
            report.connections.push(conn.connection_id);
        }
        Ok(InboundReply::Accepted(report))
    }

    /// Returns the syncs of an integration that take the event type.
    pub(super) fn webhook_syncs(
        &self,
        integration: &str,
        event_type: Option<&str>,
    ) -> Vec<std::sync::Arc<dyn crate::functions::SyncFunction>> {
        self.registry()
            .syncs_for(integration)
            .into_iter()
            .filter(|sync| inbound::subscribed(&sync.webhook_subscriptions(), event_type))
            .collect()
    }

    /// Makes all the decisions about an inbound webhook. It sends nothing
    /// and writes nothing.
    ///
    /// # Errors
    ///
    /// An unknown environment or integration, store and decryption errors.
    /// A refused webhook is not an error: the plan has the refusal.
    pub(super) async fn plan_webhook(
        &self,
        env: &str,
        key: &str,
        request: &InboundRequest,
    ) -> Result<WebhookPlan> {
        self.environment(env)?;
        let row = self.integration_row(env, key).await?;
        let provider = self.catalog().require(&row.provider)?;
        let config = provider.inbound_webhook.clone().unwrap_or_default();
        // The body goes into a plain JSON value through the axum JSON
        // reader. A body that is not JSON is a string.
        let (payload, body_json) = axum::Json::<Value>::from_bytes(&request.body).map_or_else(
            |_| {
                (
                    Value::String(String::from_utf8_lossy(&request.body).into_owned()),
                    false,
                )
            },
            |axum::Json(v)| (v, true),
        );
        let now_ms = u64::try_from(self.now().timestamp_millis()).unwrap_or(0);
        let allow = row.allow_unverified_webhooks;
        let mut plan = WebhookPlan {
            row,
            payload,
            body_json,
            integration: None,
            challenge: None,
            routed_by: None,
            targets: Vec::new(),
            event_type: None,
            end_event: None,
            empty_reply: config.empty_reply,
            refusal: None,
        };

        let named = self.named_connection(env, &plan.row, request).await;
        if let Some(sig) = &config.signature {
            let own = match &named {
                Some(Ok(conn)) if sig.connection_secret => connection_secret(conn),
                _ => None,
            };
            let shared = match own {
                Some(_) => None,
                None => self.webhook_secret(&plan.row)?,
            };
            let secret = own.or_else(|| shared.as_ref().map(Secret::expose));
            let facts = inbound::signature_facts(sig, secret, request, &plan.payload, now_ms);
            let check = decide(facts, allow);
            plan.integration = Some((sig.algorithm, facts, check));
            if check == WebhookCheck::Reject {
                plan.refusal = Some(Error::WebhookRejected);
                return Ok(plan);
            }
        }
        if let Some(reply) = config
            .challenge
            .as_ref()
            .and_then(|c| inbound::challenge_reply(c, request, &plan.payload))
        {
            plan.challenge = Some(reply);
            return Ok(plan);
        }

        let (routed_by, found) = self
            .webhook_targets(env, &plan.row, &config, named, &plan.payload)
            .await;
        plan.routed_by = Some(routed_by);
        // With no signature, or with a secret for each connection, the caller
        // is not known yet: an unknown connection gives the same error as a
        // wrong secret, so the route does not tell which connection ids exist.
        let caller_known = config.signature.as_ref().is_some_and(|sig| {
            !sig.connection_secret
                || matches!(plan.integration, Some((_, _, WebhookCheck::Verified)))
        });
        let targets = match found {
            Err(Error::UnknownConnection(_)) if !caller_known => {
                plan.refusal = Some(Error::WebhookRejected);
                return Ok(plan);
            }
            Err(e @ Error::UnknownConnection(_)) => {
                plan.refusal = Some(e);
                return Ok(plan);
            }
            other => other?,
        };
        if !plan_targets(
            &mut plan,
            targets,
            request,
            config.shared_secret.as_ref(),
            allow,
        ) {
            return Ok(plan);
        }
        plan.event_type = inbound::event_type(config.event_type.as_ref(), request, &plan.payload);
        plan.end_event = EndEvent::of(
            &plan.row,
            &config,
            plan.event_type.as_deref(),
            &plan.payload,
        );
        Ok(plan)
    }

    /// Reads the connection that the query of an inbound webhook names.
    /// `None` when the query names no connection.
    async fn named_connection(
        &self,
        env: &str,
        row: &IntegrationRow,
        request: &InboundRequest,
    ) -> Option<Result<ConnectionRow>> {
        let id = CONNECTION_QUERY
            .iter()
            .find_map(|n| request.query(n))
            .filter(|id| !id.is_empty())?;
        let key = ConnectionKey::new(&row.unique_key, id);
        Some(self.connection_row(env, &key).await)
    }

    /// Finds the connections of an inbound webhook, and tells how. `named`
    /// is the connection of the query.
    async fn webhook_targets(
        &self,
        env: &str,
        row: &IntegrationRow,
        config: &InboundWebhook,
        named: Option<Result<ConnectionRow>>,
        payload: &Value,
    ) -> (RoutedBy, Result<Vec<ConnectionRow>>) {
        if let Some(conn) = named {
            return (RoutedBy::Query, conn.map(|c| vec![c]));
        }
        if let Some((route, value)) = inbound::routed_account(&config.routing, payload) {
            let filter = ConnectionFilter {
                provider_config_key: Some(row.unique_key.clone()),
                connection_config: Some((route.connection_config.clone(), value)),
                ..ConnectionFilter::default()
            };
            return (
                RoutedBy::Payload,
                self.inner.store.list_connections(env, &filter).await,
            );
        }
        (RoutedBy::None, Ok(Vec::new()))
    }
}
