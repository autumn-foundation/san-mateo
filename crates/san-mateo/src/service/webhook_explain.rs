//! Webhook explain: what San Mateo would do with an inbound provider
//! webhook, with no forward and no handler. See ADR 0035.
//!
//! The explain shows the plan that [`SanMateo::receive_webhook`] carries
//! out, so the two cannot differ. It shows only the facts of each check
//! (is a secret set, is a signature present, does it match, is it fresh),
//! never a secret or a signature.

use serde::Serialize;

use super::SanMateo;
use super::access_end::AccessEnd;
use super::explain::ExplainRefusal;
use super::inbound::RoutedBy;
use crate::error::Result;
use crate::inbound::{InboundRequest, SignatureFacts};
use crate::policy::WebhookCheck;
use crate::provider::SignatureAlgorithm;

/// The result of an inbound webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookOutcome {
    /// San Mateo sends the forward events and starts the handlers.
    Accepted,
    /// The webhook is a URL check. San Mateo sends back the challenge.
    Challenge,
    /// San Mateo refuses the webhook and sends nothing.
    Rejected,
}

/// The kind of signature check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureMode {
    /// An HMAC-SHA256 signature. The key is the webhook secret of the
    /// integration, or of the connection when the provider config says so.
    Hmac,
    /// An Ed25519 signature. The webhook secret is the public key.
    Ed25519,
    /// The `webhookSecret` of the connection metadata, in a header or the
    /// query.
    SharedSecret,
}

impl From<SignatureAlgorithm> for SignatureMode {
    fn from(a: SignatureAlgorithm) -> Self {
        match a {
            SignatureAlgorithm::HmacSha256 => Self::Hmac,
            SignatureAlgorithm::Ed25519 => Self::Ed25519,
        }
    }
}

/// The decision of one signature check: [`WebhookCheck`] as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckVerdict {
    /// The signature matches. Forward.
    Verified,
    /// No signature or no secret, and the integration allows unverified
    /// webhooks. Forward with the unverified flag.
    Unverified,
    /// Refuse the webhook.
    Reject,
}

impl From<WebhookCheck> for CheckVerdict {
    fn from(c: WebhookCheck) -> Self {
        match c {
            WebhookCheck::Verified => Self::Verified,
            WebhookCheck::Unverified => Self::Unverified,
            WebhookCheck::Reject => Self::Reject,
        }
    }
}

/// The facts and the decision of one signature check.
#[allow(clippy::struct_excessive_bools)] // One field for each policy input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureExplain {
    /// The kind of check.
    pub mode: SignatureMode,
    /// A secret is set.
    pub secret_set: bool,
    /// The request has a signature.
    pub signature_present: bool,
    /// The signature matches.
    pub signature_valid: bool,
    /// The send time is in the tolerance, or the provider sends no time.
    pub fresh: bool,
    /// The decision of [`crate::policy::webhook_check`].
    pub check: CheckVerdict,
}

impl SignatureExplain {
    fn new(mode: SignatureMode, facts: SignatureFacts, check: WebhookCheck) -> Self {
        Self {
            mode,
            secret_set: facts.secret_set,
            signature_present: facts.signature_present,
            signature_valid: facts.signature_valid,
            fresh: facts.fresh,
            check: check.into(),
        }
    }
}

/// One connection that the webhook goes to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetExplain {
    /// The connection id. `None` for one event with no connection id.
    pub connection_id: Option<String>,
    /// The shared-secret check of this connection. `None` when the
    /// signature check of the integration covers it.
    pub check: Option<SignatureExplain>,
    /// `true` when the forward event has `unverified: true`.
    pub unverified: bool,
    /// The syncs whose webhook handler starts for this connection. Empty
    /// for an unverified webhook: it starts no handler.
    pub handlers: Vec<String>,
    /// `true` when the forward event goes to the webhook URL of the
    /// connection, not of the environment.
    pub url_override: bool,
    /// What the webhook does to the access of this connection. `None` when
    /// it does not tell of an uninstall.
    pub access_end: Option<AccessEnd>,
}

/// What San Mateo would do with an inbound webhook. See
/// [`SanMateo::explain_webhook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebhookExplain {
    /// The result.
    pub outcome: WebhookOutcome,
    /// The error that the webhook route gives. `None` unless `rejected`.
    pub refusal: Option<ExplainRefusal>,
    /// The reply to a URL check. `None` unless `challenge`.
    pub challenge: Option<String>,
    /// The signature check of the integration. `None` when the provider has no
    /// signature config.
    pub signature: Option<SignatureExplain>,
    /// How San Mateo found the connections. `None` when it stopped before
    /// this step.
    pub routed_by: Option<RoutedBy>,
    /// The connections, in order. For a refusal at a shared-secret check,
    /// the last one is the connection that failed.
    pub connections: Vec<TargetExplain>,
    /// The event type, when the provider config tells where it is and San
    /// Mateo takes the webhook.
    pub event_type: Option<String>,
    /// `true` when the body is JSON. A body that is not JSON goes as a
    /// string payload.
    pub body_json: bool,
}

impl SanMateo {
    /// Explains an inbound webhook: the signature facts, the URL check, the
    /// routing, the connections, the event type and the handlers.
    ///
    /// It uses the same plan as [`SanMateo::receive_webhook`]. It sends no
    /// forward event, starts no handler and writes nothing.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownIntegration`], an unknown environment, store
    /// and decryption errors. A webhook that San Mateo refuses is not an
    /// error: the explain has `rejected` and the refusal.
    pub async fn explain_webhook(
        &self,
        env: &str,
        key: &str,
        request: &InboundRequest,
    ) -> Result<WebhookExplain> {
        let plan = self.plan_webhook(env, key, request).await?;
        let outcome = if plan.refusal.is_some() {
            WebhookOutcome::Rejected
        } else if plan.challenge.is_some() {
            WebhookOutcome::Challenge
        } else {
            WebhookOutcome::Accepted
        };
        let accepted = outcome == WebhookOutcome::Accepted;
        let connections = plan
            .targets
            .iter()
            .map(|t| {
                let handlers = if accepted && t.starts_handlers() {
                    self.webhook_syncs(&plan.row.unique_key, plan.event_type.as_deref())
                        .iter()
                        .map(|s| s.spec().name)
                        .collect()
                } else {
                    Vec::new()
                };
                TargetExplain {
                    connection_id: t.conn.as_ref().map(|c| c.connection_id.clone()),
                    check: t
                        .facts
                        .map(|f| SignatureExplain::new(SignatureMode::SharedSecret, f, t.check)),
                    unverified: t.check == WebhookCheck::Unverified,
                    handlers,
                    url_override: t
                        .conn
                        .as_ref()
                        .is_some_and(|c| c.webhook_url_override.is_some()),
                    access_end: plan.access_end(t),
                }
            })
            .collect();
        Ok(WebhookExplain {
            outcome,
            refusal: plan.refusal.as_ref().map(|e| ExplainRefusal {
                code: e.code().to_owned(),
                message: e.to_string(),
            }),
            challenge: plan.challenge,
            signature: plan
                .integration
                .map(|(a, f, c)| SignatureExplain::new(a.into(), f, c)),
            routed_by: plan.routed_by,
            connections,
            event_type: plan.event_type,
            body_json: plan.body_json,
        })
    }
}
