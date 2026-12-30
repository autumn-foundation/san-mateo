//! A Microsoft Graph change notification subscription that stays alive.
//!
//! Graph ends each subscription after a time: 1 hour to 30 days, by
//! resource. [`GraphSubscription`] is a sync that makes the subscription of
//! a connection, renews it on a schedule, and acts on the lifecycle
//! notifications of Graph. See ADR 0063.

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::functions::{SyncContext, SyncFunction, SyncSpec};
use crate::inbound::SHARED_SECRET_METADATA;
use crate::proxy::{ProxyRequest, ProxyResponse};
use crate::template::encode_component;

const SUBSCRIPTIONS: &str = "/v1.0/subscriptions";
/// The default lifetime: two days. It is in the limit of most resources.
const DEFAULT_LIFETIME: Duration = Duration::from_secs(2 * 24 * 3600);
/// The largest `clientState` that Graph takes.
const MAX_CLIENT_STATE: usize = 128;
/// The purpose of the keyed hash of a subscription request.
const HASH_PURPOSE: &str = "graph-subscription";

/// Keeps one Microsoft Graph subscription alive for each connection.
///
/// Register one for each Graph resource. The notifications come to
/// `POST /webhook/{env}/{key}?connectionId=...`. San Mateo checks their
/// `clientState` against the `webhookSecret` of the connection metadata, so
/// set that metadata value first: a random text of at most 128 characters.
/// The `forward` event and the webhook handlers of your syncs get the
/// notifications.
///
/// ```
/// use san_mateo::{GraphSubscription, Registry};
///
/// let registry = Registry::new().sync(GraphSubscription::new(
///     "microsoft",
///     "me/messages",
///     "created,updated",
/// ));
/// assert_eq!(registry.syncs().len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphSubscription {
    name: String,
    integration: String,
    resource: String,
    change_type: String,
    lifetime: Duration,
}

/// What the checkpoint of the sync holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Saved {
    id: String,
    expires_at: DateTime<Utc>,
    /// The keyed hash of the request. A changed request needs a new
    /// subscription.
    request: String,
}

impl GraphSubscription {
    /// Subscribes the connections of `integration` to `resource`, for
    /// example `me/messages`. `change_type` is a comma list of `created`,
    /// `updated` and `deleted`. The sync name comes from the
    /// resource: `graph-me-messages`.
    #[must_use]
    pub fn new(
        integration: impl Into<String>,
        resource: impl Into<String>,
        change_type: impl Into<String>,
    ) -> Self {
        let resource = resource.into();
        Self {
            name: format!(
                "graph-{}",
                resource.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
            ),
            integration: integration.into(),
            resource,
            change_type: change_type.into(),
            lifetime: DEFAULT_LIFETIME,
        }
    }

    /// Sets the sync name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the lifetime of the subscription. Default two days. It must be
    /// in the limit of the resource, for example 1 hour for `presence`. The
    /// sync runs four times in each lifetime and renews in the second half.
    #[must_use]
    pub const fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    fn expiry(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>> {
        chrono::Duration::from_std(self.lifetime)
            .ok()
            .and_then(|d| now.checked_add_signed(d))
            .ok_or_else(|| Error::Function("the subscription lifetime is too long".to_owned()))
    }

    /// The request that makes the subscription, with no expiry.
    async fn request(&self, ctx: &SyncContext) -> Result<Value> {
        let metadata = ctx.metadata().await?;
        let state = metadata
            .get(SHARED_SECRET_METADATA)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.chars().count() <= MAX_CLIENT_STATE)
            .ok_or_else(|| {
                Error::Function(format!(
                    "set {SHARED_SECRET_METADATA} in the connection metadata: 1 to {MAX_CLIENT_STATE} characters"
                ))
            })?;
        let key = ctx.connection();
        let url = format!(
            "{}?connectionId={}",
            ctx.san
                .inbound_webhook_url(ctx.environment(), &key.provider_config_key),
            encode_component(&key.connection_id),
        );
        Ok(json!({
            "changeType": self.change_type,
            "resource": self.resource,
            "notificationUrl": url,
            "lifecycleNotificationUrl": url,
            "clientState": state,
        }))
    }

    async fn create(&self, ctx: &SyncContext, mut request: Value, hash: String) -> Result<()> {
        request["expirationDateTime"] = json!(rfc3339(self.expiry(ctx.san.now())?));
        let reply = ctx
            .proxy(ProxyRequest::new("POST", SUBSCRIPTIONS).json(&request))
            .await?;
        let made: Subscription = success(&reply)?.json()?;
        save(ctx, &made.id, made.expires_at, hash).await
    }

    /// Moves the end of the subscription. Returns `false` when Graph does
    /// not have it.
    async fn renew(&self, ctx: &SyncContext, saved: &Saved) -> Result<bool> {
        let body = json!({ "expirationDateTime": rfc3339(self.expiry(ctx.san.now())?) });
        let reply = ctx
            .proxy(ProxyRequest::new("PATCH", path(&saved.id)).json(&body))
            .await?;
        if reply.status == 404 {
            return Ok(false);
        }
        let renewed: Subscription = success(&reply)?.json()?;
        save(ctx, &saved.id, renewed.expires_at, saved.request.clone()).await?;
        Ok(true)
    }

    /// Makes the subscription good: new, renewed or as it is. `renew` asks
    /// for a renewal before the second half of the lifetime.
    async fn ensure(&self, ctx: &SyncContext, renew: bool) -> Result<()> {
        let request = self.request(ctx).await?;
        let hash = ctx
            .san
            .inner
            .keys
            .keyed_hash(HASH_PURPOSE, request.to_string().as_bytes());
        // A checkpoint that does not parse counts as no subscription.
        let saved: Option<Saved> = ctx
            .get_checkpoint()
            .await?
            .and_then(|v| serde_json::from_value(v).ok());
        let Some(saved) = saved else {
            return self.create(ctx, request, hash).await;
        };
        if saved.request != hash {
            // The new subscription comes first, so no change is missed. Until
            // the delete, a change can come two times.
            self.create(ctx, request, hash).await?;
            let old = ctx
                .proxy(ProxyRequest::new("DELETE", path(&saved.id)))
                .await?;
            return if old.status == 404 {
                Ok(())
            } else {
                success(&old).map(|_| ())
            };
        }
        let left = (saved.expires_at - ctx.san.now())
            .to_std()
            .unwrap_or_default();
        if !renew && left > self.lifetime / 2 {
            return Ok(());
        }
        if self.renew(ctx, &saved).await? {
            return Ok(());
        }
        self.create(ctx, request, hash).await
    }
}

/// The parts of a Graph subscription that the sync reads.
#[derive(Deserialize)]
struct Subscription {
    id: String,
    #[serde(rename = "expirationDateTime")]
    expires_at: DateTime<Utc>,
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn path(id: &str) -> String {
    format!("{SUBSCRIPTIONS}/{}", encode_component(id))
}

/// Fails on a status that is not 2xx. The error has no body: the reply of
/// Graph can repeat the request.
fn success(reply: &ProxyResponse) -> Result<&ProxyResponse> {
    if (200..300).contains(&reply.status) {
        Ok(reply)
    } else {
        Err(Error::Function(format!(
            "Microsoft Graph replied {} to a subscription call",
            reply.status
        )))
    }
}

async fn save(
    ctx: &SyncContext,
    id: &str,
    expires_at: DateTime<Utc>,
    request: String,
) -> Result<()> {
    let saved = Saved {
        id: id.to_owned(),
        expires_at,
        request,
    };
    let value = serde_json::to_value(saved).map_err(|e| Error::Internal(e.to_string()))?;
    ctx.save_checkpoint(value).await
}

#[async_trait]
impl SyncFunction for GraphSubscription {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: self.name.clone(),
            integration: self.integration.clone(),
            models: Vec::new(),
            frequency: self.lifetime / 4,
            auto_start: true,
        }
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        self.ensure(ctx, false).await
    }

    fn webhook_subscriptions(&self) -> Vec<String> {
        vec!["*".to_owned()]
    }

    /// Acts on the lifecycle notifications of this subscription. Change
    /// notifications and the notifications of other subscriptions do
    /// nothing here.
    async fn on_webhook(&self, ctx: &SyncContext, payload: Value) -> Result<()> {
        let Some(saved) = ctx
            .get_checkpoint()
            .await?
            .and_then(|v| serde_json::from_value::<Saved>(v).ok())
        else {
            return Ok(());
        };
        let events: Vec<&str> = payload
            .get("value")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| item["subscriptionId"] == saved.id.as_str())
            .filter_map(|item| item["lifecycleEvent"].as_str())
            .collect();
        if events.contains(&"subscriptionRemoved") {
            ctx.clear_checkpoint().await?;
            return self.ensure(ctx, false).await;
        }
        if events.contains(&"reauthorizationRequired") {
            return self.ensure(ctx, true).await;
        }
        Ok(())
    }
}
