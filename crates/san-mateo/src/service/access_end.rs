//! The end of an access that the provider tells of: a verified webhook that
//! says that the user removed the app. See ADR 0068.
//!
//! Without it, a token with no expiry looks healthy after an uninstall, and
//! a token that expires looks healthy until its next refresh fails.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use super::connections::CAS_TRIES;
use super::{SanMateo, invalid};
use crate::error::{Error, Result};
use crate::inbound;
use crate::policy::{self, WebhookCheck};
use crate::provider::InboundWebhook;
use crate::store::{ConnectionRow, IntegrationRow, config_value_matches};
use crate::webhook::{AuthEvent, AuthOperation, ErrorPayload, WebhookEvent};

/// The integration `custom` key that lets a verified provider webhook end
/// the access of a connection. The values are `true` and `false` (the
/// default). The `access_ended` rules of the provider name the webhooks.
pub const WEBHOOK_ENDS_ACCESS: &str = "webhook_ends_access";

/// The error type of the `auth` event for an access that ended.
const ENDED_CODE: &str = "provider_access_ended";

/// What a webhook that tells of an uninstall does to one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessEnd {
    /// The integration does not have [`WEBHOOK_ENDS_ACCESS`].
    Off,
    /// San Mateo did not verify the webhook.
    Unverified,
    /// The body does not name the account of the connection.
    OtherAccount,
    /// The connection changed at the time of the event or after it, or the
    /// body has no event time.
    Stale,
    /// The access ends. The connection needs a reconnect.
    Ends,
}

impl AccessEnd {
    /// The decision of a `policy::ACCESS_*` value.
    const fn of(code: u8) -> Self {
        match code {
            policy::ACCESS_ENDS => Self::Ends,
            policy::ACCESS_STALE => Self::Stale,
            policy::ACCESS_OTHER_ACCOUNT => Self::OtherAccount,
            policy::ACCESS_UNVERIFIED => Self::Unverified,
            _ => Self::Off,
        }
    }
}

/// Refuses a value of [`WEBHOOK_ENDS_ACCESS`] that is not `true` or `false`.
pub(super) fn check_custom(custom: &BTreeMap<String, String>) -> Result<()> {
    match custom.get(WEBHOOK_ENDS_ACCESS).map(String::as_str) {
        None | Some("true" | "false") => Ok(()),
        Some(_) => Err(invalid(format!(
            "custom {WEBHOOK_ENDS_ACCESS} must be \"true\" or \"false\""
        ))),
    }
}

/// How the body names the account of a webhook.
enum Account {
    /// The provider has no routing rule: only the webhook URL names the
    /// connection.
    NoRule,
    /// The provider has routing rules, and the body has no value for them.
    Missing,
    /// A connection config key and its value.
    Is(String, String),
}

/// The facts of a webhook that tells of an uninstall.
pub(super) struct EndEvent {
    enabled: bool,
    event: String,
    timed: bool,
    at_ms: Option<u64>,
    account: Account,
}

impl EndEvent {
    /// Returns the facts, or `None` when no rule of the provider matches.
    pub(super) fn of(
        row: &IntegrationRow,
        config: &InboundWebhook,
        event_type: Option<&str>,
        payload: &Value,
    ) -> Option<Self> {
        let rule = inbound::access_ended(&config.access_ended, event_type, payload)?;
        let account = match inbound::routed_account(&config.routing, payload) {
            Some((route, value)) => Account::Is(route.connection_config.clone(), value),
            None if config.routing.is_empty() => Account::NoRule,
            None => Account::Missing,
        };
        Some(Self {
            enabled: row.custom.get(WEBHOOK_ENDS_ACCESS).map(String::as_str) == Some("true"),
            event: rule.event.clone(),
            timed: rule.time_pointer.is_some(),
            at_ms: inbound::access_ended_ms(rule, payload),
            account,
        })
    }

    /// Decides for one connection.
    pub(super) fn decide(&self, conn: &ConnectionRow, check: WebhookCheck) -> AccessEnd {
        let same_account = match &self.account {
            Account::NoRule => true,
            Account::Missing => false,
            Account::Is(key, value) => config_value_matches(&conn.connection_config, key, value),
        };
        AccessEnd::of(policy::access_end_check(
            self.enabled,
            check == WebhookCheck::Verified,
            same_account,
            self.timed,
            self.at_ms.is_some(),
            self.at_ms.unwrap_or(0),
            crate::clock::to_ms(conn.updated_at),
        ))
    }
}

impl SanMateo {
    /// Ends the access of `planned`, the row that the webhook plan read:
    /// refresh stops, and the product gets an `auth` event. Returns `false`
    /// when there is nothing to end: refresh stopped before, the connection
    /// is gone, or a reconnect came between the plan and this write.
    pub(super) async fn end_access(
        &self,
        planned: &ConnectionRow,
        event: &EndEvent,
        check: WebhookCheck,
    ) -> Result<bool> {
        let (env, key) = (&planned.environment, planned.key());
        let mut row = planned.clone();
        for _ in 0..CAS_TRIES {
            // Decide again for each row: a reconnect must not lose.
            if row.refresh_exhausted || event.decide(&row, check) != AccessEnd::Ends {
                return Ok(false);
            }
            row.refresh_exhausted = true;
            row.refresh_attempts = policy::MAX_FAILED_REFRESH_DAYS;
            row.last_refresh_failure = Some(self.now());
            if let Some(stored) = self.inner.store.update_connection(&row).await? {
                self.send_access_ended(stored, &event.event)?;
                return Ok(true);
            }
            row = match self.connection_row(env, &key).await {
                Err(Error::UnknownConnection(_)) => return Ok(false),
                other => other?,
            };
        }
        Err(Error::Store(
            "the connection changed too often during a write".to_owned(),
        ))
    }

    /// Sends the `auth` event of a failed refresh, so a product that takes
    /// these events now needs no new code.
    fn send_access_ended(&self, row: ConnectionRow, event: &str) -> Result<()> {
        let provider = self.catalog().require(&row.provider)?;
        self.spawn_webhook(
            &row.environment,
            row.webhook_url_override,
            WebhookEvent::Auth(AuthEvent {
                connection_id: row.connection_id,
                provider_config_key: row.provider_config_key,
                provider: row.provider,
                auth_mode: provider.auth_mode.as_str().to_owned(),
                environment: row.environment.clone(),
                operation: AuthOperation::Refresh,
                success: false,
                error: Some(ErrorPayload {
                    kind: ENDED_CODE.to_owned(),
                    description: format!(
                        "the provider says that the access ended (webhook event {event})"
                    ),
                }),
                tags: row.tags,
                end_user: row.end_user,
            }),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use chrono::Duration;
    use serde_json::json;

    use crate::clock::ManualClock;
    use crate::store::{MemoryStore, Store as _};
    use crate::{
        Catalog, ConnectionKey, Credentials, EnvironmentConfig, ImportConnection, KeyRing,
        MemoryTransport, NewIntegration, Secret,
    };

    const CATALOG: &str =
        "chat:\n    auth_mode: API_KEY\n    proxy:\n        base_url: https://chat.example.com\n";

    fn event(at_ms: Option<u64>) -> EndEvent {
        EndEvent {
            enabled: true,
            event: "app_uninstalled".to_owned(),
            timed: true,
            at_ms,
            account: Account::Is("team.id".to_owned(), "T1".to_owned()),
        }
    }

    async fn import(san: &SanMateo) -> ConnectionRow {
        let Value::Object(connection_config) = json!({"team.id": "T1"}) else {
            unreachable!()
        };
        san.import_connection(
            "dev",
            ImportConnection {
                connection_id: Some("c1".to_owned()),
                provider_config_key: "chat".to_owned(),
                credentials: Credentials::ApiKey {
                    api_key: "k".into(),
                },
                connection_config,
                metadata: serde_json::Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
        san.connection_row("dev", &ConnectionKey::new("chat", "c1"))
            .await
            .unwrap()
    }

    /// Between the plan and the write, another write can change the row.
    #[tokio::test]
    async fn a_write_after_the_plan_is_decided_again() {
        let clock = Arc::new(ManualClock::new(crate::clock::from_ms(1_000_000)));
        let store = Arc::new(MemoryStore::new());
        let san = SanMateo::builder()
            .server_url("https://sm.example.com")
            .environment(EnvironmentConfig::new(
                "dev",
                rand::random::<u128>().to_string(),
            ))
            .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
            .store(store.clone())
            .key_ring(KeyRing::new("k1", rand::random()).unwrap())
            .transport(Arc::new(MemoryTransport::new()))
            .clock(clock.clone())
            .build()
            .unwrap();
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: "chat".to_owned(),
                provider: "chat".to_owned(),
                client_secret: None::<Secret>,
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
        let planned = import(&san).await;
        let uninstall = event(Some(1_005_000));
        let verified = WebhookCheck::Verified;

        // A reconnect after the event wins.
        clock.advance(Duration::seconds(10));
        let fresh = import(&san).await;
        assert!(
            !san.end_access(&planned, &uninstall, verified)
                .await
                .unwrap()
        );
        let key = ConnectionKey::new("chat", "c1");
        let row = san.connection_row("dev", &key).await.unwrap();
        assert!(!row.refresh_exhausted);

        // A write that keeps the row older than the event does not win.
        let later = event(Some(1_020_000));
        let mut touched = fresh.clone();
        touched.refresh_attempts = 1;
        store.update_connection(&touched).await.unwrap().unwrap();
        assert!(san.end_access(&fresh, &later, verified).await.unwrap());
        let row = san.connection_row("dev", &key).await.unwrap();
        assert!(row.refresh_exhausted);

        // A connection that is gone has no access to end.
        store.delete_connection("dev", "chat", "c1").await.unwrap();
        assert!(!san.end_access(&fresh, &later, verified).await.unwrap());
    }
}
