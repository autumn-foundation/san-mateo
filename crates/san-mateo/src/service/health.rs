//! The health of the connections of an environment: which connections need
//! a reconnect, a refresh or a review, worst first. A read only. See ADR
//! 0033.
//!
//! The report reads only the refresh columns of each row. It opens no
//! credentials and calls no provider.

use chrono::{DateTime, Duration, Utc};

use super::SanMateo;
use crate::clock::to_ms;
use crate::error::Result;
use crate::policy::{self, MAX_FAILED_REFRESH_DAYS};
use crate::store::{ConnectionFilter, ConnectionRow};

/// The default idle time: 30 days with no read of the credentials.
pub const DEFAULT_IDLE_DAYS: u32 = 30;

/// The largest idle time: 100 years.
pub const MAX_IDLE_DAYS: u32 = 36_500;

/// What [`SanMateo::connection_health`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthQuery {
    /// Only the connections of this integration.
    pub provider_config_key: Option<String>,
    /// A connection that no caller read for this time is idle. `None`
    /// turns the idle check off. Default: [`DEFAULT_IDLE_DAYS`].
    pub idle_after: Option<Duration>,
}

impl Default for HealthQuery {
    fn default() -> Self {
        Self {
            provider_config_key: None,
            idle_after: Some(Duration::days(i64::from(DEFAULT_IDLE_DAYS))),
        }
    }
}

/// The health state of one connection, from the best to the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HealthState {
    /// No problem found.
    Healthy,
    /// No caller read the credentials for the idle time.
    Idle,
    /// The stored token is expired, and a refresh can renew it. The next
    /// read refreshes it.
    Expired,
    /// A refresh failed, and no refresh worked after it.
    Failing,
    /// The stored token is expired, and no refresh can renew it, for example
    /// with no refresh token. The end user must connect again.
    Lapsed,
    /// Refresh stopped. The end user must connect again.
    Exhausted,
}

impl HealthState {
    /// The state of a `policy::HEALTH_*` value.
    const fn of(code: u8) -> Self {
        match code {
            policy::HEALTH_IDLE => Self::Idle,
            policy::HEALTH_EXPIRED => Self::Expired,
            policy::HEALTH_FAILING => Self::Failing,
            policy::HEALTH_LAPSED => Self::Lapsed,
            policy::HEALTH_EXHAUSTED => Self::Exhausted,
            _ => Self::Healthy,
        }
    }

    /// The name of the state in the JSON reply.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Idle => "idle",
            Self::Expired => "expired",
            Self::Failing => "failing",
            Self::Lapsed => "lapsed",
            Self::Exhausted => "exhausted",
        }
    }

    /// The step that the state asks for: `reconnect` (make a reconnect
    /// session), `watch` (refresh fails; reconnect before the days left go
    /// to zero), `refresh` (read the connection, or run the refresh sweep),
    /// `review` (find out if the app still uses the connection), or `none`.
    #[must_use]
    pub const fn next_step(self) -> &'static str {
        match self {
            Self::Healthy => "none",
            Self::Idle => "review",
            Self::Expired => "refresh",
            Self::Failing => "watch",
            Self::Lapsed | Self::Exhausted => "reconnect",
        }
    }
}

/// One connection that is not healthy. It holds no credential value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionHealthItem {
    /// The connection id.
    pub connection_id: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The provider name.
    pub provider: String,
    /// The health state.
    pub state: HealthState,
    /// The number of days with a failed refresh.
    pub refresh_attempts: u32,
    /// The number of more days with a failed refresh that make the
    /// connection exhausted.
    pub failure_days_left: u32,
    /// The expiry of the stored token.
    pub credentials_expires_at: Option<DateTime<Utc>>,
    /// The last time a caller read the credentials.
    pub last_fetched_at: Option<DateTime<Utc>>,
    /// The last successful refresh.
    pub last_refresh_success: Option<DateTime<Utc>>,
    /// The last failed refresh.
    pub last_refresh_failure: Option<DateTime<Utc>>,
}

/// The number of connections in each state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HealthCounts {
    /// Healthy connections.
    pub healthy: u64,
    /// Idle connections.
    pub idle: u64,
    /// Connections with an expired token that a refresh can renew.
    pub expired: u64,
    /// Connections with a failed refresh.
    pub failing: u64,
    /// Connections with an expired token that no refresh can renew.
    pub lapsed: u64,
    /// Connections whose refresh stopped.
    pub exhausted: u64,
}

impl HealthCounts {
    const fn add(&mut self, state: HealthState) {
        let n = match state {
            HealthState::Healthy => &mut self.healthy,
            HealthState::Idle => &mut self.idle,
            HealthState::Expired => &mut self.expired,
            HealthState::Failing => &mut self.failing,
            HealthState::Lapsed => &mut self.lapsed,
            HealthState::Exhausted => &mut self.exhausted,
        };
        *n = n.saturating_add(1);
    }
}

/// The health report of an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionHealth {
    /// The time of the report.
    pub checked_at: DateTime<Utc>,
    /// The idle time of the report, or `None` when the idle check is off.
    pub idle_after: Option<Duration>,
    /// The number of connections in each state.
    pub counts: HealthCounts,
    /// The connections that are not healthy: the worst state first, then
    /// the fewest failure days left, then the connection id.
    pub attention: Vec<ConnectionHealthItem>,
}

impl SanMateo {
    /// Gives the health of each connection of the environment `env`.
    ///
    /// The state of a connection is the worst of these facts
    /// ([`policy::connection_health`]): refresh stopped (exhausted), the
    /// stored token is expired and no refresh can renew it (lapsed), a
    /// refresh failed (failing), the stored token is expired (expired), no
    /// caller read the credentials for the idle time (idle). For a
    /// connection that no caller read, the idle time starts at its
    /// creation. It writes nothing, opens no credentials and calls no
    /// provider.
    ///
    /// [`ConnectionRow::refreshable`] tells if a refresh can renew the
    /// token. A row from before that column can show as expired until the
    /// refresh sweep corrects it.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for an unknown environment. Store errors.
    pub async fn connection_health(
        &self,
        env: &str,
        query: &HealthQuery,
    ) -> Result<ConnectionHealth> {
        self.environment(env)?;
        let filter = ConnectionFilter {
            provider_config_key: query.provider_config_key.clone(),
            ..ConnectionFilter::default()
        };
        let rows = self.inner.store.list_connections(env, &filter).await?;
        let now = self.now();
        let mut counts = HealthCounts::default();
        let mut attention = Vec::new();
        for row in rows {
            let state = health_state(&row, now, query.idle_after);
            counts.add(state);
            if state != HealthState::Healthy {
                attention.push(item(row, state));
            }
        }
        attention.sort_by(|a, b| {
            b.state
                .cmp(&a.state)
                .then(a.failure_days_left.cmp(&b.failure_days_left))
                .then_with(|| a.connection_id.cmp(&b.connection_id))
        });
        Ok(ConnectionHealth {
            checked_at: now,
            idle_after: query.idle_after,
            counts,
            attention,
        })
    }
}

/// Returns the health state of one row at `now`.
fn health_state(
    row: &ConnectionRow,
    now: DateTime<Utc>,
    idle_after: Option<Duration>,
) -> HealthState {
    let expired = row
        .credentials_expires_at
        .is_some_and(|t| policy::token_expired(to_ms(now), to_ms(t), 0));
    let last_use = row.last_fetched_at.unwrap_or(row.created_at);
    let idle = idle_after.is_some_and(|d| now - last_use >= d);
    HealthState::of(policy::connection_health(
        row.refresh_exhausted,
        row.refresh_attempts,
        expired,
        row.refreshable,
        idle,
    ))
}

fn item(row: ConnectionRow, state: HealthState) -> ConnectionHealthItem {
    ConnectionHealthItem {
        failure_days_left: policy::failure_days_left(row.refresh_attempts, MAX_FAILED_REFRESH_DAYS),
        connection_id: row.connection_id,
        provider_config_key: row.provider_config_key,
        provider: row.provider,
        state,
        refresh_attempts: row.refresh_attempts,
        credentials_expires_at: row.credentials_expires_at,
        last_fetched_at: row.last_fetched_at,
        last_refresh_success: row.last_refresh_success,
        last_refresh_failure: row.last_refresh_failure,
    }
}
