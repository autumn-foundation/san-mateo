//! The health of the integrations of an environment: does a failure come
//! from one connection, or from the provider or the app? A read only. See
//! ADR 0070.
//!
//! The report reads the newest entries of the grant call log. It opens no
//! credentials and calls no provider.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use super::grants::TOOL_CALL_METHOD;
use super::{SanMateo, check_runway_window};
use crate::clock::to_ms;
use crate::error::Result;
use crate::policy::{
    FAULT_MOST, FAULT_NONE, FAULT_SOME, GRANT_ALLOW, REPLY_RATE_LIMITED, REPLY_SERVER_ERROR,
    REPLY_UNAUTHORIZED, fault_scope, reply_class,
};
use crate::store::GrantCallRow;

/// The most entries of the call log that one report reads.
pub const MAX_HEALTH_CALLS: u32 = 5_000;
/// The most connections that the report names for one fault.
pub const MAX_FAULT_CONNECTIONS: usize = 20;

/// What the newest reply of a connection tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrationFaultKind {
    /// The provider refused the credentials (401).
    Unauthorized,
    /// The provider asked for fewer calls (429).
    RateLimited,
    /// The provider failed (5xx).
    ServerError,
}

impl IntegrationFaultKind {
    /// Each fault with its `policy::REPLY_*` class.
    const ALL: [(Self, u8); 3] = [
        (Self::Unauthorized, REPLY_UNAUTHORIZED),
        (Self::RateLimited, REPLY_RATE_LIMITED),
        (Self::ServerError, REPLY_SERVER_ERROR),
    ];

    /// The name in the JSON reply.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::RateLimited => "rate_limited",
            Self::ServerError => "server_error",
        }
    }
}

/// How many of the connections have a fault, from the narrowest to the
/// widest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FaultScope {
    /// Only one connection made calls, so there is nothing to compare.
    Unsure,
    /// Some connections have the fault, and at least as many do not.
    Some,
    /// Most of two or more connections have the fault.
    Most,
}

impl FaultScope {
    /// The scope of a `policy::FAULT_*` value. `None`: no fault.
    const fn of(code: u8) -> Option<Self> {
        match code {
            FAULT_NONE => None,
            FAULT_SOME => Some(Self::Some),
            FAULT_MOST => Some(Self::Most),
            _ => Some(Self::Unsure),
        }
    }

    /// The name in the JSON reply.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsure => "unsure",
            Self::Some => "some",
            Self::Most => "most",
        }
    }
}

/// A connection whose newest reply is a fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultyConnection {
    /// The connection id.
    pub connection_id: String,
    /// The HTTP status of the newest reply.
    pub status: u16,
    /// The start of that call.
    pub at: DateTime<Utc>,
}

/// One fault of an integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationFault {
    /// The fault.
    pub kind: IntegrationFaultKind,
    /// How many of the connections have it.
    pub scope: FaultScope,
    /// The number of connections with the fault.
    pub count: usize,
    /// The first [`MAX_FAULT_CONNECTIONS`] of them, by connection id.
    pub connections: Vec<FaultyConnection>,
}

impl IntegrationFault {
    /// The step that the fault asks for:
    ///
    /// - `reconnect`: the provider refuses these connections and accepts
    ///   others. Make a reconnect session for each.
    /// - `check_integration`: the provider refuses most connections. Look at
    ///   the app at the provider. A reconnect of each user does not help.
    /// - `check_connection`: run the check of ADR 0062 on the connection.
    /// - `slow_down`: send fewer calls.
    /// - `wait`: the provider fails. Try again later.
    /// - `review_calls`: the provider fails only for these connections. Look
    ///   at their calls in the log.
    #[must_use]
    pub const fn next_step(&self) -> &'static str {
        match (self.kind, self.scope) {
            (IntegrationFaultKind::Unauthorized, FaultScope::Unsure) => "check_connection",
            (IntegrationFaultKind::Unauthorized, FaultScope::Some) => "reconnect",
            (IntegrationFaultKind::Unauthorized, FaultScope::Most) => "check_integration",
            (IntegrationFaultKind::RateLimited, _) => "slow_down",
            (IntegrationFaultKind::ServerError, FaultScope::Some) => "review_calls",
            (IntegrationFaultKind::ServerError, _) => "wait",
        }
    }
}

/// The health of one integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationHealthItem {
    /// The integration key.
    pub provider_config_key: String,
    /// The number of connections with a reply in the window.
    pub connections: usize,
    /// The number of replies of the provider in the window.
    pub replies: u64,
    /// The number of calls with no final reply: a network failure, or a
    /// caller that went away. The log does not tell the two apart, so they
    /// make no fault.
    pub no_reply: u64,
    /// The faults: the widest scope first, then the most connections. Empty
    /// when the newest reply of each connection is an answer.
    pub faults: Vec<IntegrationFault>,
}

/// The health of the integrations of an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationHealth {
    /// The time of the report.
    pub checked_at: DateTime<Utc>,
    /// The window of the report, in milliseconds.
    pub window_ms: u64,
    /// `false` when the call log has more entries in the window than the
    /// report reads ([`MAX_HEALTH_CALLS`]). The report then tells only about
    /// the newest ones.
    pub complete: bool,
    /// The integrations with a call in the window: the widest fault first,
    /// then the integration key.
    pub integrations: Vec<IntegrationHealthItem>,
}

/// The calls of one integration in the window.
#[derive(Default)]
struct Seen {
    /// The newest reply of each connection.
    newest: BTreeMap<String, (u16, DateTime<Utc>)>,
    replies: u64,
    no_reply: u64,
}

impl Seen {
    fn into_item(self, provider_config_key: String) -> IntegrationHealthItem {
        let mut faults: Vec<IntegrationFault> = IntegrationFaultKind::ALL
            .into_iter()
            .filter_map(|(kind, class)| self.fault(kind, class))
            .collect();
        faults.sort_by_key(|f| Reverse((f.scope, f.count)));
        IntegrationHealthItem {
            provider_config_key,
            connections: self.newest.len(),
            replies: self.replies,
            no_reply: self.no_reply,
            faults,
        }
    }

    /// The fault `kind` of the integration, if a connection has it.
    fn fault(&self, kind: IntegrationFaultKind, class: u8) -> Option<IntegrationFault> {
        let hit = || {
            self.newest
                .iter()
                .filter(move |(_, (status, _))| reply_class(*status) == class)
        };
        let count = hit().count();
        let scope = FaultScope::of(fault_scope(wide(self.newest.len()), wide(count)))?;
        Some(IntegrationFault {
            kind,
            scope,
            count,
            connections: hit()
                .take(MAX_FAULT_CONNECTIONS)
                .map(|(id, (status, at))| FaultyConnection {
                    connection_id: id.clone(),
                    status: *status,
                    at: *at,
                })
                .collect(),
        })
    }
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Groups the calls by integration. `calls` has the newest entry first.
fn group(calls: Vec<GrantCallRow>) -> BTreeMap<String, Seen> {
    let mut by_key: BTreeMap<String, Seen> = BTreeMap::new();
    for call in calls {
        // A refused call did not go out. The status of a tool call tells
        // about the code of the app, not about the provider.
        if call.verdict != GRANT_ALLOW || call.method == TOOL_CALL_METHOD {
            continue;
        }
        let Some(connection) = call.connection_id else {
            continue;
        };
        let seen = by_key.entry(call.integration).or_default();
        if let Some(status) = call.status {
            seen.replies += 1;
            seen.newest.entry(connection).or_insert((status, call.at));
        } else {
            seen.no_reply += 1;
        }
    }
    by_key
}

impl SanMateo {
    /// Gives the health of each integration of the environment `env` that a
    /// grant called in the last `window_ms` milliseconds.
    ///
    /// The newest reply of each connection tells its state: an answer, a 401,
    /// a 429 or a 5xx. [`crate::policy::fault_scope`] compares the
    /// connections of an integration. A fault of most connections comes from
    /// the provider or the app. A fault of some connections comes from those
    /// connections. With one connection, the report does not decide.
    ///
    /// It reads only the calls that went through a grant: the log holds no
    /// other call. It writes nothing, opens no credentials and calls no
    /// provider.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for an unknown environment or a window out
    /// of the range of [`check_runway_window`]. Store errors.
    pub async fn integration_health(&self, env: &str, window_ms: u64) -> Result<IntegrationHealth> {
        check_runway_window(window_ms)?;
        self.environment(env)?;
        // One row past the limit tells a log of exactly the limit from a
        // longer log.
        let mut calls = self
            .inner
            .store
            .list_newest_environment_grant_calls(env, MAX_HEALTH_CALLS + 1)
            .await?;
        let now = self.now();
        let start = to_ms(now).saturating_sub(window_ms);
        let in_window = |c: &GrantCallRow| to_ms(c.at) >= start;
        let complete = !calls.get(MAX_HEALTH_CALLS as usize).is_some_and(in_window);
        calls.truncate(MAX_HEALTH_CALLS as usize);
        calls.retain(in_window);
        let mut integrations: Vec<IntegrationHealthItem> = group(calls)
            .into_iter()
            .map(|(key, seen)| seen.into_item(key))
            .collect();
        // The sort is stable, so equal scopes keep the order of the keys.
        integrations.sort_by_key(|i| Reverse(i.faults.first().map(|f| f.scope)));
        Ok(IntegrationHealth {
            checked_at: now,
            window_ms,
            complete,
            integrations,
        })
    }
}
