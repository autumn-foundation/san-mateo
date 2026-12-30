//! The rehearsal of a narrower grant: the past calls of a grant run again
//! through a child grant that nobody made yet. A read only. See ADR 0057.
//!
//! The rehearsal makes the row of the child in memory, with the narrowing
//! of [`SanMateo::narrow_grant`]. It gives each allowed call of the call
//! log to [`chain_verdict`] and [`raw_call_verdict`], the functions that the
//! grant proxy asks, at the time of the call. Thus the rehearsal has no rule of its own that can
//! differ from the proxy.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::grant_fit::subtree;
use super::grant_rules::GrantCall;
use super::grants::{chain_needs_approval, chain_verdict, child_integrations, raw_call_verdict};
use super::{SanMateo, TOOL_CALL_METHOD, verdict_name};
use crate::error::{Error, Result};
use crate::policy::{GRANT_ALLOW, grant_narrow_approval, grant_narrow_purpose};
use crate::store::{
    ApprovalMode, GrantCallRow, GrantIntegration, GrantRow, GrantWindowRow, charge_window,
};

/// The most groups in [`GrantRehearsal::refused_calls`].
pub const MAX_REFUSED_GROUPS: usize = 50;

/// The child grant to rehearse. The fields are those of
/// [`super::NarrowSpec`] that decide on a past call. The default asks for
/// the grant itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RehearsalSpec {
    /// The integrations. `None`: those of the grant. A rule that an
    /// integration omits keeps the rule of the grant.
    pub integrations: Option<Vec<GrantIntegration>>,
    /// The most calls. `None`: no limit.
    pub max_uses: Option<u64>,
    /// Refuse each call with no goal or no intent.
    pub require_purpose: bool,
    /// The calls that wait until a person approves them. The child takes
    /// the stricter of this mode and the mode of the grant.
    pub approval: ApprovalMode,
}

/// The past calls that the child refuses for one reason, with the same
/// integration, method and path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedCalls {
    /// The integration key.
    pub integration: String,
    /// The HTTP method, or [`TOOL_CALL_METHOD`].
    pub method: String,
    /// The path, or the name of the tool. The text comes from the agent.
    pub path: String,
    /// The `GRANT_*` verdict of the child.
    pub verdict: u8,
    /// The number of calls.
    pub calls: u64,
    /// The time of the first call.
    pub first_at: DateTime<Utc>,
    /// The time of the last call.
    pub last_at: DateTime<Utc>,
}

/// What a child grant does with the past calls of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRehearsal {
    /// The grant.
    pub grant_id: Uuid,
    /// The grants that the rehearsal read: the grant and each grant that
    /// was narrowed from it.
    pub grants: usize,
    /// The call log entries that the rehearsal read.
    pub calls_read: usize,
    /// `false` when a call log has more entries than the rehearsal reads.
    pub complete: bool,
    /// The time of the oldest entry that the rehearsal read.
    pub since: Option<DateTime<Utc>>,
    /// The integrations that the child gets, after the narrowing.
    pub integrations: Vec<GrantIntegration>,
    /// The past calls that the grant allowed. The other counts add up to
    /// this one.
    pub calls: u64,
    /// The calls that the child allows with no wait.
    pub allowed: u64,
    /// The calls that the child holds until a person approves them. The
    /// rehearsal then takes each call as approved.
    pub held: u64,
    /// The calls that the child refuses, by verdict name.
    pub refused: BTreeMap<&'static str, u64>,
    /// The number of groups of refused calls.
    pub refused_groups: usize,
    /// The groups of refused calls, the most calls first. At most
    /// [`MAX_REFUSED_GROUPS`].
    pub refused_calls: Vec<RefusedCalls>,
}

/// The call of a call log entry.
fn logged_call(c: &GrantCallRow) -> GrantCall<'_> {
    if c.method == TOOL_CALL_METHOD {
        GrantCall::Tool { name: &c.path }
    } else {
        GrantCall::Proxy {
            method: &c.method,
            path: Some(&c.path),
        }
    }
}

/// Charges `child` for a call to `integration` at `at`, as
/// [`crate::store::Store::charge_grants`] does.
fn charge(
    child: &mut GrantRow,
    windows: &mut Vec<GrantWindowRow>,
    integration: &str,
    at: DateTime<Utc>,
) {
    child.uses = child.uses.saturating_add(1);
    let rate = child
        .integrations
        .iter()
        .find(|i| i.key == integration)
        .and_then(|i| i.rate);
    let Some(rate) = rate else {
        return;
    };
    let row = windows.iter().position(|w| w.integration == integration);
    let Some((window_start, uses)) = charge_window(row.map(|i| &windows[i]), rate, at) else {
        return;
    };
    if let Some(i) = row {
        windows.swap_remove(i);
    }
    windows.push(GrantWindowRow {
        grant_id: child.id,
        integration: integration.to_owned(),
        window_start,
        uses,
    });
}

impl SanMateo {
    /// The integrations of `grant` that are remote MCP servers (ADR 0067).
    async fn tool_servers_of(&self, grant: &GrantRow) -> Result<BTreeSet<String>> {
        let mut found = BTreeSet::new();
        for i in &grant.integrations {
            let store = &self.inner.store;
            let row = store.get_integration(&grant.environment, &i.key).await?;
            if row.is_some_and(|r| self.is_tool_server(&r.provider)) {
                found.insert(i.key.clone());
            }
        }
        Ok(found)
    }

    /// Runs the past calls of the grant `id`, and of each grant that was
    /// narrowed from it, through the child grant that `spec` asks for. It
    /// takes the calls that the grant allowed, oldest first, and reads at
    /// most [`super::MAX_GRANT_CALLS`] newest entries of each call log. It
    /// makes no grant, sends nothing, charges nothing and holds no token.
    /// The grant can be revoked or expired.
    ///
    /// A retry of the proxy uses a call too, but has no entry of its own in
    /// the call log. Thus the child can reach a call limit or a rate limit
    /// earlier than the rehearsal says. The rehearsal does not ask the call
    /// policy hook.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`]. [`Error::Invalid`] for integrations that
    /// [`SanMateo::narrow_grant`] refuses. Store errors.
    pub async fn grant_rehearsal(
        &self,
        env: &str,
        id: Uuid,
        spec: RehearsalSpec,
    ) -> Result<GrantRehearsal> {
        self.environment(env)?;
        let rows = self.end_user_grants_of(env, id).await?;
        let grant = rows
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        let mut child = GrantRow {
            integrations: child_integrations(grant, spec.integrations)?,
            // The proxy checked the end of the grant at each past call.
            expires_at: DateTime::<Utc>::MAX_UTC,
            revoked_at: None,
            max_uses: spec.max_uses,
            uses: 0,
            require_purpose: grant_narrow_purpose(grant.require_purpose, spec.require_purpose),
            approval: ApprovalMode::from_policy(grant_narrow_approval(
                grant.approval.policy(),
                spec.approval.policy(),
            )),
            ..grant.clone()
        };
        let ids = subtree(&rows, id);
        let mut log: Vec<GrantCallRow> = Vec::new();
        let mut complete = true;
        for g in &ids {
            let (calls, next) = self.newest_grant_calls(env, *g).await?;
            complete &= next.is_none();
            // Newest first, so turn it around for calls at the same time.
            log.extend(calls.into_iter().rev());
        }
        log.sort_by_key(|c| c.at);
        let calls_read = log.len();
        let since = log.first().map(|c| c.at);
        log.retain(|c| c.verdict == GRANT_ALLOW);

        let tool_servers = self.tool_servers_of(&child).await?;
        let mut windows: Vec<GrantWindowRow> = Vec::new();
        let (mut allowed, mut held) = (0, 0);
        let mut refused: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut groups: BTreeMap<(&str, &str, &str, u8), RefusedCalls> = BTreeMap::new();
        for c in &log {
            let call = logged_call(c);
            let mut verdict = chain_verdict(
                std::slice::from_ref(&child),
                c.at,
                &c.integration,
                // The proxy checked the end user at each past call.
                true,
                &call,
                (c.goal.is_some(), c.intent.is_some()),
                &windows,
            );
            if verdict == GRANT_ALLOW {
                verdict = raw_call_verdict(
                    std::slice::from_ref(&child),
                    &c.integration,
                    tool_servers.contains(&c.integration),
                    &call,
                );
            }
            if verdict == GRANT_ALLOW {
                if chain_needs_approval(std::slice::from_ref(&child), call.needs_write()) {
                    held += 1;
                } else {
                    allowed += 1;
                }
                charge(&mut child, &mut windows, &c.integration, c.at);
                continue;
            }
            *refused.entry(verdict_name(verdict)).or_default() += 1;
            let group = groups
                .entry((&c.integration, &c.method, &c.path, verdict))
                .or_insert_with(|| RefusedCalls {
                    integration: c.integration.clone(),
                    method: c.method.clone(),
                    path: c.path.clone(),
                    verdict,
                    calls: 0,
                    first_at: c.at,
                    last_at: c.at,
                });
            group.calls += 1;
            group.last_at = c.at;
        }
        let refused_groups = groups.len();
        let mut refused_calls: Vec<RefusedCalls> = groups.into_values().collect();
        refused_calls.sort_by_key(|g| Reverse(g.calls));
        refused_calls.truncate(MAX_REFUSED_GROUPS);
        Ok(GrantRehearsal {
            grant_id: id,
            grants: ids.len(),
            calls_read,
            complete,
            since,
            integrations: child.integrations,
            calls: u64::try_from(log.len()).unwrap_or(u64::MAX),
            allowed,
            held,
            refused,
            refused_groups,
            refused_calls,
        })
    }
}
