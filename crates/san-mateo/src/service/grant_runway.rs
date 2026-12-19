//! The runway of a grant: the time when the grant proxy starts to refuse
//! its calls. A read only. See ADR 0042.
//!
//! A grant stops at the first expiry of its chain, or earlier when a
//! grant of its chain has no calls left. The children of a grant share
//! its calls, so a sibling can use up the calls of a grant. The runway
//! reads the allowed calls of a recent window for each grant of the
//! chain, with the calls of each grant below it, and
//! [`crate::policy::grant_runway_ms`] gives the time until the calls run
//! out at that rate. The Verus spec proves that this forecast never gives
//! more time than the calls left buy at the window rate.
//!
//! The owner reads the runway of a grant with a secret key. The holder of
//! a grant token reads the runway of its own grant, or of a grant narrowed
//! from it. The holder does not see the ids of the grants above it.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::grant_fit::subtree;
use super::{MAX_GRANT_CALLS, MAX_GRANT_DEPTH, SanMateo};
use crate::clock::{from_ms, to_ms};
use crate::error::{Error, Result};
use crate::policy::{GRANT_ALLOW, grant_chain_standing, grant_runway_ms, grant_standing};
use crate::store::GrantRow;

/// The default window of the call rate: one hour.
pub const DEFAULT_RUNWAY_WINDOW_MS: u64 = 60 * 60 * 1000;
/// The shortest window: one minute.
pub const MIN_RUNWAY_WINDOW_MS: u64 = 60 * 1000;
/// The longest window: seven days.
pub const MAX_RUNWAY_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// What stops a grant first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunwayEnd {
    /// The chain does not stand now: the grant proxy refuses each call.
    Ended,
    /// The calls of a grant of the chain run out at the window rate.
    Calls,
    /// A grant of the chain expires.
    Expiry,
}

impl RunwayEnd {
    /// The name in the JSON reply.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ended => "ended",
            Self::Calls => "calls",
            Self::Expiry => "expiry",
        }
    }
}

/// One grant of the chain of a runway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunwayLink {
    /// The grant. `None` for a grant above the holder of a grant token.
    pub grant_id: Option<Uuid>,
    /// The calls that the grant has left. `None` with no limit.
    pub calls_left: Option<u64>,
    /// The allowed calls of the grant and of each grant below it in the
    /// window. A retry of the proxy uses a call too, but has no entry of
    /// its own in the call log.
    pub calls: u64,
    /// The part of the window in which the grant existed, in
    /// milliseconds.
    pub span_ms: u64,
    /// The time when the calls run out at the window rate. `None` when
    /// they do not run out: the grant has no limit, or it had no call.
    pub runs_out_at: Option<DateTime<Utc>>,
    /// The expiry of the grant.
    pub expires_at: DateTime<Utc>,
}

/// The runway of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRunway {
    /// The grant.
    pub grant_id: Uuid,
    /// The window of the call rate, in milliseconds.
    pub window_ms: u64,
    /// The standing of the chain now: a `GRANT_*` value. The first grant
    /// from the root that does not stand gives it.
    pub standing: u8,
    /// The chain, root first, the grant last.
    pub chain: Vec<RunwayLink>,
    /// The time when the grant proxy starts to refuse the calls of the
    /// grant. Now, for a chain that does not stand.
    pub ends_at: DateTime<Utc>,
    /// What stops the grant first.
    pub ends_by: RunwayEnd,
    /// The index in [`Self::chain`] of the grant that stops the grant
    /// first.
    pub limit: usize,
    /// `false` when a call log has more entries in the window than the
    /// runway reads. The rate is then too low.
    pub complete: bool,
}

impl GrantRunway {
    /// The id of the grant that stops the grant first. `None` when the
    /// holder does not see its id.
    #[must_use]
    pub fn limit_grant_id(&self) -> Option<Uuid> {
        self.chain.get(self.limit).and_then(|l| l.grant_id)
    }
}

/// Checks the window of a runway.
///
/// # Errors
///
/// [`Error::Invalid`] for a window out of the range.
pub fn check_runway_window(window_ms: u64) -> Result<()> {
    if (MIN_RUNWAY_WINDOW_MS..=MAX_RUNWAY_WINDOW_MS).contains(&window_ms) {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "window_ms must be from {MIN_RUNWAY_WINDOW_MS} to {MAX_RUNWAY_WINDOW_MS}"
        )))
    }
}

/// The chain of `id`, root first.
fn chain_of(by_id: &HashMap<Uuid, &GrantRow>, id: Uuid) -> Result<Vec<GrantRow>> {
    let mut chain = Vec::new();
    let mut next = Some(id);
    while let Some(id) = next {
        if chain.len() >= MAX_GRANT_DEPTH {
            return Err(Error::Internal("the grant chain is too deep".to_owned()));
        }
        let row = by_id
            .get(&id)
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        chain.push((*row).clone());
        next = row.parent_id;
    }
    chain.reverse();
    Ok(chain)
}

impl SanMateo {
    /// Gives the runway of the grant `id`: the time when the grant proxy
    /// starts to refuse its calls, from the expiry of each grant of its
    /// chain and the rate of the allowed calls in the last `window_ms`
    /// milliseconds. It reads at most [`MAX_GRANT_CALLS`] newest entries of
    /// each call log. It writes nothing and holds no token.
    ///
    /// The runway is a forecast. A burst of calls can end the grant
    /// earlier.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a window out of the range,
    /// [`Error::UnknownGrant`]. Store errors.
    pub async fn grant_runway(&self, env: &str, id: Uuid, window_ms: u64) -> Result<GrantRunway> {
        check_runway_window(window_ms)?;
        self.environment(env)?;
        let rows = self.inner.store.list_grants(env).await?;
        let by_id: HashMap<Uuid, &GrantRow> = rows.iter().map(|r| (r.id, r)).collect();
        if !by_id.contains_key(&id) {
            return Err(Error::UnknownGrant(id.to_string()));
        }
        let chain = chain_of(&by_id, id)?;
        let now = to_ms(self.now());
        let start = now.saturating_sub(window_ms);
        // The allowed calls in the window of each grant below the root.
        let mut counts: HashMap<Uuid, u64> = HashMap::new();
        let mut complete = true;
        for g in subtree(&rows, chain[0].id) {
            let log = self
                .inner
                .store
                .list_grant_calls(env, g, MAX_GRANT_CALLS)
                .await?;
            let in_window = |at: DateTime<Utc>| to_ms(at) >= start;
            if log.len() >= MAX_GRANT_CALLS as usize && log.last().is_some_and(|c| in_window(c.at))
            {
                complete = false;
            }
            let n = log
                .iter()
                .filter(|c| c.verdict == GRANT_ALLOW && in_window(c.at))
                .count();
            counts.insert(g, u64::try_from(n).unwrap_or(u64::MAX));
        }
        let mut standing = GRANT_ALLOW;
        let mut stop: Option<(usize, u8)> = None;
        let mut links = Vec::with_capacity(chain.len());
        for (i, g) in chain.iter().enumerate() {
            let left = g.max_uses.map_or(u64::MAX, |m| m.saturating_sub(g.uses));
            let own = grant_standing(
                g.revoked_at.is_some(),
                now,
                to_ms(g.expires_at),
                g.uses,
                g.max_uses.unwrap_or(u64::MAX),
            );
            if standing == GRANT_ALLOW && own != GRANT_ALLOW {
                stop = Some((i, own));
            }
            standing = grant_chain_standing(standing, own);
            let below: HashSet<Uuid> = subtree(&rows, g.id).into_iter().collect();
            let calls = below
                .iter()
                .map(|b| counts.get(b).copied().unwrap_or(0))
                .fold(0_u64, u64::saturating_add);
            let span_ms = now.saturating_sub(start.max(to_ms(g.created_at)));
            let runway = grant_runway_ms(left, calls, span_ms);
            links.push(RunwayLink {
                grant_id: Some(g.id),
                calls_left: (left != u64::MAX).then_some(left),
                calls,
                span_ms,
                runs_out_at: (runway != u64::MAX).then(|| from_ms(now.saturating_add(runway))),
                expires_at: g.expires_at,
            });
        }
        let (ends_at, ends_by, limit) = if let Some((i, _)) = stop {
            (from_ms(now), RunwayEnd::Ended, i)
        } else {
            let mut best = (links[0].expires_at, RunwayEnd::Expiry, 0);
            for (i, l) in links.iter().enumerate() {
                if l.expires_at < best.0 {
                    best = (l.expires_at, RunwayEnd::Expiry, i);
                }
                if let Some(out) = l.runs_out_at
                    && out < best.0
                {
                    best = (out, RunwayEnd::Calls, i);
                }
            }
            best
        };
        Ok(GrantRunway {
            grant_id: id,
            window_ms,
            standing,
            chain: links,
            ends_at,
            ends_by,
            limit,
            complete,
        })
    }

    /// Gives the runway that the holder of `token` sees: the runway of its
    /// own grant when `target` is `None`, else of the grant `target`, which
    /// must be the grant of the token or a grant narrowed from it at any
    /// depth (ADR 0041). The chain shows no id of a grant above the holder,
    /// but it shows the calls and the expiry of each, because they can
    /// stop the grant.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid,
    /// [`Error::UnknownGrant`] for a grant that does not exist or that the
    /// holder does not reach (the two look the same), and the errors of
    /// [`Self::grant_runway`].
    pub async fn holder_grant_runway(
        &self,
        token: &str,
        target: Option<Uuid>,
        window_ms: u64,
    ) -> Result<GrantRunway> {
        check_runway_window(window_ms)?;
        let (holder, id) = self.holder_reach(token, target).await?;
        let mut runway = self
            .grant_runway(&holder.environment, id, window_ms)
            .await?;
        let above = runway
            .chain
            .iter()
            .position(|l| l.grant_id == Some(holder.id))
            .unwrap_or(0);
        for l in &mut runway.chain[..above] {
            l.grant_id = None;
        }
        Ok(runway)
    }
}
