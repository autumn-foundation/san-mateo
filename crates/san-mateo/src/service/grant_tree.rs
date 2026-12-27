//! The delegation tree of a grant: each grant that was narrowed from it,
//! with the standing and the calls left that the grant proxy sees. A read
//! only. See ADR 0039.
//!
//! The grant proxy checks the full chain of a grant and charges a call to
//! each grant of the chain. Thus the children of a grant share the calls
//! that their parent has left, and a grant with calls left can still
//! refuse each call. The row of one grant does not show this. The tree
//! does.
//!
//! The owner reads the tree with a secret key. The holder of a grant
//! token reads the tree below its own grant (ADR 0041).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::grants::to_grant;
use super::{Grant, MAX_GRANT_DEPTH, SanMateo};
use crate::error::{Error, Result};
use crate::policy::{GRANT_ALLOW, grant_chain_standing, grant_standing};
use crate::store::GrantRow;

/// One grant of a delegation tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTreeNode {
    /// The grant.
    pub grant: Grant,
    /// The distance from the grant at the top of the tree.
    pub depth: usize,
    /// The standing of the grant alone: a `GRANT_*` value of
    /// [`crate::policy::grant_standing`].
    pub standing: u8,
    /// The standing of the grant in its full chain, ancestors above the
    /// top of the tree included. The grant proxy refuses each call of a
    /// grant that does not stand here.
    pub effective_standing: u8,
    /// The calls that the grant alone has left. `None` with no limit.
    pub calls_left: Option<u64>,
    /// The fewest calls left of a grant in the full chain. `None` when no
    /// grant of the chain has a limit.
    pub effective_calls_left: Option<u64>,
    /// The number of grants narrowed from this grant.
    pub children: usize,
    /// The sum of the own calls left of the children that stand and have
    /// a limit. The children share the calls of this grant.
    pub promised: u64,
}

impl GrantTreeNode {
    /// Whether the children that stand were promised more calls than this
    /// grant can give. The first calls win, and the other children get
    /// `grant_exhausted` before their own limit.
    #[must_use]
    pub fn oversubscribed(&self) -> bool {
        self.effective_calls_left
            .is_some_and(|left| self.promised > left)
    }

    /// Whether the grant proxy can allow a call of this grant.
    #[must_use]
    pub const fn live(&self) -> bool {
        self.effective_standing == GRANT_ALLOW
    }
}

/// The delegation tree of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTree {
    /// The grant at the top of the tree.
    pub root_id: Uuid,
    /// The grants, depth first. The children of a grant come in the
    /// order of their creation.
    pub nodes: Vec<GrantTreeNode>,
}

impl GrantTree {
    /// The number of grants that stand in their full chain.
    #[must_use]
    pub fn live(&self) -> usize {
        self.nodes.iter().filter(|n| n.live()).count()
    }

    /// The number of oversubscribed grants.
    #[must_use]
    pub fn oversubscribed(&self) -> usize {
        self.nodes.iter().filter(|n| n.oversubscribed()).count()
    }
}

pub(super) fn ms(t: DateTime<Utc>) -> u64 {
    u64::try_from(t.timestamp_millis()).unwrap_or(0)
}

/// The own standing and the own calls left of a grant. The calls left
/// are `u64::MAX` for a grant with no limit, also after it was used.
pub(super) fn own(row: &GrantRow, now: u64) -> (u8, u64) {
    (
        grant_standing(
            row.revoked_at.is_some(),
            now,
            ms(row.expires_at),
            row.uses,
            row.max_uses.unwrap_or(u64::MAX),
        ),
        row.max_uses
            .map_or(u64::MAX, |max| max.saturating_sub(row.uses)),
    )
}

/// `u64::MAX` is no limit.
pub(super) fn limit(left: u64) -> Option<u64> {
    (left != u64::MAX).then_some(left)
}

/// The standing and the calls left of the chain above `row`, root first.
pub(super) fn above(
    by_id: &HashMap<Uuid, &GrantRow>,
    row: &GrantRow,
    now: u64,
) -> Result<(u8, u64)> {
    let mut chain = Vec::new();
    let mut next = row.parent_id;
    while let Some(id) = next {
        if chain.len() > MAX_GRANT_DEPTH {
            return Err(Error::Internal("the grant chain is too deep".to_owned()));
        }
        let parent = by_id
            .get(&id)
            .ok_or_else(|| Error::Internal(format!("grant {id} has no parent row")))?;
        chain.push(*parent);
        next = parent.parent_id;
    }
    Ok(chain
        .iter()
        .rev()
        .fold((GRANT_ALLOW, u64::MAX), |(s, l), g| {
            let (own_s, own_l) = own(g, now);
            (grant_chain_standing(s, own_s), l.min(own_l))
        }))
}

impl SanMateo {
    /// Gives the delegation tree of the grant `id`: the grant and each
    /// grant that was narrowed from it, with the standing and the calls
    /// left of each in its full chain. It writes nothing and holds no
    /// token.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`]. Store errors.
    pub async fn grant_tree(&self, env: &str, id: Uuid) -> Result<GrantTree> {
        self.environment(env)?;
        let rows = self.end_user_grants_of(env, id).await?;
        let by_id: HashMap<Uuid, &GrantRow> = rows.iter().map(|r| (r.id, r)).collect();
        let top = by_id
            .get(&id)
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        // `end_user_grants_of` sorts by creation time, so each list of children
        // is in that order.
        let mut children: HashMap<Uuid, Vec<&GrantRow>> = HashMap::new();
        for r in &rows {
            if let Some(p) = r.parent_id {
                children.entry(p).or_default().push(r);
            }
        }
        let now = ms(self.now());
        let (s, l) = above(&by_id, top, now)?;
        let mut nodes: Vec<GrantTreeNode> = Vec::new();
        // Depth first: (row, depth, parent standing, parent calls left).
        let mut stack = vec![(*top, 0_usize, s, l)];
        let mut seen = HashSet::new();
        while let Some((row, depth, parent_s, parent_l)) = stack.pop() {
            if !seen.insert(row.id) {
                continue;
            }
            let (own_s, own_l) = own(row, now);
            let eff_s = grant_chain_standing(parent_s, own_s);
            let eff_l = parent_l.min(own_l);
            let kids = children.get(&row.id).map_or(&[][..], Vec::as_slice);
            let promised = kids
                .iter()
                .map(|k| own(k, now))
                .filter(|(k_s, k_l)| {
                    eff_s == GRANT_ALLOW && *k_s == GRANT_ALLOW && *k_l != u64::MAX
                })
                .fold(0_u64, |sum, (_, k_l)| sum.saturating_add(k_l));
            for k in kids.iter().rev() {
                stack.push((k, depth + 1, eff_s, eff_l));
            }
            nodes.push(GrantTreeNode {
                grant: to_grant(row.clone()),
                depth,
                standing: own_s,
                effective_standing: eff_s,
                calls_left: limit(own_l),
                effective_calls_left: limit(eff_l),
                children: kids.len(),
                promised,
            });
        }
        Ok(GrantTree { root_id: id, nodes })
    }

    /// Gives the delegation tree that the holder of `token` sees: the tree
    /// of its own grant when `target` is `None`, else the tree of the
    /// grant `target`, which must be the grant of the token or a grant
    /// narrowed from it at any depth (ADR 0041). Each grant of the tree is
    /// then in the reach of the holder. It writes nothing.
    ///
    /// The holder of a grant that is revoked, expired or exhausted still
    /// sees its tree, so that it can see why its calls are refused.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::UnknownGrant`] for a grant that does not exist or that the
    /// holder does not reach. The two look the same. Store errors.
    pub async fn holder_grant_tree(&self, token: &str, target: Option<Uuid>) -> Result<GrantTree> {
        let (holder, id) = self.holder_reach(token, target).await?;
        self.grant_tree(&holder.environment, id).await
    }
}
