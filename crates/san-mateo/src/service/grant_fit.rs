//! The fit of a grant: the narrowest grant that still allows each call
//! that the grant and its children made. A read only. See ADR 0038.
//!
//! The fit reads the call log of the grant and of each grant that was
//! narrowed from it. For each integration of the grant,
//! [`crate::policy::grant_fit`] gives the narrowest access. The Verus spec
//! proves that this access allows each counted call, and that it never
//! adds write access.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{MAX_GRANT_CALLS, SanMateo, method_needs_write, verdict_name};
use crate::error::{Error, Result};
use crate::policy::{FIT_DROP, FIT_WRITE, GRANT_ALLOW, grant_fit};
use crate::store::{GrantIntegration, GrantRow};

/// The most integration keys in [`GrantFit::not_granted`].
pub const MAX_NOT_GRANTED: usize = 20;

/// The fit of one integration of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationFit {
    /// The integration key.
    pub key: String,
    /// The access of the grant: `true` for every method.
    pub write: bool,
    /// The allowed calls to the integration.
    pub calls: u64,
    /// The allowed calls that need write access.
    pub writes: u64,
    /// The `FIT_*` value of [`crate::policy::grant_fit`].
    pub fit: u8,
}

/// What the fit suggests for the whole grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FitChange {
    /// The grant is already the narrowest.
    None,
    /// A narrower grant allows each past call.
    Narrow,
    /// No call went through. Revoke the grant, or wait for more calls.
    Unused,
}

impl FitChange {
    /// The name in the JSON reply.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Narrow => "narrow",
            Self::Unused => "unused",
        }
    }
}

/// The fit of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantFit {
    /// The grant.
    pub grant_id: Uuid,
    /// The grants that the fit read: the grant and each grant that was
    /// narrowed from it.
    pub grants: usize,
    /// The call log entries that the fit read.
    pub calls_read: usize,
    /// `false` when a call log has more entries than the fit reads. The
    /// fit then sees only the newest calls of that grant.
    pub complete: bool,
    /// The time of the oldest entry that the fit read.
    pub since: Option<DateTime<Utc>>,
    /// One entry for each integration of the grant, in its order.
    pub integrations: Vec<IntegrationFit>,
    /// The refused calls, by verdict name.
    pub refused: BTreeMap<&'static str, u64>,
    /// The integrations of the refused calls that the grant does not list,
    /// sorted. At most [`MAX_NOT_GRANTED`]. The keys are caller text.
    pub not_granted: Vec<String>,
}

impl GrantFit {
    /// The integrations of the narrowest grant: a body for
    /// `POST /grants/narrow`. Empty for an unused grant.
    #[must_use]
    pub fn narrow(&self) -> Vec<GrantIntegration> {
        self.integrations
            .iter()
            .filter(|i| i.fit != FIT_DROP)
            .map(|i| GrantIntegration {
                key: i.key.clone(),
                write: i.fit == FIT_WRITE,
            })
            .collect()
    }

    /// What the fit suggests.
    #[must_use]
    pub fn change(&self) -> FitChange {
        let narrow = self.narrow();
        if narrow.is_empty() {
            FitChange::Unused
        } else if narrow.len() == self.integrations.len()
            && narrow
                .iter()
                .zip(&self.integrations)
                .all(|(n, i)| n.write == i.write)
        {
            FitChange::None
        } else {
            FitChange::Narrow
        }
    }
}

/// The grant `root` and each grant that was narrowed from it, root first.
pub(super) fn subtree(rows: &[GrantRow], root: Uuid) -> Vec<Uuid> {
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for r in rows {
        if let Some(p) = r.parent_id {
            children.entry(p).or_default().push(r.id);
        }
    }
    let mut seen = HashSet::from([root]);
    let mut out = vec![root];
    let mut next = 0;
    while let Some(id) = out.get(next).copied() {
        next += 1;
        for c in children.get(&id).into_iter().flatten() {
            if seen.insert(*c) {
                out.push(*c);
            }
        }
    }
    out
}

impl SanMateo {
    /// Finds the narrowest grant that allows each call of the grant `id`
    /// and of each grant that was narrowed from it. It reads at most
    /// [`MAX_GRANT_CALLS`] newest entries of each call log. It writes
    /// nothing and holds no token.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`]. Store errors.
    pub async fn grant_fit(&self, env: &str, id: Uuid) -> Result<GrantFit> {
        self.environment(env)?;
        let rows = self.inner.store.list_grants(env).await?;
        let grant = rows
            .iter()
            .find(|r| r.id == id)
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        let ids = subtree(&rows, id);
        let mut counts: HashMap<&str, (u64, u64)> = HashMap::new();
        let mut refused: BTreeMap<&'static str, u64> = BTreeMap::new();
        let mut not_granted: BTreeSet<String> = BTreeSet::new();
        let mut since: Option<DateTime<Utc>> = None;
        let mut calls_read = 0;
        let mut complete = true;
        for g in &ids {
            let calls = self
                .inner
                .store
                .list_grant_calls(env, *g, MAX_GRANT_CALLS)
                .await?;
            complete &= calls.len() < MAX_GRANT_CALLS as usize;
            calls_read += calls.len();
            for c in &calls {
                since = Some(since.map_or(c.at, |s| s.min(c.at)));
                if c.verdict == GRANT_ALLOW {
                    if let Some(i) = grant.integrations.iter().find(|i| i.key == c.integration) {
                        let e = counts.entry(i.key.as_str()).or_default();
                        e.0 += 1;
                        e.1 += u64::from(method_needs_write(&c.method));
                    }
                } else {
                    *refused.entry(verdict_name(c.verdict)).or_default() += 1;
                    // With no connection, the verdict is `other_end_user`,
                    // not `no_integration`. Thus look at the key.
                    if !grant.integrations.iter().any(|i| i.key == c.integration) {
                        not_granted.insert(c.integration.clone());
                    }
                }
            }
        }
        let integrations = grant
            .integrations
            .iter()
            .map(|i| {
                let (calls, writes) = counts.get(i.key.as_str()).copied().unwrap_or_default();
                IntegrationFit {
                    key: i.key.clone(),
                    write: i.write,
                    calls,
                    writes,
                    fit: grant_fit(i.write, calls, writes),
                }
            })
            .collect();
        Ok(GrantFit {
            grant_id: id,
            grants: ids.len(),
            calls_read,
            complete,
            since,
            integrations,
            refused,
            not_granted: not_granted.into_iter().take(MAX_NOT_GRANTED).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::FIT_READ;

    fn row(id: u128, parent: Option<u128>) -> GrantRow {
        GrantRow {
            id: Uuid::from_u128(id),
            environment: "dev".into(),
            parent_id: parent.map(Uuid::from_u128),
            display_name: String::new(),
            end_user_id: String::new(),
            token_hash: String::new(),
            integrations: vec![],
            expires_at: DateTime::<Utc>::MIN_UTC,
            require_purpose: false,
            approval: crate::store::ApprovalMode::None,
            max_uses: None,
            uses: 0,
            created_at: DateTime::<Utc>::MIN_UTC,
            revoked_at: None,
            last_used_at: None,
            require_dpop: false,
            dpop_jkt: None,
            actor: None,
        }
    }

    #[test]
    fn the_subtree_has_each_descendant_and_no_other_grant() {
        let rows = [
            row(1, None),
            row(2, Some(1)),
            row(3, Some(2)),
            row(4, None),
            row(5, Some(4)),
            row(6, Some(1)),
        ];
        let got = subtree(&rows, Uuid::from_u128(1));
        let want: Vec<Uuid> = [1, 2, 6, 3].into_iter().map(Uuid::from_u128).collect();
        assert_eq!(got, want);
        assert_eq!(subtree(&rows, Uuid::from_u128(3)), [Uuid::from_u128(3)]);
    }

    fn fit(entries: &[(&str, bool, u8)]) -> GrantFit {
        GrantFit {
            grant_id: Uuid::nil(),
            grants: 1,
            calls_read: 0,
            complete: true,
            since: None,
            integrations: entries
                .iter()
                .map(|(k, w, f)| IntegrationFit {
                    key: (*k).to_owned(),
                    write: *w,
                    calls: 0,
                    writes: 0,
                    fit: *f,
                })
                .collect(),
            refused: BTreeMap::new(),
            not_granted: vec![],
        }
    }

    #[test]
    fn the_change_compares_the_fit_with_the_grant() {
        assert_eq!(fit(&[]).change(), FitChange::Unused);
        assert_eq!(fit(&[("a", true, FIT_DROP)]).change(), FitChange::Unused);
        assert_eq!(fit(&[("a", true, FIT_WRITE)]).change(), FitChange::None);
        assert_eq!(fit(&[("a", false, FIT_READ)]).change(), FitChange::None);
        assert_eq!(fit(&[("a", true, FIT_READ)]).change(), FitChange::Narrow);
        assert_eq!(
            fit(&[("a", false, FIT_READ), ("b", false, FIT_DROP)]).change(),
            FitChange::Narrow
        );
        assert_eq!(FitChange::Narrow.name(), "narrow");
        assert_eq!(FitChange::None.name(), "none");
        assert_eq!(FitChange::Unused.name(), "unused");
    }
}
