//! The history of an approval request (ADR 0056): how a person decided the
//! earlier calls that are like the held call. A read only.
//!
//! A person who sees many approval requests stops to read them. The history
//! tells which request is routine and which one is new. It counts the
//! decisions on requests of the same end user in three parts, from narrow
//! to wide: the same call, the same path, and the same path with each id as
//! `*`. It is advice for a person. It decides nothing.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::grant_path_fit::path_shape;
use super::{MAX_GRANT_APPROVALS, SanMateo};
use crate::error::{Error, Result};
use crate::policy::{
    PRECEDENT_APPROVED, PRECEDENT_DENIED, PRECEDENT_NEW, PRECEDENT_UNKNOWN, approval_precedent,
};
use crate::store::{ApprovalState, GrantApprovalRow};

/// What the earlier decisions on like calls say about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Precedent {
    /// No person decided a like call.
    New,
    /// Each decision on a like call was an approval.
    Approved,
    /// A person denied a like call. Approvals do not hide it.
    Denied,
    /// San Mateo did not read each decision, and those that it read do not
    /// settle it.
    Unknown,
}

impl Precedent {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }

    /// The precedent of a `PRECEDENT_*` value.
    const fn from_policy(precedent: u8) -> Self {
        match precedent {
            PRECEDENT_NEW => Self::New,
            PRECEDENT_APPROVED => Self::Approved,
            PRECEDENT_DENIED => Self::Denied,
            PRECEDENT_UNKNOWN.. => Self::Unknown,
        }
    }
}

/// One decision of a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PastDecision {
    /// The id of the approval request.
    pub id: Uuid,
    /// `true` for an approval, `false` for a denial.
    pub approved: bool,
    /// The time of the decision.
    pub decided_at: DateTime<Utc>,
}

/// The decisions of one part of the history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecisionCounts {
    /// The approvals. An approval that no call used counts too.
    pub approved: u64,
    /// The denials.
    pub denied: u64,
    /// The newest decision.
    pub last: Option<PastDecision>,
}

impl DecisionCounts {
    fn add(&mut self, decision: PastDecision) {
        if decision.approved {
            self.approved += 1;
        } else {
            self.denied += 1;
        }
        if self
            .last
            .is_none_or(|last| (last.decided_at, last.id) < (decision.decided_at, decision.id))
        {
            self.last = Some(decision);
        }
    }
}

/// How a person decided the calls that are like the call of one request.
/// Each part holds the decisions of the part before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalHistory {
    /// The id of the approval request. Its own decision does not count.
    pub approval_id: Uuid,
    /// What the decisions of [`Self::similar`] say.
    pub precedent: Precedent,
    /// The same call: also the same query, headers and body.
    pub same_call: DecisionCounts,
    /// The same integration, method and path.
    pub same_path: DecisionCounts,
    /// The same integration and method, and a path of
    /// [`Self::similar_path`].
    pub similar: DecisionCounts,
    /// The path of the request with `*` for each segment that looks like an
    /// id. A path that is not plain stays as it is.
    pub similar_path: String,
    /// `false` when the environment has more decisions than San Mateo
    /// reads: the newest [`MAX_GRANT_APPROVALS`] approvals and as many
    /// denials.
    pub complete: bool,
}

impl SanMateo {
    /// Finds how a person decided the calls that are like the call of the
    /// approval request `id`, for the same end user, through each of its
    /// grants. It writes nothing.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownApproval`]. Store errors.
    pub async fn grant_approval_history(&self, env: &str, id: Uuid) -> Result<ApprovalHistory> {
        self.environment(env)?;
        let store = &self.inner.store;
        let unknown = || Error::UnknownApproval(id.to_string());
        let target = store
            .get_grant_approval(env, id)
            .await?
            .ok_or_else(unknown)?;
        let grant = store
            .get_grant(env, target.grant_id)
            .await?
            .ok_or_else(unknown)?;
        let grants: HashSet<Uuid> = store
            .list_end_user_grants(env, &grant.end_user_id)
            .await?
            .into_iter()
            .map(|g| g.id)
            .collect();
        // Two lists, so that many approvals never push out a denial.
        let read = async |state| -> Result<(Vec<GrantApprovalRow>, bool)> {
            let rows = store
                .list_grant_approvals(env, Some(state), None, MAX_GRANT_APPROVALS)
                .await?;
            let all = rows.len() < MAX_GRANT_APPROVALS as usize;
            Ok((rows, all))
        };
        let (approvals, all_approved) = read(ApprovalState::Approved).await?;
        let (denials, all_denied) = read(ApprovalState::Denied).await?;

        let similar_path = path_shape(&target.path);
        let mut same_call = DecisionCounts::default();
        let mut same_path = DecisionCounts::default();
        let mut similar = DecisionCounts::default();
        for row in approvals.iter().chain(&denials) {
            if row.id == target.id
                || !grants.contains(&row.grant_id)
                || row.integration != target.integration
                || row.method != target.method
                || path_shape(&row.path) != similar_path
            {
                continue;
            }
            let decision = PastDecision {
                id: row.id,
                approved: row.state == ApprovalState::Approved,
                decided_at: row.decided_at.unwrap_or(row.created_at),
            };
            similar.add(decision);
            if row.path == target.path {
                same_path.add(decision);
                if row.call_hash == target.call_hash {
                    same_call.add(decision);
                }
            }
        }
        Ok(ApprovalHistory {
            approval_id: target.id,
            precedent: Precedent::from_policy(approval_precedent(
                similar.approved,
                similar.denied,
                all_approved,
                all_denied,
            )),
            same_call,
            same_path,
            similar,
            similar_path,
            complete: all_approved && all_denied,
        })
    }
}
