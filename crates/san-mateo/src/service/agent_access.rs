//! Agent access: what the agents of one person can reach now, and one call
//! that stops all of them (ADR 0060).
//!
//! The other grant reads start from one grant. A person has more than one:
//! an app often makes a grant for each task, and an agent narrows its grant
//! for its sub-agents. The access starts from the person. It keeps only the
//! grants that the grant proxy still serves, and joins them for each
//! integration.

use std::collections::{BTreeMap, HashMap};

use uuid::Uuid;

use super::grant_rules::method_bit;
use super::grant_tree::{above, limit, ms, own};
use super::grants::{method_needs_write, to_grant};
use super::transmitter::GrantEnd;
use super::{Grant, SanMateo};
use crate::error::{Error, Result};
use crate::policy::{FIT_DROP, GRANT_ALLOW, agent_access, grant_chain_standing};
use crate::store::{GrantIntegration, GrantRow};

/// One live grant of an [`AgentAccess`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGrant {
    /// The grant.
    pub grant: Grant,
    /// The fewest calls that a grant of its chain has left. `None`: no
    /// limit.
    pub calls_left: Option<u64>,
}

/// What the live grants of a person can do on one integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationAccess {
    /// The integration key.
    pub integration: String,
    /// [`crate::policy::FIT_WRITE`] when a grant can send a call that
    /// changes something, else [`crate::policy::FIT_READ`]. From
    /// [`crate::policy::agent_access`].
    pub access: u8,
    /// The ids of the live grants that list the integration, in the order
    /// of [`AgentAccess::grants`].
    pub grants: Vec<Uuid>,
}

/// What the agents of one person can reach now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAccess {
    /// The end user.
    pub end_user_id: String,
    /// The integrations that a live grant lists, sorted by key.
    pub integrations: Vec<IntegrationAccess>,
    /// The live grants, narrowed grants included, sorted by creation time.
    pub grants: Vec<AgentGrant>,
}

/// Whether a grant with this entry can send a call that changes something:
/// a method other than `GET`, `HEAD` and `OPTIONS`, or a tool call.
fn may_write(entry: &GrantIntegration) -> bool {
    let writes = |m: &String| method_bit(m) != 0 && method_needs_write(m);
    entry.write
        && (entry.methods.as_ref().is_none_or(|m| m.iter().any(writes))
            || entry.tools.as_ref().is_some_and(|t| !t.is_empty()))
}

impl SanMateo {
    /// Tells what the agents of the end user `end_user_id` can reach now:
    /// each grant that the grant proxy still serves, and for each
    /// integration whether one of them can write. It writes nothing and
    /// holds no token.
    ///
    /// An end user that San Mateo does not know has no grant. That is not an
    /// error. The id must be equal, byte for byte.
    ///
    /// An agent that signed in to `/grant/mcp` can have only an expired
    /// grant and a refresh token that still works. The access does not show
    /// it. [`Self::revoke_agent_access`] ends it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an unknown environment and an empty id. Store
    /// errors.
    pub async fn agent_access(&self, env: &str, end_user_id: &str) -> Result<AgentAccess> {
        self.environment(env)?;
        if end_user_id.is_empty() {
            return Err(Error::Invalid("end_user_id must not be empty".to_owned()));
        }
        let store = &self.inner.store;
        let rows = store.list_end_user_grants(env, end_user_id).await?;
        let by_id: HashMap<Uuid, &GrantRow> = rows.iter().map(|r| (r.id, r)).collect();
        let now = ms(self.now());
        let mut grants = Vec::new();
        let mut integrations: BTreeMap<&str, (u8, Vec<Uuid>)> = BTreeMap::new();
        // A decoy reaches nothing (ADR 0069).
        for row in rows.iter().filter(|r| !r.is_decoy()) {
            let (parent, parent_left) = above(&by_id, row, now)?;
            let (own_standing, own_left) = own(row, now);
            let standing = grant_chain_standing(parent, own_standing);
            if standing != GRANT_ALLOW {
                continue;
            }
            for entry in &row.integrations {
                let (access, ids) = integrations
                    .entry(&entry.key)
                    .or_insert((FIT_DROP, Vec::new()));
                *access = agent_access(*access, standing, may_write(entry));
                ids.push(row.id);
            }
            grants.push(AgentGrant {
                grant: to_grant(row.clone()),
                calls_left: limit(parent_left.min(own_left)),
            });
        }
        Ok(AgentAccess {
            end_user_id: end_user_id.to_owned(),
            integrations: integrations
                .into_iter()
                .map(|(key, (access, grants))| IntegrationAccess {
                    integration: key.to_owned(),
                    access,
                    grants,
                })
                .collect(),
            grants,
        })
    }

    /// Stops each agent of the end user `end_user_id`: revokes each of the
    /// grants, and ends each grant sign-in, also when its access token is
    /// expired and only its refresh token still works. Returns the number
    /// of grants that the grant proxy served before and refuses now.
    ///
    /// The connections of the person stay, and the app can make a new grant
    /// at any time. A second call changes nothing and returns 0.
    ///
    /// # Errors
    ///
    /// Those of [`Self::agent_access`].
    pub async fn revoke_agent_access(&self, env: &str, end_user_id: &str) -> Result<usize> {
        let ended = self.agent_access(env, end_user_id).await?.grants.len();
        self.revoke_end_user_grants(env, end_user_id, GrantEnd::Owner, self.now())
            .await?;
        tracing::info!(env, ended, "the owner stopped the agents of an end user");
        Ok(ended)
    }
}
