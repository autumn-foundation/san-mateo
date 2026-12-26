//! The delete impact of an integration: what `DELETE /integrations/{key}`
//! ends, before the owner sends it. A read only. See ADR 0051.
//!
//! The delete removes the integration, each of its connections, and the
//! records and sync states of these connections. It does not change a
//! grant row. But a grant that lists the integration can make no call to
//! it after the delete, and a grant that lists only the integration can
//! make no call at all. The row of the integration does not show this.
//! The impact does.

use std::collections::{BTreeSet, HashMap};

use uuid::Uuid;

use super::grant_tree::{above, ms, own};
use super::grants::to_grant;
use super::{Grant, SanMateo};
use crate::error::Result;
use crate::policy::{
    GRANT_ALLOW, LOSS_NONE, delete_impact, grant_chain_standing, integration_loss,
};
use crate::store::{ConnectionFilter, GrantRow};

/// The most grants that [`DeleteImpact::grants`] holds.
/// [`DeleteImpact::grants_total`] counts all of them.
pub const MAX_IMPACT_GRANTS: usize = 100;

/// One live grant that loses the integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantLoss {
    /// The grant.
    pub grant: Grant,
    /// `LOSS_NARROWED` or `LOSS_DEAD` of
    /// [`crate::policy::integration_loss`].
    pub loss: u8,
    /// The other integrations of the grant, in its order. Empty for a
    /// dead grant.
    pub keeps: Vec<String>,
    /// Whether the end user of the grant has a connection of the
    /// integration now. A grant with no connection made no call to it.
    pub connected: bool,
}

/// What a delete of one integration ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteImpact {
    /// The integration key.
    pub integration: String,
    /// The provider of the integration.
    pub provider: String,
    /// An `IMPACT_*` value of [`crate::policy::delete_impact`].
    pub verdict: u8,
    /// The connections that the delete removes, with their records and
    /// sync states.
    pub connections: usize,
    /// The end users with one or more of these connections.
    pub end_users: usize,
    /// The registered syncs of the integration. They have no connection
    /// to run on after the delete.
    pub syncs: Vec<String>,
    /// The registered actions of the integration.
    pub actions: Vec<String>,
    /// The live grants that lose the integration, dead grants first, at
    /// most [`MAX_IMPACT_GRANTS`].
    pub grants: Vec<GrantLoss>,
    /// The number of live grants that lose the integration.
    pub grants_total: usize,
}

/// Whether a grant stands in its full chain.
fn live(by_id: &HashMap<Uuid, &GrantRow>, row: &GrantRow, now: u64) -> Result<bool> {
    let (parent, _) = above(by_id, row, now)?;
    Ok(grant_chain_standing(parent, own(row, now).0) == GRANT_ALLOW)
}

impl SanMateo {
    /// Tells what [`Self::delete_integration`] ends for the integration
    /// `key`: its connections and their end users, its registered syncs
    /// and actions, and the live grants that lose it. It writes nothing
    /// and holds no secret value.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for an unknown environment and
    /// [`crate::Error::UnknownIntegration`] for an unknown integration.
    /// Store errors.
    pub async fn integration_delete_impact(&self, env: &str, key: &str) -> Result<DeleteImpact> {
        self.environment(env)?;
        let row = self.integration_row(env, key).await?;
        let filter = ConnectionFilter {
            provider_config_key: Some(key.to_owned()),
            ..ConnectionFilter::default()
        };
        let connections = self.inner.store.list_connections(env, &filter).await?;
        let users: BTreeSet<&str> = connections
            .iter()
            .filter_map(|c| c.end_user.as_ref().map(|u| u.id.as_str()))
            .collect();

        let rows = self.inner.store.list_grants(env).await?;
        let by_id: HashMap<Uuid, &GrantRow> = rows.iter().map(|r| (r.id, r)).collect();
        let now = ms(self.now());
        let mut grants = Vec::new();
        for g in &rows {
            let lists_key = g.integrations.iter().any(|i| i.key == key);
            let keeps: Vec<String> = g
                .integrations
                .iter()
                .filter(|i| i.key != key)
                .map(|i| i.key.clone())
                .collect();
            let loss = integration_loss(lists_key, keeps.len() as u64);
            if loss == LOSS_NONE || !live(&by_id, g, now)? {
                continue;
            }
            grants.push(GrantLoss {
                connected: users.contains(g.end_user_id.as_str()),
                grant: to_grant(g.clone()),
                loss,
                keeps,
            });
        }
        // Dead grants first, then by creation time (the order of the store).
        grants.sort_by_key(|g| std::cmp::Reverse(g.loss));
        let grants_total = grants.len();
        grants.truncate(MAX_IMPACT_GRANTS);

        let registry = &self.inner.registry;
        let syncs = registry
            .syncs_for(key)
            .iter()
            .map(|f| f.spec().name)
            .collect();
        let actions = registry
            .actions()
            .iter()
            .map(|f| f.spec())
            .filter(|s| s.integration == key)
            .map(|s| s.name)
            .collect();
        Ok(DeleteImpact {
            verdict: delete_impact(connections.len() as u64, grants_total as u64),
            integration: row.unique_key,
            provider: row.provider,
            connections: connections.len(),
            end_users: users.len(),
            syncs,
            actions,
            grants,
            grants_total,
        })
    }
}
