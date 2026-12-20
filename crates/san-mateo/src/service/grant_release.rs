//! The grant release: the holder of a grant token ends its own grant, or
//! a grant that was narrowed from it, when the work is done (ADR 0040).
//!
//! A release is a revocation that the holder starts. It never gives a
//! right: it only takes one away. The holder reaches only the grants whose
//! chain holds its own grant, so it never ends a grant above it or beside
//! it. [`crate::policy::grant_release_reaches`] decides this, and the Verus
//! spec proves it.

use uuid::Uuid;

use super::{Grant, SanMateo};
use crate::error::{Error, Result};
use crate::policy::grant_release_reaches;
use crate::store::GrantRow;

/// What [`SanMateo::release_grant`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRelease {
    /// The released grant, with its revocation time.
    pub grant: Grant,
    /// The number of grants that the grant proxy allowed before the
    /// release and refuses now: the released grant and the grants below
    /// it that were live. A second release ends nothing.
    pub ended: usize,
}

impl SanMateo {
    /// The grant row of `token` and the id of the grant that its holder
    /// asks for: `target`, or the grant of the token when `target` is
    /// `None`. The holder reaches its own grant and each grant narrowed
    /// from it, at any depth (ADR 0040, ADR 0041).
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::UnknownGrant`] for a grant that does not exist or that the
    /// holder does not reach. The two look the same.
    pub(super) async fn holder_reach(
        &self,
        token: &str,
        target: Option<Uuid>,
    ) -> Result<(GrantRow, Uuid)> {
        let holder = self.grant_by_token(token).await?;
        let id = target.unwrap_or(holder.id);
        if id == holder.id {
            return Ok((holder, id));
        }
        let row = self
            .inner
            .store
            .get_grant(&holder.environment, id)
            .await?
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        let chain: Vec<u128> = self
            .grant_chain(&row)
            .await?
            .iter()
            .map(|g| g.id.as_u128())
            .collect();
        if !grant_release_reaches(&chain, holder.id.as_u128()) {
            return Err(Error::UnknownGrant(id.to_string()));
        }
        Ok((holder, id))
    }

    /// Releases a grant for the holder of `token`: the grant of the token
    /// when `target` is `None`, else the grant `target`, which must be the
    /// grant of the token or a grant narrowed from it at any depth. The
    /// grants below the released grant end with it. A second release
    /// changes nothing and keeps the first revocation time.
    ///
    /// The holder of a grant that is revoked, expired or exhausted can
    /// still release: a release only takes rights away.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::UnknownGrant`] for a grant that does not exist or that the
    /// holder does not reach. The two look the same, so a holder learns
    /// nothing about the grants out of its reach.
    pub async fn release_grant(&self, token: &str, target: Option<Uuid>) -> Result<GrantRelease> {
        let (holder, id) = self.holder_reach(token, target).await?;
        let env = holder.environment.clone();
        let unknown = || Error::UnknownGrant(id.to_string());
        let ended = self.grant_tree(&env, id).await?.live();
        let already = self
            .inner
            .store
            .get_grant(&env, id)
            .await?
            .is_none_or(|g| g.revoked_at.is_some());
        let events = if already {
            Vec::new()
        } else {
            self.grant_end_events(&env, id, super::transmitter::GrantEnd::Holder)
                .await?
        };
        if !self.inner.store.revoke_grant(&env, id, self.now()).await? {
            return Err(unknown());
        }
        self.emit_signals(&env, &events);
        let grant = self.get_grant(&env, id).await?;
        tracing::info!(grant_id = %id, holder_id = %holder.id, ended, "a grant holder released a grant");
        Ok(GrantRelease { grant, ended })
    }
}
