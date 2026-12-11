//! The scope gaps of a stored integration: the connections that the
//! provider did not grant each scope of the integration. A read only. See
//! ADR 0031.

use super::SanMateo;
use super::plan::ScopeGaps;
use crate::error::Result;

/// The connections of a stored integration, against its scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationScopeGaps {
    /// The integration key.
    pub integration: String,
    /// The scopes of the integration, in its order.
    pub scopes: Vec<String>,
    /// The connections against these scopes.
    pub gaps: ScopeGaps,
}

impl SanMateo {
    /// Compares the granted `scope` of each `OAUTH2` connection of the
    /// integration `key` with the scopes of the stored integration. A
    /// connection in [`ScopeGaps::short`] needs a reconnect to get the
    /// missing scopes. It writes nothing and holds no secret value.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for an unknown environment and
    /// [`crate::Error::UnknownIntegration`] for an unknown integration.
    /// Store and key ring errors.
    pub async fn integration_scope_gaps(
        &self,
        env: &str,
        key: &str,
    ) -> Result<IntegrationScopeGaps> {
        self.environment(env)?;
        let row = self.integration_row(env, key).await?;
        let gaps = self.scope_gaps(env, key, &row.scopes).await?;
        Ok(IntegrationScopeGaps {
            integration: row.unique_key,
            scopes: row.scopes,
            gaps,
        })
    }
}
