//! The plan of an integrations table: what
//! [`SanMateo::apply_integrations`] would do, and which connections lack a
//! scope of the table. A plan only reads. See ADR 0030.

use std::collections::BTreeSet;
use std::fmt;

use super::{APP_LINK, SanMateo};
use crate::credentials::Credentials;
use crate::error::Result;
use crate::secret::Secret;
use crate::settings::IntegrationSettings;
use crate::store::{ConnectionFilter, IntegrationRow};

/// The most connection ids that [`IntegrationsPlan`] shows as text for one
/// integration. The struct keeps all of them.
pub const PLAN_SHOWN_CONNECTIONS: usize = 10;

/// What apply would do to one integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    /// The integration is new.
    Create,
    /// The integration exists, and apply writes a new value.
    Update,
    /// The integration exists, and apply writes the same values.
    Unchanged,
    /// The integration exists with another provider. Apply fails.
    ProviderConflict {
        /// The stored provider.
        stored: String,
    },
    /// The catalog has no such provider. Apply fails.
    UnknownProvider,
}

/// What apply would do to the client secret of one integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretPlan {
    /// The table names no variable: apply keeps the stored secret.
    Keep,
    /// The variable holds the stored secret.
    Same,
    /// The variable holds a new secret, or there is no stored secret.
    Write,
    /// The variable is unset or blank. Apply fails and changes nothing.
    Missing(String),
}

/// A connection that lacks one or more scopes of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortConnection {
    /// The connection id.
    pub connection_id: String,
    /// The scopes of the table that the provider did not grant, in the
    /// order of the table.
    pub missing: Vec<String>,
}

/// The connections of an integration, against the scopes of the table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeGaps {
    /// The number of connections.
    pub connections: usize,
    /// The connections whose granted scopes lack a scope of the table.
    /// They need a reconnect to get it.
    pub short: Vec<ShortConnection>,
    /// The `OAUTH2` connections with no `scope` in the token reply. The
    /// plan cannot tell what they have.
    pub unknown: usize,
}

/// The plan for one integration of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationPlan {
    /// The integration key.
    pub key: String,
    /// The provider in the table.
    pub provider: String,
    /// What apply would do.
    pub action: PlanAction,
    /// `true` when apply writes another client id.
    pub client_id_changes: bool,
    /// `true` when apply writes another app link.
    pub app_link_changes: bool,
    /// The scopes of the table that the integration does not have.
    pub scopes_added: Vec<String>,
    /// The scopes of the integration that the table does not have.
    pub scopes_removed: Vec<String>,
    /// What apply would do to the client secret.
    pub secret: SecretPlan,
    /// The stored connections against the scopes of the table.
    pub scope_gaps: ScopeGaps,
}

/// What [`SanMateo::apply_integrations`] would do to one environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationsPlan {
    /// The environment.
    pub environment: String,
    /// One plan for each integration of the table, in the order of the
    /// table.
    pub integrations: Vec<IntegrationPlan>,
    /// The stored integrations that the table does not hold. Apply keeps
    /// them.
    pub unmanaged: Vec<String>,
}

impl IntegrationsPlan {
    /// Returns `true` when apply would not fail on a fact that the plan
    /// sees: no provider conflict, no unknown provider and no missing
    /// variable.
    #[must_use]
    pub fn can_apply(&self) -> bool {
        self.integrations.iter().all(|i| {
            matches!(
                i.action,
                PlanAction::Create | PlanAction::Update | PlanAction::Unchanged
            ) && !matches!(i.secret, SecretPlan::Missing(_))
        })
    }

    /// Returns the number of integrations that apply would create or
    /// update.
    #[must_use]
    pub fn change_count(&self) -> usize {
        self.integrations
            .iter()
            .filter(|i| matches!(i.action, PlanAction::Create | PlanAction::Update))
            .count()
    }
}

impl fmt::Display for IntegrationsPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "plan for environment {}", self.environment)?;
        let (mut create, mut update, mut same, mut fail) = (0, 0, 0, 0);
        for i in &self.integrations {
            let (mark, what) = match &i.action {
                PlanAction::Create => {
                    create += 1;
                    ("+", "create".to_owned())
                }
                PlanAction::Update => {
                    update += 1;
                    ("~", "update".to_owned())
                }
                PlanAction::Unchanged => {
                    same += 1;
                    ("=", "unchanged".to_owned())
                }
                PlanAction::ProviderConflict { stored } => {
                    fail += 1;
                    ("!", format!("stored with provider {stored}: apply fails"))
                }
                PlanAction::UnknownProvider => {
                    fail += 1;
                    (
                        "!",
                        "the catalog has no such provider: apply fails".to_owned(),
                    )
                }
            };
            write!(f, "{mark} {} ({}): {what}", i.key, i.provider)?;
            if i.client_id_changes {
                write!(f, "; client id")?;
            }
            if i.app_link_changes {
                write!(f, "; app link")?;
            }
            if !i.scopes_added.is_empty() || !i.scopes_removed.is_empty() {
                write!(f, "; scopes")?;
                for s in &i.scopes_added {
                    write!(f, " +{s}")?;
                }
                for s in &i.scopes_removed {
                    write!(f, " -{s}")?;
                }
            }
            match &i.secret {
                SecretPlan::Keep => {}
                SecretPlan::Same => write!(f, "; secret same")?,
                SecretPlan::Write => write!(f, "; secret write")?,
                SecretPlan::Missing(var) => {
                    write!(f, "; the variable {var} is unset: apply fails")?;
                }
            }
            writeln!(f)?;
            write_gaps(f, &i.scope_gaps)?;
        }
        for key in &self.unmanaged {
            writeln!(f, "  {key}: stored, not in the table (apply keeps it)")?;
        }
        write!(
            f,
            "{create} to create, {update} to update, {same} unchanged, {fail} that fail"
        )
    }
}

fn write_gaps(f: &mut fmt::Formatter<'_>, gaps: &ScopeGaps) -> fmt::Result {
    if !gaps.short.is_empty() {
        write!(
            f,
            "    {} of {} connections need a reconnect for a scope:",
            gaps.short.len(),
            gaps.connections
        )?;
        for c in gaps.short.iter().take(PLAN_SHOWN_CONNECTIONS) {
            write!(f, " {} ({})", c.connection_id, c.missing.join(" "))?;
        }
        if gaps.short.len() > PLAN_SHOWN_CONNECTIONS {
            write!(f, " and {} more", gaps.short.len() - PLAN_SHOWN_CONNECTIONS)?;
        }
        writeln!(f)?;
    }
    if gaps.unknown > 0 {
        writeln!(
            f,
            "    {} of {} connections have no scope record",
            gaps.unknown, gaps.connections
        )?;
    }
    Ok(())
}

/// The value of a `client_secret_env` variable, or its name when it is
/// unset or blank.
type VarValue = std::result::Result<Secret, String>;

/// Returns the items of `a` that are not in `b`, in the order of `a`.
fn minus(a: &[String], b: &[String]) -> Vec<String> {
    a.iter().filter(|s| !b.contains(s)).cloned().collect()
}

/// Splits a granted `scope` value. RFC 6749 uses spaces; some providers
/// use commas.
fn granted_scopes(value: &str) -> BTreeSet<&str> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect()
}

impl SanMateo {
    /// Returns what [`SanMateo::apply_integrations`] would do with the same
    /// arguments, and which stored connections lack a scope of `settings`.
    /// It writes nothing. A fact that makes apply fail (a provider
    /// conflict, an unknown provider, a missing variable) is in the plan,
    /// not an error. The plan holds no secret value.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for an unknown environment. Store and key ring
    /// errors.
    pub async fn plan_integrations(
        &self,
        env: &str,
        settings: &[IntegrationSettings],
        secret: impl Fn(&str) -> Option<String>,
    ) -> Result<IntegrationsPlan> {
        self.environment(env)?;
        // Read every variable first, as apply does.
        let values: Vec<Option<VarValue>> = settings
            .iter()
            .map(|i| {
                i.client_secret_env.as_ref().map(|var| {
                    secret(var)
                        .filter(|v| !v.trim().is_empty())
                        .map(Secret::new)
                        .ok_or_else(|| var.clone())
                })
            })
            .collect();
        let stored = self.inner.store.list_integrations(env).await?;
        let mut integrations = Vec::with_capacity(settings.len());
        for (i, value) in settings.iter().zip(values) {
            let row = stored.iter().find(|r| r.unique_key == i.key);
            integrations.push(self.plan_one(env, i, row, value).await?);
        }
        let unmanaged = stored
            .iter()
            .filter(|r| !settings.iter().any(|i| i.key == r.unique_key))
            .map(|r| r.unique_key.clone())
            .collect();
        Ok(IntegrationsPlan {
            environment: env.to_owned(),
            integrations,
            unmanaged,
        })
    }

    async fn plan_one(
        &self,
        env: &str,
        i: &IntegrationSettings,
        row: Option<&IntegrationRow>,
        value: Option<VarValue>,
    ) -> Result<IntegrationPlan> {
        let secret_plan = match (value, row) {
            (None, _) => SecretPlan::Keep,
            (Some(Err(var)), _) => SecretPlan::Missing(var),
            (Some(Ok(v)), Some(r))
                if self
                    .client_secret(r)?
                    .is_some_and(|s| s.expose() == v.expose()) =>
            {
                SecretPlan::Same
            }
            (Some(Ok(_)), _) => SecretPlan::Write,
        };
        let wanted_id = i.client_id.clone().filter(|c| !c.is_empty());
        let (stored_id, stored_scopes) = row.map_or((None, &[][..]), |r| {
            (r.client_id.clone(), r.scopes.as_slice())
        });
        let client_id_changes = row.is_some() && stored_id != wanted_id;
        // Apply keeps the stored link when the table has none.
        let app_link_changes = row.is_some_and(|r| {
            i.app_link
                .as_ref()
                .is_some_and(|link| r.custom.get(APP_LINK) != Some(link))
        });
        let action = match row {
            Some(r) if r.provider != i.provider => PlanAction::ProviderConflict {
                stored: r.provider.clone(),
            },
            Some(r) => {
                if client_id_changes
                    || app_link_changes
                    || r.scopes != i.scopes
                    || secret_plan == SecretPlan::Write
                {
                    PlanAction::Update
                } else {
                    PlanAction::Unchanged
                }
            }
            None if self.catalog().get(&i.provider).is_none() => PlanAction::UnknownProvider,
            None => PlanAction::Create,
        };
        let scope_gaps = if row.is_some() {
            self.scope_gaps(env, &i.key, &i.scopes).await?
        } else {
            ScopeGaps::default()
        };
        Ok(IntegrationPlan {
            key: i.key.clone(),
            provider: i.provider.clone(),
            action,
            client_id_changes,
            app_link_changes,
            scopes_added: minus(&i.scopes, stored_scopes),
            scopes_removed: minus(stored_scopes, &i.scopes),
            secret: secret_plan,
            scope_gaps,
        })
    }

    /// Compares the granted scopes of each connection of `key` with
    /// `wanted`.
    pub(super) async fn scope_gaps(
        &self,
        env: &str,
        key: &str,
        wanted: &[String],
    ) -> Result<ScopeGaps> {
        let filter = ConnectionFilter {
            provider_config_key: Some(key.to_owned()),
            ..ConnectionFilter::default()
        };
        let rows = self.inner.store.list_connections(env, &filter).await?;
        let mut gaps = ScopeGaps {
            connections: rows.len(),
            ..ScopeGaps::default()
        };
        if wanted.is_empty() {
            return Ok(gaps);
        }
        for row in &rows {
            let raw = match self.open_credentials(row)? {
                Credentials::OAuth2(c) => c.raw,
                Credentials::McpOAuth2(c) => c.raw,
                Credentials::AtprotoOAuth2(c) => c.raw,
                _ => continue,
            };
            let Some(granted) = raw.get("scope").and_then(|v| v.as_str()) else {
                gaps.unknown += 1;
                continue;
            };
            let granted = granted_scopes(granted);
            let missing: Vec<String> = wanted
                .iter()
                .filter(|s| !granted.contains(s.as_str()))
                .cloned()
                .collect();
            if !missing.is_empty() {
                gaps.short.push(ShortConnection {
                    connection_id: row.connection_id.clone(),
                    missing,
                });
            }
        }
        Ok(gaps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granted_scopes_split_on_spaces_and_commas() {
        let g = granted_scopes(" a,b  c,,d\te ");
        assert_eq!(g.into_iter().collect::<Vec<_>>(), ["a", "b", "c", "d", "e"]);
        assert!(granted_scopes("").is_empty());
    }

    #[test]
    fn minus_keeps_the_order_of_the_left_side() {
        let a = ["c".to_owned(), "a".to_owned(), "b".to_owned()];
        let b = ["a".to_owned()];
        assert_eq!(minus(&a, &b), ["c", "b"]);
        assert!(minus(&b, &a).is_empty());
    }

    fn plan(i: IntegrationPlan) -> IntegrationsPlan {
        IntegrationsPlan {
            environment: "dev".into(),
            integrations: vec![i],
            unmanaged: vec![],
        }
    }

    fn one(action: PlanAction, secret: SecretPlan) -> IntegrationPlan {
        IntegrationPlan {
            key: "k".into(),
            provider: "p".into(),
            action,
            client_id_changes: false,
            app_link_changes: false,
            scopes_added: vec![],
            scopes_removed: vec![],
            secret,
            scope_gaps: ScopeGaps::default(),
        }
    }

    #[test]
    fn text_shows_each_kind_of_line() {
        let conflict = plan(one(
            PlanAction::ProviderConflict { stored: "q".into() },
            SecretPlan::Missing("V".into()),
        ));
        let text = conflict.to_string();
        assert!(text.contains("! k (p): stored with provider q"), "{text}");
        assert!(text.contains("the variable V is unset"), "{text}");
        assert!(text.ends_with("0 to create, 0 to update, 0 unchanged, 1 that fail"));
        assert!(!conflict.can_apply());

        let unknown = plan(one(PlanAction::UnknownProvider, SecretPlan::Keep));
        assert!(unknown.to_string().contains("no such provider"));
        assert!(!unknown.can_apply());

        let mut many = one(PlanAction::Update, SecretPlan::Same);
        many.client_id_changes = true;
        many.scope_gaps = ScopeGaps {
            connections: 12,
            short: (0..12)
                .map(|n| ShortConnection {
                    connection_id: format!("c{n}"),
                    missing: vec!["x".into()],
                })
                .collect(),
            unknown: 0,
        };
        let text = plan(many).to_string();
        assert!(
            text.contains("~ k (p): update; client id; secret same"),
            "{text}"
        );
        assert!(
            text.contains("12 of 12 connections need a reconnect"),
            "{text}"
        );
        assert!(text.contains("c9 (x) and 2 more"), "{text}");
        assert!(!text.contains("c10"), "{text}");
    }
}
