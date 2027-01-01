//! Grants: a short-lived, narrowed right for one agent to call the
//! connections of one end user through the proxy.
//!
//! A grant lists integrations, each with an access class: `write: false`
//! allows `GET`, `HEAD` and `OPTIONS` only. It has an expiry and can have a
//! call limit. A grant can be narrowed into a child grant, which has no more
//! than its parent. A revoked grant stays revoked, and so does each grant
//! that was narrowed from it.
//!
//! [`SanMateo::grant_proxy`] checks the whole chain of the presented grant
//! with [`crate::policy::grant_check`] at each call, charges one call
//! against each grant of the chain in one store transaction, and writes an
//! entry to the call log. The Verus spec proves the kernel: a grant never
//! reaches a connection of another end user, a grant with no integration
//! gives no access, a read grant never writes, expiry, exhaustion and
//! revocation are final, and a narrowed grant allows only what its parent
//! allows.
//!
//! An integration of a grant can also carry finer rules (ADR 0047): the
//! HTTP methods and path patterns that the proxy allows, the tools that
//! [`SanMateo::grant_tool`] can call, and a rate window beside the call
//! limit. Each rule only takes calls away, the kernels in
//! [`crate::policy`] decide them, and a narrowed grant keeps no more than
//! its parent.
//!
//! The store keeps only the lookup hash of a grant token: the token shows
//! one time, in the reply of [`SanMateo::create_grant`] or
//! [`SanMateo::narrow_grant`].

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use futures::channel::oneshot;
use serde_json::Value;
use uuid::Uuid;

use super::grant_rules::{
    GrantCall, call_path, checked_rules, narrow_rules, overrides_method, reads_other_path,
    rules_verdict,
};
use super::proxying::PayingGrants;
use super::remote_tools::ConnectionTool;
use super::transmitter::GrantEnd;
use super::txn_token::{SignedTxnToken, TXN_TOKEN_HEADER, TxnCall, TxnTokens};
use super::{GetOptions, Principal, SanMateo, invalid};
use crate::call_policy::{PolicyCall, PolicyDecision};
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::policy::{
    GRANT_ALLOW, GRANT_APPROVAL_DENIED, GRANT_APPROVAL_PENDING, GRANT_EXHAUSTED, GRANT_EXPIRED,
    GRANT_INVALID_REQUEST, GRANT_METHOD, GRANT_OTHER_END_USER, GRANT_PATH, GRANT_RATE_LIMITED,
    PDP_DENY, PDP_ERROR, PDP_PERMIT, approval_check, approval_live, approval_needed, grant_check,
    grant_narrow_approval, grant_narrow_purpose, policy_hook_verdict, purpose_check,
    rate_window_charge, tool_server_check,
};
use crate::provider::Provider;
use crate::proxy::{ProxyRequest, ProxyResponse};
use crate::purpose::CallPurpose;
use crate::secret::Secret;
use crate::store::{
    ApprovalMode, ConnectionFilter, ConnectionRow, GrantActor, GrantCallRow, GrantCharge,
    GrantIntegration, GrantRow, GrantWindowRow, RateCharge, replace_nul,
};

/// The method that the call log shows for a tool call. Its path is the
/// name of the tool.
pub const TOOL_CALL_METHOD: &str = "TOOL";

/// The call that a grant checks for [`SanMateo::grant_tools`].
pub(crate) const TOOL_LIST_CALL: GrantCall<'static> = GrantCall::Proxy {
    method: "GET",
    path: Some("/"),
};

/// The prefix of a grant token.
pub const GRANT_TOKEN_PREFIX: &str = "smg_";

/// The longest chain of narrowed grants, root included.
pub const MAX_GRANT_DEPTH: usize = 8;

/// The longest life of a grant: 366 days.
pub const MAX_GRANT_TTL_MS: u64 = 366 * 24 * 60 * 60 * 1000;

/// The most rows that [`SanMateo::grant_calls`] returns.
pub const MAX_GRANT_CALLS: u32 = 1_000;

/// What a new root grant allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSpec {
    /// The name to show, for example the agent.
    pub display_name: String,
    /// The end user whose connections the grant reaches.
    pub end_user_id: String,
    /// The integrations, each with its access class.
    pub integrations: Vec<GrantIntegration>,
    /// The life of the grant, in milliseconds.
    pub expires_in_ms: u64,
    /// The most calls. `None`: no limit.
    pub max_uses: Option<u64>,
    /// Refuse each call with no goal or no intent (ADR 0023).
    pub require_purpose: bool,
    /// The calls that wait until a person approves them (ADR 0050).
    pub approval: ApprovalMode,
    /// Take only DPoP requests (ADR 0046). With no `dpop_jkt`, the first
    /// good proof binds the grant to its key.
    pub require_dpop: bool,
    /// The JWK SHA-256 thumbprint (RFC 7638) of the key of the holder. It
    /// implies `require_dpop`.
    pub dpop_jkt: Option<String>,
}

/// What a child grant asks for. Each limit can only narrow the parent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrowSpec {
    /// The name to show. Empty: the name of the parent.
    pub display_name: String,
    /// The integrations. `None`: those of the parent. A rule that an
    /// integration omits keeps the rule of the parent.
    pub integrations: Option<Vec<GrantIntegration>>,
    /// The life of the child, in milliseconds. `None`: the expiry of the
    /// parent.
    pub expires_in_ms: Option<u64>,
    /// The most calls. `None`: the calls that the parent has left.
    pub max_uses: Option<u64>,
    /// Refuse each call with no goal or no intent. A child of a grant that
    /// requires them requires them too, whatever this asks.
    pub require_purpose: bool,
    /// The calls that wait until a person approves them. The child takes
    /// the stricter of this mode and the mode of the parent (ADR 0050).
    pub approval: ApprovalMode,
    /// Take only DPoP requests. A child of a grant that requires DPoP
    /// requires it too, whatever this asks.
    pub require_dpop: bool,
    /// The key thumbprint of the holder of the child, for example a
    /// sub-agent with its own key. It implies `require_dpop`. `None`: the
    /// key of the parent.
    pub dpop_jkt: Option<String>,
}

/// A grant, with no token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The id.
    pub id: Uuid,
    /// The grant that this grant was narrowed from.
    pub parent_id: Option<Uuid>,
    /// The name to show.
    pub display_name: String,
    /// The end user whose connections the grant reaches.
    pub end_user_id: String,
    /// The integrations, each with its access class.
    pub integrations: Vec<GrantIntegration>,
    /// The grant allows no call at or after this time.
    pub expires_at: DateTime<Utc>,
    /// The grant refuses each call with no goal or no intent.
    pub require_purpose: bool,
    /// The calls that wait until a person approves them (ADR 0050).
    pub approval: ApprovalMode,
    /// The most calls. `None`: no limit.
    pub max_uses: Option<u64>,
    /// The calls so far.
    pub uses: u64,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The time of the revocation.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The last time that a call used the grant.
    pub last_used_at: Option<DateTime<Utc>>,
    /// The grant takes only DPoP requests (ADR 0046).
    pub require_dpop: bool,
    /// The key thumbprint of the holder. `None` with `require_dpop`: the
    /// first good proof binds it.
    pub dpop_jkt: Option<String>,
    /// The workload that holds the grant, when a token exchange or a
    /// workload assertion made it (ADR 0048).
    pub actor: Option<GrantActor>,
}

/// What the holder of a grant sees: the grant, and for each integration
/// whether its end user has a working connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantView {
    /// The grant.
    pub grant: Grant,
    /// One entry for each integration of the grant, in its order.
    pub integrations: Vec<GrantIntegrationView>,
}

/// One integration of a [`GrantView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantIntegrationView {
    /// The integration key.
    pub key: String,
    /// `true`: every method. `false`: `GET`, `HEAD` and `OPTIONS` only.
    pub write: bool,
    /// The finer rules of the integration (ADR 0047). Its `key` and
    /// `write` are those above.
    pub rules: GrantIntegration,
    /// `true` when the end user has a connection that is not exhausted.
    pub connected: bool,
    /// The page where the end user connects an account. Only for an
    /// integration with no connection, a grant chain that is not revoked
    /// or expired, and an environment with a grant connect URL.
    pub connect_url: Option<String>,
}

/// What [`SanMateo::grant_preflight`] finds: whether a call would go
/// through now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantCheck {
    /// The `GRANT_*` verdict that [`SanMateo::grant_proxy`] would give now.
    pub verdict: u8,
    /// Whether the end user has a working connection for the integration.
    /// `None` when the grant does not list the integration.
    pub connected: Option<bool>,
    /// The fewest calls that a grant of the chain has left. `None`: no limit.
    pub calls_left: Option<u64>,
    /// The fewest calls left in the rate windows of the chain for the
    /// integration, now. `None`: no rate window.
    pub window_calls_left: Option<u64>,
    /// `true` when a grant of the chain holds the call until a person
    /// approves it (ADR 0050). The verdict does not count the approval.
    pub needs_approval: bool,
}

impl GrantCheck {
    /// `true` when the call would go through.
    #[must_use]
    pub const fn allowed(&self) -> bool {
        self.verdict == GRANT_ALLOW
    }
}

/// A new grant and its token. The token shows only this one time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantCreated {
    /// The grant.
    pub grant: Grant,
    /// The token. The agent sends it as `Authorization: Bearer`.
    pub token: Secret,
}

pub(super) fn to_grant(row: GrantRow) -> Grant {
    Grant {
        id: row.id,
        parent_id: row.parent_id,
        display_name: row.display_name,
        end_user_id: row.end_user_id,
        integrations: row.integrations,
        expires_at: row.expires_at,
        require_purpose: row.require_purpose,
        approval: row.approval,
        max_uses: row.max_uses,
        uses: row.uses,
        created_at: row.created_at,
        revoked_at: row.revoked_at,
        last_used_at: row.last_used_at,
        require_dpop: row.require_dpop,
        dpop_jkt: row.dpop_jkt,
        actor: row.actor,
    }
}

/// Whether a call with `method` can change something. Only `GET`, `HEAD`
/// and `OPTIONS` are reads.
#[must_use]
pub fn method_needs_write(method: &str) -> bool {
    !matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

fn ms(t: DateTime<Utc>) -> u64 {
    u64::try_from(t.timestamp_millis()).unwrap_or(0)
}

fn from_ms(ms: u64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(i64::try_from(ms).unwrap_or(i64::MAX))
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.chars().count() > 255 {
        return Err(invalid("display_name must be 1 to 255 characters"));
    }
    Ok(())
}

pub(super) fn check_ttl(ms: u64) -> Result<()> {
    if ms == 0 || ms > MAX_GRANT_TTL_MS {
        return Err(invalid("expires_in_ms must be 1 to 31622400000"));
    }
    Ok(())
}

/// Checks a key thumbprint: base64url of a SHA-256 digest, 43 characters.
pub(super) fn check_jkt(jkt: &str) -> Result<()> {
    let ok = jkt.len() == 43
        && jkt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "dpop_jkt must be a JWK SHA-256 thumbprint: 43 base64url characters",
        ))
    }
}

/// Checks an integration list and returns it with its rules in their
/// stored form ([`checked_rules`]).
pub(super) fn check_integrations(list: Vec<GrantIntegration>) -> Result<Vec<GrantIntegration>> {
    if list.is_empty() {
        return Err(invalid("integrations must not be empty"));
    }
    let mut seen = BTreeSet::new();
    for i in &list {
        if !seen.insert(i.key.as_str()) {
            return Err(invalid(format!("integration {} is listed twice", i.key)));
        }
    }
    list.into_iter().map(checked_rules).collect()
}

/// The calls that a grant has left. `u64::MAX` when it has no limit.
fn left(row: &GrantRow) -> u64 {
    row.max_uses
        .map_or(u64::MAX, |max| max.saturating_sub(row.uses))
}

/// The integrations of a child: those that both list, with write access
/// only when both have it, and the rules of [`narrow_rules`]. The order is
/// the order of the request.
pub(super) fn narrow_integrations(
    parent: &[GrantIntegration],
    asked: &[GrantIntegration],
) -> Vec<GrantIntegration> {
    asked
        .iter()
        .filter_map(|a| {
            parent
                .iter()
                .find(|p| p.key == a.key)
                .map(|p| narrow_rules(p, a))
        })
        .collect()
}

/// The integrations of a child of `parent` that asks for `asked`. `None`:
/// those of the parent.
pub(super) fn child_integrations(
    parent: &GrantRow,
    asked: Option<Vec<GrantIntegration>>,
) -> Result<Vec<GrantIntegration>> {
    let integrations = match asked {
        Some(asked) => narrow_integrations(&parent.integrations, &check_integrations(asked)?),
        None => parent.integrations.clone(),
    };
    if integrations.is_empty() {
        return Err(invalid("the parent grant lists none of these integrations"));
    }
    Ok(integrations)
}

impl SanMateo {
    /// Adds a root grant as `principal`, as `POST /grants`. A caller key
    /// with an expiry cuts the life of the grant to that expiry, so a
    /// short-lived key cannot make a grant that lives longer.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::create_grant`].
    pub async fn create_grant_as(
        &self,
        principal: &Principal,
        mut spec: GrantSpec,
    ) -> Result<GrantCreated> {
        check_ttl(spec.expires_in_ms)?;
        spec.expires_in_ms = principal.life_within(self.now(), spec.expires_in_ms);
        self.create_grant(&principal.environment, spec).await
    }

    /// Adds a root grant. Each integration must exist in the environment.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad name, end user, life or integration
    /// list, [`Error::UnknownIntegration`] for an integration that does not
    /// exist.
    pub async fn create_grant(&self, env: &str, spec: GrantSpec) -> Result<GrantCreated> {
        self.create_grant_with(env, spec, None).await
    }

    /// Adds a root grant that `actor` holds. See [`Self::create_grant`].
    pub(super) async fn create_grant_with(
        &self,
        env: &str,
        spec: GrantSpec,
        actor: Option<GrantActor>,
    ) -> Result<GrantCreated> {
        self.environment(env)?;
        check_name(&spec.display_name)?;
        if spec.end_user_id.is_empty() {
            return Err(invalid("end_user_id must not be empty"));
        }
        check_ttl(spec.expires_in_ms)?;
        let integrations = check_integrations(spec.integrations)?;
        if let Some(jkt) = &spec.dpop_jkt {
            check_jkt(jkt)?;
        }
        for i in &integrations {
            self.inner
                .store
                .get_integration(env, &i.key)
                .await?
                .ok_or_else(|| Error::UnknownIntegration(i.key.clone()))?;
        }
        let now = self.now();
        let expires_at = from_ms(ms(now).saturating_add(spec.expires_in_ms));
        self.insert_new_grant(GrantRow {
            id: self.inner.entropy.uuid(),
            environment: env.to_owned(),
            parent_id: None,
            display_name: spec.display_name,
            end_user_id: spec.end_user_id,
            token_hash: String::new(),
            integrations,
            expires_at,
            require_purpose: spec.require_purpose,
            approval: spec.approval,
            max_uses: spec.max_uses,
            uses: 0,
            created_at: now,
            revoked_at: None,
            last_used_at: None,
            require_dpop: spec.require_dpop || spec.dpop_jkt.is_some(),
            dpop_jkt: spec.dpop_jkt,
            actor,
        })
        .await
    }

    /// Narrows the grant of `token` into a child grant. The child has the
    /// end user of the parent, only integrations that the parent lists,
    /// write access only where the parent has it, an expiry no later than
    /// the parent, and no more calls than the parent has left.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for an unknown token, [`Error::GrantRefused`]
    /// when the parent chain is revoked or expired, [`Error::Invalid`] for
    /// a bad request or a chain that is too deep.
    pub async fn narrow_grant(&self, token: &str, spec: NarrowSpec) -> Result<GrantCreated> {
        let parent = self.grant_by_token(token).await?;
        self.narrow_from(parent, spec, None).await
    }

    /// Narrows `parent` into a child grant that `actor` holds. See
    /// [`Self::narrow_grant`].
    pub(super) async fn narrow_from(
        &self,
        parent: GrantRow,
        spec: NarrowSpec,
        actor: Option<GrantActor>,
    ) -> Result<GrantCreated> {
        let chain = self.grant_chain(&parent).await?;
        if chain.len() >= MAX_GRANT_DEPTH {
            return Err(invalid("the grant chain is too deep"));
        }
        let now = self.now();
        for g in &chain {
            if g.revoked_at.is_some() {
                return Err(Error::GrantRefused(crate::policy::GRANT_REVOKED));
            }
            if ms(now) >= ms(g.expires_at) {
                return Err(Error::GrantRefused(crate::policy::GRANT_EXPIRED));
            }
        }
        let name = if spec.display_name.is_empty() {
            parent.display_name.clone()
        } else {
            spec.display_name
        };
        check_name(&name)?;
        let integrations = child_integrations(&parent, spec.integrations)?;
        if let Some(jkt) = &spec.dpop_jkt {
            check_jkt(jkt)?;
        }
        let require_dpop = crate::policy::grant_narrow_dpop(
            parent.require_dpop,
            spec.require_dpop || spec.dpop_jkt.is_some(),
        );
        let dpop_jkt = if require_dpop {
            spec.dpop_jkt.clone().or_else(|| parent.dpop_jkt.clone())
        } else {
            None
        };
        let asked_expiry = match spec.expires_in_ms {
            Some(ttl) => {
                check_ttl(ttl)?;
                ms(now).saturating_add(ttl)
            }
            None => ms(parent.expires_at),
        };
        let (expires_at_ms, uses) = crate::policy::grant_narrow_limits(
            ms(parent.expires_at),
            left(&parent),
            asked_expiry,
            spec.max_uses.unwrap_or(u64::MAX),
        );
        self.insert_new_grant(GrantRow {
            id: self.inner.entropy.uuid(),
            environment: parent.environment.clone(),
            parent_id: Some(parent.id),
            display_name: name,
            end_user_id: parent.end_user_id.clone(),
            token_hash: String::new(),
            integrations,
            expires_at: from_ms(expires_at_ms),
            require_purpose: grant_narrow_purpose(parent.require_purpose, spec.require_purpose),
            approval: ApprovalMode::from_policy(grant_narrow_approval(
                parent.approval.policy(),
                spec.approval.policy(),
            )),
            max_uses: (uses != u64::MAX).then_some(uses),
            uses: 0,
            created_at: now,
            revoked_at: None,
            last_used_at: None,
            require_dpop,
            dpop_jkt,
            actor,
        })
        .await
    }

    async fn insert_new_grant(&self, mut row: GrantRow) -> Result<GrantCreated> {
        let token = format!("{GRANT_TOKEN_PREFIX}{}", self.inner.entropy.hex(32));
        row.token_hash = self.inner.keys.lookup_hash(&token);
        self.inner.store.insert_grant(row.clone()).await?;
        Ok(GrantCreated {
            grant: to_grant(row),
            token: Secret::new(token),
        })
    }

    /// Lists the grants of an environment, sorted by creation time.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn list_grants(&self, env: &str) -> Result<Vec<Grant>> {
        self.environment(env)?;
        Ok(self
            .inner
            .store
            .list_grants(env)
            .await?
            .into_iter()
            .map(to_grant)
            .collect())
    }

    /// The grants of the end user of the grant `id`, sorted by creation
    /// time. A narrowed grant keeps the end user of its parent
    /// ([`Self::narrow_grant`]), so the full delegation tree of `id`, above
    /// and below it, is in the list.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`]. Store errors.
    pub(super) async fn end_user_grants_of(&self, env: &str, id: Uuid) -> Result<Vec<GrantRow>> {
        let store = &self.inner.store;
        let grant = store
            .get_grant(env, id)
            .await?
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))?;
        store.list_end_user_grants(env, &grant.end_user_id).await
    }

    /// Reads one grant.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`].
    pub async fn get_grant(&self, env: &str, id: Uuid) -> Result<Grant> {
        self.environment(env)?;
        self.inner
            .store
            .get_grant(env, id)
            .await?
            .map(to_grant)
            .ok_or_else(|| Error::UnknownGrant(id.to_string()))
    }

    /// Revokes a grant, and with it each grant that was narrowed from it.
    /// A second revocation changes nothing.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`].
    pub async fn revoke_grant(&self, env: &str, id: Uuid) -> Result<()> {
        self.environment(env)?;
        let events = match self.inner.store.get_grant(env, id).await? {
            Some(g) if g.revoked_at.is_none() => {
                self.grant_end_events(env, id, GrantEnd::Owner).await?
            }
            _ => Vec::new(),
        };
        if self.inner.store.revoke_grant(env, id, self.now()).await? {
            self.emit_signals(env, &events);
            Ok(())
        } else {
            Err(Error::UnknownGrant(id.to_string()))
        }
    }

    /// Lists the call log of a grant, newest first.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGrant`].
    pub async fn grant_calls(&self, env: &str, id: Uuid, limit: u32) -> Result<Vec<GrantCallRow>> {
        self.get_grant(env, id).await?;
        self.inner
            .store
            .list_grant_calls(env, id, limit.min(MAX_GRANT_CALLS))
            .await
    }

    /// Finds the grant of a token.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] when no grant matches, or its environment is
    /// no longer in the configuration.
    pub async fn grant_by_token(&self, token: &str) -> Result<GrantRow> {
        let deny = || Error::Unauthorized("the grant token is not valid".to_owned());
        if !token.starts_with(GRANT_TOKEN_PREFIX) {
            return Err(deny());
        }
        let hash = self.inner.keys.lookup_hash(token);
        let row = self
            .inner
            .store
            .get_grant_by_hash(&hash)
            .await?
            .ok_or_else(deny)?;
        self.environment(&row.environment).map_err(|_| deny())?;
        Ok(row)
    }

    /// The grant of `token`, as its holder sees it. A revoked or expired
    /// grant still shows, with no connect link.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid.
    pub async fn grant_view(&self, token: &str) -> Result<GrantView> {
        let row = self.grant_by_token(token).await?;
        let chain = self.grant_chain(&row).await?;
        let now = self.now();
        let active = chain
            .iter()
            .all(|g| g.revoked_at.is_none() && g.expires_at > now);
        let env = row.environment.clone();
        let page = self.environment(&env)?.grant_connect_url.clone();
        let mut integrations = Vec::with_capacity(row.integrations.len());
        for i in &row.integrations {
            let filter = ConnectionFilter {
                provider_config_key: Some(i.key.clone()),
                end_user_id: Some(row.end_user_id.clone()),
                ..ConnectionFilter::default()
            };
            let connected = self
                .inner
                .store
                .list_connections(&env, &filter)
                .await?
                .iter()
                .any(|c| {
                    !c.refresh_exhausted
                        && c.end_user.as_ref().is_some_and(|u| u.id == row.end_user_id)
                });
            let connect_url = match &page {
                Some(page) if active && !connected => Some(crate::proxy::add_query(
                    page,
                    &[
                        ("integration".to_owned(), i.key.clone()),
                        ("grant_id".to_owned(), row.id.to_string()),
                    ],
                )?),
                _ => None,
            };
            integrations.push(GrantIntegrationView {
                key: i.key.clone(),
                write: i.write,
                rules: i.clone(),
                connected,
                connect_url,
            });
        }
        Ok(GrantView {
            grant: to_grant(row),
            integrations,
        })
    }

    /// The chain of `grant`, root first, `grant` last.
    pub(super) async fn grant_chain(&self, grant: &GrantRow) -> Result<Vec<GrantRow>> {
        self.grant_chain_of(grant.clone()).await
    }

    /// Does [`Self::grant_chain`], and moves `grant` into the chain: it is
    /// the last item.
    async fn grant_chain_of(&self, grant: GrantRow) -> Result<Vec<GrantRow>> {
        let mut next = grant.parent_id;
        let mut chain = vec![grant];
        while let Some(id) = next {
            if chain.len() > MAX_GRANT_DEPTH {
                return Err(Error::Internal("the grant chain is too deep".to_owned()));
            }
            let row = self
                .inner
                .store
                .get_grant(&chain[0].environment, id)
                .await?
                .ok_or_else(|| Error::Internal(format!("grant {id} has no parent row")))?;
            next = row.parent_id;
            chain.push(row);
        }
        chain.reverse();
        Ok(chain)
    }

    /// Sends `request` to `integration` for the end user of the grant of
    /// `token`, with the credential of the newest connection of that end
    /// user that still works.
    ///
    /// The path never picks the host: any base URL override is dropped.
    /// Each grant of the chain must allow the call, and each is charged one
    /// call for each send: a retry is charged too, and the budget stops
    /// the retries. A call that needed an approval gets no retry (ADR 0050).
    /// The end of a grant of the chain, an expiry or a revocation, stops the
    /// retries too: the caller gets the last reply.
    /// Each call, allowed or refused, gets an entry in the call log,
    /// with no body, header or query string. The entry has the goal and the
    /// intent of `request.purpose`, which never go upstream. A grant with
    /// `require_purpose` refuses a call without them (ADR 0023). The method
    /// and the path must pass the finer rules of each grant of the chain,
    /// and each send counts against their rate windows (ADR 0047). A path
    /// that the URL parser changes, for example one with a dot segment, is
    /// refused with [`crate::policy::GRANT_PATH`], so the hook, the call
    /// log and the provider get the same path (ADR 0049). A header or a
    /// query parameter that asks the provider for another method, for
    /// example `X-HTTP-Method-Override` or `_method`, is refused with
    /// [`crate::policy::GRANT_METHOD`] (ADR 0047).
    ///
    /// For an integration that the environment lists in
    /// [`super::TxnTokenConfig`], the call carries a signed transaction
    /// token in the `Txn-Token` header, with the end user, the grant and
    /// the grants above it (ADR 0045). A `Txn-Token` header of the agent
    /// never goes upstream. Each retry carries a new token with the same
    /// `txn`. In the last part-second of the chain no token can be live, so
    /// the grant refuses the call as expired.
    ///
    /// A caller that drops this future, for example because its client hung
    /// up, stops the call to the provider, and no retry goes out. The call
    /// log still gets the entry: a tracked task does the checks and the
    /// charge, and writes the entry when the call ends or is dropped. The
    /// entry of a dropped call has no status, because nobody saw the final
    /// reply. A drop during the checks does not stop them, so the entry has
    /// their verdict, but the call does not go out. [`SanMateo::flush`]
    /// waits for the task, so also for each grant call in progress.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for an unknown token, [`Error::GrantRefused`]
    /// when a grant of the chain refuses the call, [`Error::Invalid`] for a
    /// goal or an intent that is too long or has a control character, and
    /// the errors of
    /// [`SanMateo::proxy`].
    pub async fn grant_proxy(
        &self,
        token: &str,
        integration: &str,
        request: ProxyRequest,
    ) -> Result<ProxyResponse> {
        let grant = self.grant_by_token(token).await?;
        let PaidCall {
            admitted:
                Admitted {
                    connection,
                    charges,
                    log,
                    chain,
                    txn,
                },
            write,
            request,
            entry,
        } = self
            .admit_in_task(grant, integration.to_owned(), request)
            .await?;
        let txn = txn.map(|current| TxnTokens {
            chain: &chain,
            call: txn_call(&log, write),
            current,
        });
        let result = self
            .send_picked(
                &log.environment,
                integration,
                connection,
                request,
                (
                    PayingGrants {
                        chain: &chain,
                        charges: &charges,
                    },
                    txn,
                ),
            )
            .await;
        let verdict = match &result {
            Err(Error::GrantRefused(verdict)) => *verdict,
            _ => log.verdict,
        };
        let status = result.as_ref().ok().map(|r| r.status);
        entry.close(CallEnd { verdict, status }).await;
        result
    }

    /// Checks and charges a proxy call in a tracked task, and gives the call
    /// to send. The task then waits for the end of the call and writes its
    /// log entry. It is the one writer of the entry, so a caller that goes
    /// away at any point leaves one entry and never two. The drop of the
    /// [`OpenEntry`] only closes a channel, so it needs no runtime.
    async fn admit_in_task(
        &self,
        grant: GrantRow,
        integration: String,
        request: ProxyRequest,
    ) -> Result<PaidCall> {
        let san = self.clone();
        let (tx, paid) = oneshot::channel();
        self.spawn_tracked(async move {
            let (admitted, write, request) =
                match san.admit_proxy_call(grant, &integration, request).await {
                    Ok(admitted) => admitted,
                    Err(e) => {
                        // The admission wrote the entry of a refused call. The
                        // caller can be gone.
                        let _ = tx.send(Err(e));
                        return;
                    }
                };
            let mut log = admitted.log.clone();
            let (end, ended) = oneshot::channel();
            let (written, wait) = oneshot::channel();
            // When the caller is gone, this drops the entry, so `ended`
            // ends at once.
            let _ = tx.send(Ok(PaidCall {
                admitted,
                write,
                request,
                entry: OpenEntry { end, written: wait },
            }));
            if let Ok(CallEnd { verdict, status }) = ended.await {
                log.verdict = verdict;
                log.status = status;
            }
            san.log_grant_call(log).await;
            let _ = written.send(());
        });
        paid.await.map_err(|_| grant_task_stopped())?
    }

    /// Checks the purpose and the grants of a proxy call, and charges it.
    /// Gives the admitted call, whether it needs write access, and the
    /// request to send.
    async fn admit_proxy_call(
        &self,
        grant: GrantRow,
        integration: &str,
        mut request: ProxyRequest,
    ) -> Result<(Admitted, bool, ProxyRequest)> {
        // The hook, the call log and the approval get the path that goes
        // upstream. The rules refuse a path that the URL parser changes.
        let path = call_path(&request.endpoint).into_owned();
        let method = request.method.clone();
        let call = GrantCall::Proxy {
            method: &method,
            path: Some(&path),
        };
        let purpose = std::mem::take(&mut request.purpose);
        let purpose = self
            .purpose_or_log(&grant, integration, &call, purpose)
            .await?;
        let admitted = self
            .admit_grant_call(
                grant,
                integration,
                &call,
                purpose,
                (Some(&mut request), None),
            )
            .await?;
        Ok((admitted, call.needs_write(), request))
    }

    /// Calls the tool (action) `tool` of `integration` for the end user of
    /// the grant of `token`, with the newest connection of that end user
    /// that still works (ADR 0047). For a connection to a remote MCP server,
    /// a name that is no action is a tool of that server (ADR 0067).
    ///
    /// The integration must name the tool in each grant of the chain. A tool
    /// call counts as a call that can change something, so a read grant
    /// never calls a tool. Each grant of the chain is charged one call, and
    /// the rate windows count it. The call log entry has the method
    /// [`TOOL_CALL_METHOD`] and the name of the tool as its path. The calls
    /// that the action makes run as the connection, as the actions of
    /// `POST /connections/{id}/tools/{name}/calls` do: the grant decides
    /// whether the action runs, not what it sends.
    ///
    /// The call runs in a tracked task. The action runs to its end and the
    /// call log gets the entry, also when the caller drops this future. An
    /// action is code of the app: a stop between two of its writes would
    /// leave half a change.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for an unknown token, [`Error::GrantRefused`]
    /// when a grant of the chain refuses the call, [`Error::Invalid`] for a
    /// bad purpose, and the errors of [`SanMateo::call_tool`].
    pub async fn grant_tool(
        &self,
        token: &str,
        integration: &str,
        tool: &str,
        input: Value,
        purpose: CallPurpose,
    ) -> Result<Value> {
        let grant = self.grant_by_token(token).await?;
        let san = self.clone();
        let (integration, tool) = (integration.to_owned(), tool.to_owned());
        self.spawn_tracked_with_result(async move {
            san.grant_tool_task(grant, &integration, &tool, input, purpose)
                .await
        })
        .await
        .map_err(|_| grant_task_stopped())?
    }

    /// The task of [`Self::grant_tool`].
    async fn grant_tool_task(
        &self,
        grant: GrantRow,
        integration: &str,
        tool: &str,
        input: Value,
        purpose: CallPurpose,
    ) -> Result<Value> {
        let call = GrantCall::Tool { name: tool };
        let purpose = self
            .purpose_or_log(&grant, integration, &call, purpose)
            .await?;
        let Admitted {
            connection,
            mut log,
            ..
        } = self
            .admit_grant_call(grant, integration, &call, purpose, (None, Some(&input)))
            .await?;
        let key = ConnectionKey::new(integration, &connection.connection_id);
        let result = self.run_tool(&log.environment, &key, tool, input).await;
        log.status = Some(if result.is_ok() { 200 } else { 500 });
        self.log_grant_call(log).await;
        result
    }

    /// Lists the tools of `integration` that the holder of `token` can call
    /// now with [`SanMateo::grant_tool`]: each grant of the chain names the
    /// tool and has write access (ADR 0067). It does not show the name of
    /// another tool.
    ///
    /// The list of a remote MCP server comes from the server, so this is a
    /// call of the grant for each integration: the chain checks it and pays
    /// for it as `GET /`, and the call log has it with that method and path.
    ///
    /// # Errors
    ///
    /// The errors of [`SanMateo::grant_proxy`] before the send, and those of
    /// [`SanMateo::connection_tools`].
    pub async fn grant_tools(
        &self,
        token: &str,
        integration: &str,
        purpose: CallPurpose,
    ) -> Result<Vec<ConnectionTool>> {
        let grant = self.grant_by_token(token).await?;
        let san = self.clone();
        let integration = integration.to_owned();
        self.spawn_tracked_with_result(async move {
            san.grant_tools_task(grant, &integration, purpose).await
        })
        .await
        .map_err(|_| grant_task_stopped())?
    }

    /// The task of [`Self::grant_tools`].
    async fn grant_tools_task(
        &self,
        grant: GrantRow,
        integration: &str,
        purpose: CallPurpose,
    ) -> Result<Vec<ConnectionTool>> {
        let call = TOOL_LIST_CALL;
        let purpose = self
            .purpose_or_log(&grant, integration, &call, purpose)
            .await?;
        let Admitted {
            connection,
            mut log,
            chain,
            ..
        } = self
            .admit_grant_call(grant, integration, &call, purpose, (None, None))
            .await?;
        let result = self.tools_of(&connection).await;
        log.status = Some(if result.is_ok() { 200 } else { 500 });
        self.log_grant_call(log).await;
        let mut tools = result?;
        tools.retain(|t| chain_names_tool(&chain, integration, &t.name));
        Ok(tools)
    }

    /// Writes the call log entry of a call that the app refuses before
    /// [`SanMateo::grant_proxy`] or [`SanMateo::grant_tool`], because it
    /// cannot read the request. The verdict is
    /// [`GRANT_INVALID_REQUEST`]. The REST routes use it for a bad header
    /// or body. The entry keeps only the texts of `purpose` that are valid,
    /// and no reason: the caller gets that in the reply. No grant is
    /// charged.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for an unknown token.
    pub async fn log_invalid_grant_call(
        &self,
        token: &str,
        integration: &str,
        call: &GrantCall<'_>,
        purpose: CallPurpose,
    ) -> Result<()> {
        let grant = self.grant_by_token(token).await?;
        self.log_invalid_call(&grant, integration, call, purpose)
            .await;
        Ok(())
    }

    /// Writes the entry in a tracked task: a caller that goes away during
    /// the write does not keep the call out of the log.
    async fn log_invalid_call(
        &self,
        grant: &GrantRow,
        integration: &str,
        call: &GrantCall<'_>,
        purpose: CallPurpose,
    ) {
        let mut log = self.call_entry(grant, integration, call, purpose.valid_texts());
        log.verdict = GRANT_INVALID_REQUEST;
        let san = self.clone();
        let written = self.spawn_tracked_with_result(async move { san.log_grant_call(log).await });
        if written.await.is_err() {
            tracing::warn!("the task of a grant call log entry stopped");
        }
    }

    /// The checked `purpose` of `call`. A purpose with a bad text writes
    /// the call log entry and gives the error.
    async fn purpose_or_log(
        &self,
        grant: &GrantRow,
        integration: &str,
        call: &GrantCall<'_>,
        purpose: CallPurpose,
    ) -> Result<CallPurpose> {
        match purpose.clone().checked() {
            Ok(checked) => Ok(checked),
            Err(e) => {
                self.log_invalid_call(grant, integration, call, purpose)
                    .await;
                Err(e)
            }
        }
    }

    /// A new call log entry of `call`, with no connection, no status and
    /// the verdict [`GRANT_ALLOW`].
    fn call_entry(
        &self,
        grant: &GrantRow,
        integration: &str,
        call: &GrantCall<'_>,
        purpose: CallPurpose,
    ) -> GrantCallRow {
        let (method, path) = match call {
            GrantCall::Proxy { method, path } => {
                ((*method).to_owned(), path.unwrap_or_default().to_owned())
            }
            GrantCall::Tool { name } => (TOOL_CALL_METHOD.to_owned(), (*name).to_owned()),
        };
        GrantCallRow {
            id: self.inner.entropy.uuid(),
            environment: grant.environment.clone(),
            grant_id: grant.id,
            integration: integration.to_owned(),
            connection_id: None,
            method,
            path,
            status: None,
            verdict: GRANT_ALLOW,
            at: self.now(),
            goal: purpose.goal,
            intent: purpose.intent,
        }
    }

    /// Checks one call against the chain of `grant` and charges it. On a
    /// refusal it writes the call log entry and gives
    /// [`Error::GrantRefused`]. Otherwise it gives the [`Admitted`] call. A
    /// proxy call gives its `request`, which loses the `Txn-Token` header of
    /// the agent (ADR 0045).
    async fn admit_grant_call(
        &self,
        grant: GrantRow,
        integration: &str,
        call: &GrantCall<'_>,
        purpose: CallPurpose,
        (mut request, tool_input): (Option<&mut ProxyRequest>, Option<&Value>),
    ) -> Result<Admitted> {
        let env = grant.environment.clone();
        let chain = self.grant_chain_of(grant).await?;
        let grant = chain.last().ok_or_else(empty_chain)?;
        let connection = self.grant_connection(grant, integration).await?;
        let mut log = self.call_entry(grant, integration, call, purpose);
        log.connection_id = connection.as_ref().map(|c| c.connection_id.clone());
        let now = log.at;
        let windows = self.chain_windows(&chain, integration).await?;
        let verdict = chain_verdict(
            &chain,
            now,
            integration,
            same_end_user(grant, connection.as_ref()),
            call,
            (log.goal.is_some(), log.intent.is_some()),
            &windows,
        );
        let refuse = |mut log: GrantCallRow, verdict: u8| async move {
            log.verdict = verdict;
            self.log_grant_call(log).await;
            Err(Error::GrantRefused(verdict))
        };
        if verdict != GRANT_ALLOW {
            return refuse(log, verdict).await;
        }
        // The grant allows the method of the request. A provider that obeys
        // a method override runs another one (ADR 0047).
        let provider = self.connection_provider(connection.as_ref());
        if request
            .as_deref()
            .is_some_and(|r| overrides_method(r, provider.as_deref()))
        {
            return refuse(log, GRANT_METHOD).await;
        }
        let has_paths = chain
            .iter()
            .flat_map(|g| &g.integrations)
            .any(|i| i.key == integration && i.paths.is_some());
        if has_paths && request.as_deref().is_some_and(reads_other_path) {
            return refuse(log, GRANT_PATH).await;
        }
        let verdict = connection.as_ref().map_or(GRANT_ALLOW, |c| {
            raw_call_verdict(&chain, integration, self.is_tool_server(&c.provider), call)
        });
        if verdict != GRANT_ALLOW {
            return refuse(log, verdict).await;
        }
        let Some(connection) = connection else {
            return refuse(log, GRANT_OTHER_END_USER).await;
        };
        // Only San Mateo signs a transaction token, so the token of the agent
        // never goes upstream (ADR 0045). The token is made before the
        // approval and the charge, so a key that fails uses neither, and
        // neither does a chain that ends before a token can be live. A tool
        // call sends no request of the agent, so it carries no token. The
        // hash of the call is taken before the new token goes in, so the
        // same call sent again has the same hash (ADR 0050).
        let (txn, hash) =
            match self.sign_and_hash(&chain, &log, call, (request.as_deref_mut(), tool_input)) {
                Err(Error::GrantRefused(verdict)) => return refuse(log, verdict).await,
                signed => signed?,
            };
        let ids: Vec<Uuid> = chain.iter().map(|g| g.id).collect();
        // The hook decides after the chain and before the charge, so a
        // refused call costs no call of the budget (ADR 0049). It decides
        // before the approval step, so a person never decides a call that
        // the hook refuses, and the hook never wastes an approval.
        let verdict = self
            .policy_verdict(|| policy_call(grant, &ids, &connection, &log, call.needs_write()))
            .await;
        if verdict != GRANT_ALLOW {
            return refuse(log, verdict).await;
        }
        if let Some(hash) = hash {
            if let Err(e) = self.pass_approval(grant, integration, hash, &log).await {
                let mut log = log;
                if let Error::GrantRefused(v) = &e {
                    log.verdict = *v;
                } else if matches!(e, Error::ApprovalPending(_)) {
                    log.verdict = GRANT_APPROVAL_PENDING;
                }
                self.log_grant_call(log).await;
                return Err(e);
            }
            // One approval lets one call through. After a 5xx or a network
            // error the provider possibly did the call, so a retry can do
            // it twice. The person did not see the retries of the agent.
            if let Some(request) = request {
                request.retries = 0;
            }
        }
        let charges = chain_charges(&chain, integration);
        // The policy hook and the reads above take time, and other calls can
        // open a new rate window in that time. So the charge reads the time
        // again.
        let charged_at = self.now();
        if !self.inner.store.charge_grants(&charges, charged_at).await? {
            // Another call took the last call or the last window slot. Say
            // which one.
            let windows = self.chain_windows(&chain, integration).await?;
            let verdict = if rate_refuses(&chain, integration, charged_at, &windows) {
                GRANT_RATE_LIMITED
            } else {
                GRANT_EXHAUSTED
            };
            return refuse(log, verdict).await;
        }
        self.signal_exhausted(&env, &ids).await?;
        Ok(Admitted {
            connection,
            charges,
            log,
            chain,
            txn,
        })
    }

    /// The transaction token of a proxy call and the approval hash of the
    /// call. A proxy call loses the `Txn-Token` header of the agent first.
    /// A tool call has no token. The hash is `Some` exactly when a grant of
    /// the chain holds the call for an approval ([`chain_needs_approval`]):
    /// it reads the full body, and nothing else uses it.
    fn sign_and_hash(
        &self,
        chain: &[GrantRow],
        log: &GrantCallRow,
        call: &GrantCall<'_>,
        (request, tool_input): (Option<&mut ProxyRequest>, Option<&Value>),
    ) -> Result<(Option<SignedTxnToken>, Option<String>)> {
        let held = chain_needs_approval(chain, call.needs_write());
        let hash = |r: &ProxyRequest| self.approval_call_hash(&log.integration, r);
        let Some(request) = request else {
            let hash = held.then(|| hash(&tool_call_request(&log.path, tool_input)));
            return Ok((None, hash));
        };
        request
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(TXN_TOKEN_HEADER));
        let txn = self.txn_token(&log.environment, chain, &txn_call(log, call.needs_write()))?;
        Ok((txn, held.then(|| hash(request))))
    }

    /// The rate windows of the chain for `integration`. No store read when
    /// no grant of the chain has a rate window for it.
    async fn chain_windows(
        &self,
        chain: &[GrantRow],
        integration: &str,
    ) -> Result<Vec<GrantWindowRow>> {
        let ids: Vec<Uuid> = chain
            .iter()
            .filter(|g| {
                g.integrations
                    .iter()
                    .any(|i| i.key == integration && i.rate.is_some())
            })
            .map(|g| g.id)
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut rows = self.inner.store.list_grant_windows(&ids).await?;
        rows.retain(|w| w.integration == integration);
        Ok(rows)
    }

    /// Sends the `request` that `grants` paid for with `connection`,
    /// the row that the grant picked. The proxy does not read the row again.
    /// The path never picks the host: any base URL override is dropped.
    async fn send_picked(
        &self,
        env: &str,
        integration: &str,
        connection: ConnectionRow,
        mut request: ProxyRequest,
        (grants, txn): (PayingGrants<'_>, Option<TxnTokens<'_>>),
    ) -> Result<ProxyResponse> {
        request.base_url_override = None;
        let key = ConnectionKey::new(integration, &connection.connection_id);
        let conn = self
            .connection_from_row(env, &key, connection, GetOptions::default())
            .await?;
        self.proxy_charged(env, &key, conn, request, grants, txn)
            .await
    }

    /// Tells the holder of `token` whether a `method` call to `integration`
    /// with `purpose` would go through now. This is the preflight of
    /// [`SanMateo::grant_proxy`]: it gives the same verdict, but it sends
    /// nothing upstream, charges no call and writes no call log entry. It
    /// does not check a path: [`SanMateo::grant_preflight_call`] does.
    ///
    /// The verdict is advice. A call of another holder of the chain can use
    /// the last call between the check and the call, and the proxy decides
    /// again at each call. With a call policy hook, the check asks the hook
    /// too, with no path (ADR 0049).
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::Invalid`] for a goal or an intent that is too long or has a
    /// control character.
    pub async fn grant_preflight(
        &self,
        token: &str,
        integration: &str,
        method: &str,
        purpose: CallPurpose,
    ) -> Result<GrantCheck> {
        let call = GrantCall::Proxy { method, path: None };
        self.grant_preflight_call(token, integration, call, purpose)
            .await
    }

    /// Tells the holder of `token` whether `call` to `integration` with
    /// `purpose` would go through now: a proxy call with its method and,
    /// when given, its path, or a tool call. The path can have a query
    /// string, as the endpoint of the call has. The preflight of
    /// [`SanMateo::grant_proxy`] and [`SanMateo::grant_tool`], with the
    /// rules of [`SanMateo::grant_preflight`].
    ///
    /// # Errors
    ///
    /// The errors of [`SanMateo::grant_preflight`].
    pub async fn grant_preflight_call(
        &self,
        token: &str,
        integration: &str,
        call: GrantCall<'_>,
        purpose: CallPurpose,
    ) -> Result<GrantCheck> {
        let grant = self.grant_by_token(token).await?;
        let purpose = purpose.checked()?;
        let chain = self.grant_chain(&grant).await?;
        let connection = self.grant_connection(&grant, integration).await?;
        let windows = self.chain_windows(&chain, integration).await?;
        let now = self.now();
        // The rules and the hook get the path in the form of the proxy. The
        // query can ask for another method, which the proxy refuses.
        let path;
        let (call, overrides) = match call {
            GrantCall::Proxy {
                method,
                path: Some(endpoint),
            } => {
                path = call_path(endpoint);
                let call = GrantCall::Proxy {
                    method,
                    path: Some(&path),
                };
                let request = ProxyRequest::new(method, endpoint);
                let provider = self.connection_provider(connection.as_ref());
                (call, overrides_method(&request, provider.as_deref()))
            }
            other => (other, false),
        };
        let mut verdict = chain_verdict(
            &chain,
            now,
            integration,
            same_end_user(&grant, connection.as_ref()),
            &call,
            (purpose.goal.is_some(), purpose.intent.is_some()),
            &windows,
        );
        if verdict == GRANT_ALLOW && overrides {
            verdict = GRANT_METHOD;
        }
        if verdict == GRANT_ALLOW {
            verdict = connection.as_ref().map_or(GRANT_OTHER_END_USER, |c| {
                raw_call_verdict(&chain, integration, self.is_tool_server(&c.provider), &call)
            });
        }
        // The same check as the call: a proxy call needs a live transaction
        // token (ADR 0045).
        if verdict == GRANT_ALLOW
            && matches!(call, GrantCall::Proxy { .. })
            && !self.txn_token_can_live(&grant.environment, &chain, integration, ms(now))?
        {
            verdict = GRANT_EXPIRED;
        }
        if verdict == GRANT_ALLOW
            && let Some(c) = &connection
        {
            verdict = self
                .policy_verdict(|| PolicyCall {
                    id: self.inner.entropy.uuid(),
                    environment: grant.environment.clone(),
                    grant_id: grant.id,
                    chain: chain.iter().map(|g| g.id).collect(),
                    grant_name: grant.display_name.clone(),
                    end_user_id: grant.end_user_id.clone(),
                    integration: integration.to_owned(),
                    connection_id: c.connection_id.clone(),
                    method: match call {
                        GrantCall::Proxy { method, .. } => method.to_ascii_uppercase(),
                        GrantCall::Tool { .. } => TOOL_CALL_METHOD.to_owned(),
                    },
                    path: match call {
                        GrantCall::Proxy { path, .. } => path.map(str::to_owned),
                        GrantCall::Tool { name } => Some(name.to_owned()),
                    },
                    write: call.needs_write(),
                    goal: purpose.goal.clone(),
                    intent: purpose.intent.clone(),
                    at: self.now(),
                })
                .await;
        }
        // `GET /grant` shows the connection state of each integration of the
        // grant. Show it here for those integrations only, so that a check
        // tells nothing about the other connections of the end user.
        let listed = grant.integrations.iter().any(|i| i.key == integration);
        Ok(GrantCheck {
            verdict,
            connected: listed.then_some(connection.is_some()),
            calls_left: chain
                .iter()
                .filter_map(|g| g.max_uses.map(|m| m.saturating_sub(g.uses)))
                .min(),
            window_calls_left: window_calls_left(&chain, integration, now, &windows),
            needs_approval: chain_needs_approval(&chain, call.needs_write()),
        })
    }

    /// The newest connection of the end user of `grant` for `integration`
    /// that still works.
    async fn grant_connection(
        &self,
        grant: &GrantRow,
        integration: &str,
    ) -> Result<Option<ConnectionRow>> {
        let filter = ConnectionFilter {
            provider_config_key: Some(integration.to_owned()),
            end_user_id: Some(grant.end_user_id.clone()),
            ..ConnectionFilter::default()
        };
        Ok(self
            .inner
            .store
            .list_connections(&grant.environment, &filter)
            .await?
            .into_iter()
            .filter(|c| !c.refresh_exhausted)
            .max_by_key(|c| (c.created_at, c.id)))
    }

    /// The catalog entry of a connection, if both exist.
    fn connection_provider(&self, connection: Option<&ConnectionRow>) -> Option<Arc<Provider>> {
        self.catalog().get(&connection?.provider)
    }

    /// The approval step of a held call. `Ok` when a live approval of the
    /// same call let it through: the approval is used then. Otherwise the
    /// error: [`Error::ApprovalPending`] with the live pending request or a
    /// new one, or [`Error::GrantRefused`] with [`GRANT_APPROVAL_DENIED`].
    async fn pass_approval(
        &self,
        grant: &GrantRow,
        integration: &str,
        hash: String,
        log: &GrantCallRow,
    ) -> Result<()> {
        let env = &grant.environment;
        let now = self.now();
        let mut live = self
            .inner
            .store
            .find_grant_approval(env, grant.id, &hash)
            .await?
            .filter(|a| approval_live(a.used_at.is_some(), ms(now), ms(a.expires_at)));
        // Each turn after the first one means that an equal call used an
        // approval in between, so the loop ends when those calls end.
        loop {
            if let Some(a) = &live {
                match approval_check(true, true, a.state.policy()) {
                    GRANT_ALLOW => {
                        if self.inner.store.use_grant_approval(env, a.id, now).await? {
                            return Ok(());
                        }
                        // Another call used the approval first. This call
                        // waits for the next request.
                    }
                    GRANT_APPROVAL_PENDING => {
                        return Err(Error::ApprovalPending(Box::new(self.approval_ticket(a)?)));
                    }
                    _ => return Err(Error::GrantRefused(GRANT_APPROVAL_DENIED)),
                }
            }
            // An equal call can add its request after the read above. Then
            // the store gives that request, which can also be decided.
            live = Some(
                self.park_approval(
                    grant,
                    integration,
                    &log.method,
                    &log.path,
                    hash.clone(),
                    log.goal.clone(),
                    log.intent.clone(),
                    now,
                )
                .await?,
            );
        }
    }

    /// The verdict of the call policy hook for the call that `call` makes:
    /// [`GRANT_ALLOW`] with no hook. With no hook, `call` does not run. The
    /// hook fails closed: an error and a time out refuse the call
    /// (ADR 0049).
    async fn policy_verdict(&self, call: impl FnOnce() -> PolicyCall) -> u8 {
        let Some(hook) = &self.inner.policy else {
            return GRANT_ALLOW;
        };
        let call = call();
        let decided = crate::runtime::timeout(
            &*self.inner.runtime,
            hook.timeout,
            hook.policy.decide(&call),
        )
        .await;
        let outcome = match decided {
            Ok(Ok(PolicyDecision::Permit)) => PDP_PERMIT,
            Ok(Ok(PolicyDecision::Deny)) => PDP_DENY,
            Ok(Err(e)) => {
                tracing::warn!(grant = %call.grant_id, error = %e, "the call policy gave no decision");
                PDP_ERROR
            }
            Err(_) => {
                tracing::warn!(grant = %call.grant_id, "the call policy timed out");
                PDP_ERROR
            }
        };
        policy_hook_verdict(outcome)
    }

    async fn log_grant_call(&self, mut row: GrantCallRow) {
        // The agent selects these texts. A refused call must be in the log
        // too, so U+0000 does not stop the write.
        row.integration = replace_nul(row.integration);
        row.method = replace_nul(row.method);
        row.path = replace_nul(row.path);
        if let Err(e) = self.inner.store.insert_grant_call(row).await {
            tracing::warn!(code = e.code(), "a grant call log entry was not written");
        }
    }
}

/// The error for a grant chain with no grant. [`SanMateo::grant_chain_of`]
/// always gives the grant itself, so this does not occur.
fn empty_chain() -> Error {
    Error::Internal("the grant chain is empty".to_owned())
}

/// The request that stands for a tool call in its approval hash: the
/// method [`TOOL_CALL_METHOD`], the tool name as the path, and the input as
/// the body. The same tool call sent again has the same hash (ADR 0050).
fn tool_call_request(tool: &str, input: Option<&Value>) -> ProxyRequest {
    let mut request = ProxyRequest::new(TOOL_CALL_METHOD, tool);
    request.body = input.map(Value::to_string).unwrap_or_default().into_bytes();
    request
}

/// The call that the policy hook decides on, for the proxy call of `log`.
fn policy_call(
    grant: &GrantRow,
    chain: &[Uuid],
    connection: &ConnectionRow,
    log: &GrantCallRow,
    write: bool,
) -> PolicyCall {
    PolicyCall {
        id: log.id,
        environment: grant.environment.clone(),
        grant_id: grant.id,
        chain: chain.to_vec(),
        grant_name: grant.display_name.clone(),
        end_user_id: grant.end_user_id.clone(),
        integration: log.integration.clone(),
        connection_id: connection.connection_id.clone(),
        method: log.method.to_ascii_uppercase(),
        path: Some(log.path.clone()),
        write,
        goal: log.goal.clone(),
        intent: log.intent.clone(),
        at: log.at,
    }
}

/// Whether `connection` belongs to the end user of `grant`. The store
/// filter already picks the end user. The kernel checks it again, so a store
/// bug cannot lend one end user's account.
fn same_end_user(grant: &GrantRow, connection: Option<&ConnectionRow>) -> bool {
    connection.is_some_and(|c| {
        c.end_user
            .as_ref()
            .is_some_and(|u| u.id == grant.end_user_id)
    })
}

/// Whether a grant of the chain holds the call until a person approves it.
pub(super) fn chain_needs_approval(chain: &[GrantRow], needs_write: bool) -> bool {
    chain
        .iter()
        .any(|g| approval_needed(g.approval.policy(), needs_write))
}

/// The verdict of the chain for one call: the first refusal, root first,
/// or [`GRANT_ALLOW`] when each grant allows the call.
///
/// For each grant: [`grant_check`], then the finer rules of its entry for
/// the integration, then [`purpose_check`], then its rate window.
pub(super) fn chain_verdict(
    chain: &[GrantRow],
    now: DateTime<Utc>,
    integration: &str,
    same_end_user: bool,
    call: &GrantCall<'_>,
    (has_goal, has_intent): (bool, bool),
    windows: &[GrantWindowRow],
) -> u8 {
    for g in chain {
        let entry = g.integrations.iter().find(|i| i.key == integration);
        let mut verdict = grant_check(
            g.revoked_at.is_some(),
            ms(now),
            ms(g.expires_at),
            g.uses,
            g.max_uses.unwrap_or(u64::MAX),
            same_end_user,
            entry.is_some(),
            entry.is_some_and(|i| i.write),
            call.needs_write(),
        );
        if verdict == GRANT_ALLOW
            && let Some(entry) = entry
        {
            verdict = rules_verdict(entry, call);
        }
        if verdict == GRANT_ALLOW {
            verdict = purpose_check(g.require_purpose, has_goal, has_intent);
        }
        if verdict == GRANT_ALLOW && window_left(g, integration, now, windows) == Some(0) {
            verdict = GRANT_RATE_LIMITED;
        }
        if verdict != GRANT_ALLOW {
            return verdict;
        }
    }
    GRANT_ALLOW
}

/// The verdict for a proxy call to a provider that can be a remote MCP
/// server (`tool_server`). When a grant of the chain names tools for it, the
/// tool route is the only way to its tools (ADR 0067).
pub(super) fn raw_call_verdict(
    chain: &[GrantRow],
    integration: &str,
    tool_server: bool,
    call: &GrantCall<'_>,
) -> u8 {
    if matches!(call, GrantCall::Tool { .. }) {
        return GRANT_ALLOW;
    }
    let names_tools = chain
        .iter()
        .flat_map(|g| &g.integrations)
        .any(|i| i.key == integration && i.tools.is_some());
    tool_server_check(tool_server, names_tools, call.needs_write())
}

/// Whether each grant of the chain lets the holder call the tool `name`.
fn chain_names_tool(chain: &[GrantRow], integration: &str, name: &str) -> bool {
    chain.iter().all(|g| {
        g.integrations.iter().any(|i| {
            i.key == integration
                && i.write
                && rules_verdict(i, &GrantCall::Tool { name }) == GRANT_ALLOW
        })
    })
}

/// The calls left now in the rate window of `grant` for `integration`.
/// `None`: the grant has no rate window for it.
fn window_left(
    grant: &GrantRow,
    integration: &str,
    now: DateTime<Utc>,
    windows: &[GrantWindowRow],
) -> Option<u64> {
    let rate = grant
        .integrations
        .iter()
        .find(|i| i.key == integration)?
        .rate?;
    let row = windows
        .iter()
        .find(|w| w.grant_id == grant.id && w.integration == integration);
    let (allowed, _, uses) = rate_window_charge(
        ms(now),
        row.is_some(),
        row.map_or(0, |w| ms(w.window_start)),
        row.map_or(0, |w| w.uses),
        rate.calls,
        rate.window_ms,
    );
    // An allowed charge leaves `calls - uses` after it, so one more before.
    Some(if allowed {
        rate.calls.saturating_sub(uses).saturating_add(1)
    } else {
        0
    })
}

/// The fewest calls left now in the rate windows of the chain for
/// `integration`. `None`: no grant of the chain has a rate window for it.
fn window_calls_left(
    chain: &[GrantRow],
    integration: &str,
    now: DateTime<Utc>,
    windows: &[GrantWindowRow],
) -> Option<u64> {
    chain
        .iter()
        .filter_map(|g| window_left(g, integration, now, windows))
        .min()
}

/// A proxy call that is ready to send, with its log entry still open.
struct PaidCall {
    admitted: Admitted,
    /// Whether the call needs write access.
    write: bool,
    request: ProxyRequest,
    entry: OpenEntry,
}

/// How a proxy call ended, for its log entry.
struct CallEnd {
    verdict: u8,
    status: Option<u16>,
}

/// The open log entry of a proxy call. [`SanMateo::admit_in_task`] writes
/// the entry when this closes or drops.
struct OpenEntry {
    end: oneshot::Sender<CallEnd>,
    /// Ends when the entry is in the log.
    written: oneshot::Receiver<()>,
}

impl OpenEntry {
    /// Gives the end of the call to the task, and waits for the write. A
    /// drop during the wait changes nothing: the task has the end.
    async fn close(self, end: CallEnd) {
        if self.end.send(end).is_err() || self.written.await.is_err() {
            tracing::warn!("the task of a grant call log entry stopped");
        }
    }
}

/// The error for a grant call whose task panicked or was dropped.
fn grant_task_stopped() -> Error {
    Error::Internal("the grant call task stopped".to_owned())
}

/// A grant call that passed each check and is charged.
struct Admitted {
    /// The connection that makes the call.
    connection: ConnectionRow,
    /// The charges for each retry.
    charges: Vec<GrantCharge>,
    /// The call log entry to finish.
    log: GrantCallRow,
    /// The grants of the call, root first.
    chain: Vec<GrantRow>,
    /// The transaction token of the first send, when the integration gets
    /// one.
    txn: Option<SignedTxnToken>,
}

/// The facts of the call of `log` for its transaction tokens.
fn txn_call(log: &GrantCallRow, write: bool) -> TxnCall<'_> {
    TxnCall {
        id: log.id,
        integration: &log.integration,
        method: &log.method,
        path: &log.path,
        write,
        intent: log.intent.as_deref(),
        at: log.at,
    }
}

/// `true` when a rate window of the chain refuses a call now.
fn rate_refuses(
    chain: &[GrantRow],
    integration: &str,
    now: DateTime<Utc>,
    windows: &[GrantWindowRow],
) -> bool {
    window_calls_left(chain, integration, now, windows) == Some(0)
}

/// One charge for each grant of the chain, each with the rate window of
/// its entry for `integration`.
fn chain_charges(chain: &[GrantRow], integration: &str) -> Vec<GrantCharge> {
    chain
        .iter()
        .map(|g| GrantCharge {
            id: g.id,
            rate: g
                .integrations
                .iter()
                .find(|i| i.key == integration)
                .and_then(|i| i.rate)
                .map(|window| RateCharge {
                    integration: integration.to_owned(),
                    window,
                }),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_get_head_and_options_are_reads() {
        for m in ["GET", "get", "HEAD", "OPTIONS"] {
            assert!(!method_needs_write(m), "{m}");
        }
        for m in [
            "POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "PROPFIND",
        ] {
            assert!(method_needs_write(m), "{m}");
        }
    }

    #[test]
    fn narrowing_keeps_common_integrations_and_the_weaker_access() {
        let gi = |k: &str, w: bool| GrantIntegration::new(k, w);
        let parent = [gi("github", false), gi("linear", true)];
        let asked = [gi("linear", true), gi("github", true), gi("slack", true)];
        assert_eq!(
            narrow_integrations(&parent, &asked),
            vec![gi("linear", true), gi("github", false)]
        );
        assert!(narrow_integrations(&parent, &[gi("slack", true)]).is_empty());
    }

    #[tokio::test]
    async fn only_a_call_that_a_grant_holds_gets_an_approval_hash() {
        let san = SanMateo::builder()
            .server_url("https://sm.example.com")
            .environment(crate::EnvironmentConfig::new("dev", "sk_test"))
            .key_ring(crate::KeyRing::new("k1", rand::random()).unwrap())
            .transport(std::sync::Arc::new(crate::MemoryTransport::new()))
            .build()
            .unwrap();
        san.create_integration(
            "dev",
            crate::NewIntegration {
                unique_key: "github".to_owned(),
                provider: "github".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                ..crate::NewIntegration::default()
            },
        )
        .await
        .unwrap();
        for (approval, held_read, held_write) in [
            (ApprovalMode::None, false, false),
            (ApprovalMode::Writes, false, true),
            (ApprovalMode::All, true, true),
        ] {
            let spec = GrantSpec {
                display_name: "agent".to_owned(),
                end_user_id: "user-1".to_owned(),
                integrations: vec![GrantIntegration::new("github", true)],
                expires_in_ms: 60_000,
                max_uses: None,
                require_purpose: false,
                approval,
                require_dpop: false,
                dpop_jkt: None,
            };
            let id = san.create_grant("dev", spec).await.unwrap().grant.id;
            let row = san.inner.store.get_grant("dev", id).await.unwrap().unwrap();
            let hash = |call: &GrantCall<'_>, request: Option<&mut ProxyRequest>| {
                let log = san.call_entry(&row, "github", call, CallPurpose::default());
                let chain = std::slice::from_ref(&row);
                san.sign_and_hash(chain, &log, call, (request, None))
                    .unwrap()
                    .1
            };
            for (method, held) in [("GET", held_read), ("POST", held_write)] {
                let mut request = ProxyRequest::new(method, "/issues");
                let want = held.then(|| san.approval_call_hash("github", &request));
                let call = GrantCall::Proxy {
                    method,
                    path: Some("/issues"),
                };
                assert_eq!(
                    hash(&call, Some(&mut request)),
                    want,
                    "{approval:?} {method}"
                );
            }
            // A tool call counts as a write.
            let tool = GrantCall::Tool { name: "note" };
            assert_eq!(hash(&tool, None).is_some(), held_write, "{approval:?}");
        }
    }
}
