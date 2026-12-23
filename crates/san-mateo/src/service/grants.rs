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
//! The store keeps only the lookup hash of a grant token: the token shows
//! one time, in the reply of [`SanMateo::create_grant`] or
//! [`SanMateo::narrow_grant`].

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::transmitter::GrantEnd;
use super::txn_token::{TXN_TOKEN_HEADER, TxnCall};
use super::{GetOptions, Principal, SanMateo, invalid};
use crate::call_policy::{PolicyCall, PolicyDecision};
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::policy::{
    GRANT_ALLOW, GRANT_APPROVAL_DENIED, GRANT_APPROVAL_PENDING, GRANT_EXHAUSTED,
    GRANT_OTHER_END_USER, PDP_DENY, PDP_ERROR, PDP_PERMIT, approval_check, approval_live,
    approval_needed, grant_check, grant_narrow_approval, grant_narrow_purpose, policy_hook_verdict,
    purpose_check,
};
use crate::proxy::{ProxyRequest, ProxyResponse};
use crate::purpose::CallPurpose;
use crate::secret::Secret;
use crate::store::{
    ApprovalMode, ConnectionFilter, ConnectionRow, GrantActor, GrantCallRow, GrantIntegration,
    GrantRow,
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
    /// The integrations. `None`: those of the parent.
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

pub(super) fn check_integrations(list: &[GrantIntegration]) -> Result<()> {
    if list.is_empty() {
        return Err(invalid("integrations must not be empty"));
    }
    let mut seen = BTreeSet::new();
    for i in list {
        if !seen.insert(i.key.as_str()) {
            return Err(invalid(format!("integration {} is listed twice", i.key)));
        }
    }
    Ok(())
}

/// The calls that a grant has left. `u64::MAX` when it has no limit.
fn left(row: &GrantRow) -> u64 {
    row.max_uses
        .map_or(u64::MAX, |max| max.saturating_sub(row.uses))
}

/// The integrations of a child: those that both list, with write access
/// only when both have it. The order is the order of the request.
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
                .map(|p| GrantIntegration {
                    key: a.key.clone(),
                    write: p.write && a.write,
                })
        })
        .collect()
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
        check_integrations(&spec.integrations)?;
        if let Some(jkt) = &spec.dpop_jkt {
            check_jkt(jkt)?;
        }
        for i in &spec.integrations {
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
            integrations: spec.integrations,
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
        let integrations = match &spec.integrations {
            Some(asked) => {
                check_integrations(asked)?;
                narrow_integrations(&parent.integrations, asked)
            }
            None => parent.integrations.clone(),
        };
        if integrations.is_empty() {
            return Err(invalid("the parent grant lists none of these integrations"));
        }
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
    /// the retries. Each call, allowed or refused, gets an entry in the call log,
    /// with no body, header or query string. The entry has the goal and the
    /// intent of `request.purpose`, which never go upstream. A grant with
    /// `require_purpose` refuses a call without them (ADR 0023).
    ///
    /// For an integration that the environment lists in
    /// [`super::TxnTokenConfig`], the call carries a signed transaction
    /// token in the `Txn-Token` header, with the end user, the grant and
    /// the grants above it (ADR 0045). A `Txn-Token` header of the agent
    /// never goes upstream.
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
        mut request: ProxyRequest,
    ) -> Result<ProxyResponse> {
        let grant = self.grant_by_token(token).await?;
        let purpose = std::mem::take(&mut request.purpose).checked()?;
        let env = grant.environment.clone();
        let chain = self.grant_chain_of(grant).await?;
        let grant = chain.last().ok_or_else(empty_chain)?;
        let needs_write = method_needs_write(&request.method);
        let path = request
            .endpoint
            .split_once('?')
            .map_or(request.endpoint.as_str(), |(p, _)| p)
            .to_owned();
        let connection = self.grant_connection(grant, integration).await?;
        let now = self.now();
        let mut log = GrantCallRow {
            id: self.inner.entropy.uuid(),
            environment: env.clone(),
            grant_id: grant.id,
            integration: integration.to_owned(),
            connection_id: connection.as_ref().map(|c| c.connection_id.clone()),
            method: request.method.clone(),
            path,
            status: None,
            verdict: GRANT_ALLOW,
            at: now,
            goal: purpose.goal,
            intent: purpose.intent,
        };
        let verdict = chain_verdict(
            &chain,
            now,
            integration,
            same_end_user(grant, connection.as_ref()),
            needs_write,
            (log.goal.is_some(), log.intent.is_some()),
        );
        if verdict != GRANT_ALLOW {
            log.verdict = verdict;
            self.log_grant_call(log).await;
            return Err(Error::GrantRefused(verdict));
        }
        let Some(connection) = connection else {
            log.verdict = GRANT_OTHER_END_USER;
            self.log_grant_call(log).await;
            return Err(Error::GrantRefused(GRANT_OTHER_END_USER));
        };
        // Only San Mateo signs a transaction token, so the token of the agent
        // never goes upstream (ADR 0045). The token is made before the
        // charge, so a key that fails charges no call.
        request
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(TXN_TOKEN_HEADER));
        let txn = self.txn_token(
            &env,
            &chain,
            &TxnCall {
                id: log.id,
                integration,
                method: &log.method,
                path: &log.path,
                write: needs_write,
                intent: log.intent.as_deref(),
                at: now,
            },
        )?;
        let ids: Vec<Uuid> = chain.iter().map(|g| g.id).collect();
        // The hook decides after the chain and before the charge, so a
        // refused call costs no call of the budget (ADR 0049). It decides
        // before the approval step, so a person never decides a call that
        // the hook refuses, and the hook never wastes an approval.
        let verdict = self
            .policy_verdict(|| policy_call(grant, &ids, &connection, &log, needs_write))
            .await;
        if verdict != GRANT_ALLOW {
            log.verdict = verdict;
            self.log_grant_call(log).await;
            return Err(Error::GrantRefused(verdict));
        }
        // The hash of the call is taken before the new token goes in, so
        // the same call sent again has the same hash (ADR 0050).
        if chain_needs_approval(&chain, needs_write) {
            let hash = self.approval_call_hash(integration, &request);
            if let Err(e) = self.pass_approval(grant, integration, hash, &log).await {
                if let Error::GrantRefused(v) = &e {
                    log.verdict = *v;
                } else if matches!(e, Error::ApprovalPending(_)) {
                    log.verdict = GRANT_APPROVAL_PENDING;
                }
                self.log_grant_call(log).await;
                return Err(e);
            }
        }
        if let Some(token) = txn {
            request.headers.push((TXN_TOKEN_HEADER.to_owned(), token));
        }
        if !self.inner.store.charge_grants(&ids, now).await? {
            log.verdict = GRANT_EXHAUSTED;
            self.log_grant_call(log).await;
            return Err(Error::GrantRefused(GRANT_EXHAUSTED));
        }
        self.signal_exhausted(&env, &ids).await?;
        let result = self
            .send_picked(&env, integration, connection, request, &ids)
            .await;
        log.status = result.as_ref().ok().map(|r| r.status);
        self.log_grant_call(log).await;
        result
    }

    /// Sends the charged `request` of the grants `ids` with `connection`,
    /// the row that the grant picked. The proxy does not read the row again.
    /// The path never picks the host: any base URL override is dropped.
    async fn send_picked(
        &self,
        env: &str,
        integration: &str,
        connection: ConnectionRow,
        mut request: ProxyRequest,
        ids: &[Uuid],
    ) -> Result<ProxyResponse> {
        request.base_url_override = None;
        let key = ConnectionKey::new(integration, &connection.connection_id);
        let conn = self
            .connection_from_row(env, &key, connection, GetOptions::default())
            .await?;
        self.proxy_charged(env, &key, conn, request, ids).await
    }

    /// Tells the holder of `token` whether a `method` call to `integration`
    /// with `purpose` would go through now. This is the preflight of
    /// [`SanMateo::grant_proxy`]: it gives the same verdict, but it sends
    /// nothing upstream, charges no call and writes no call log entry.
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
        let grant = self.grant_by_token(token).await?;
        let purpose = purpose.checked()?;
        let chain = self.grant_chain(&grant).await?;
        let connection = self.grant_connection(&grant, integration).await?;
        let mut verdict = chain_verdict(
            &chain,
            self.now(),
            integration,
            same_end_user(&grant, connection.as_ref()),
            method_needs_write(method),
            (purpose.goal.is_some(), purpose.intent.is_some()),
        );
        if verdict == GRANT_ALLOW && connection.is_none() {
            verdict = GRANT_OTHER_END_USER;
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
                    method: method.to_ascii_uppercase(),
                    path: None,
                    write: method_needs_write(method),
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
            needs_approval: chain_needs_approval(&chain, method_needs_write(method)),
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
        let found = self
            .inner
            .store
            .find_grant_approval(env, grant.id, &hash)
            .await?;
        let live = found
            .as_ref()
            .filter(|a| approval_live(a.used_at.is_some(), ms(now), ms(a.expires_at)));
        let verdict = approval_check(
            true,
            live.is_some(),
            live.map_or(crate::policy::APPROVAL_PENDING, |a| a.state.policy()),
        );
        match (verdict, live) {
            (GRANT_ALLOW, Some(a)) => {
                if self.inner.store.use_grant_approval(env, a.id, now).await? {
                    return Ok(());
                }
                // Another call used the approval first. This call waits
                // for a new one.
            }
            (GRANT_APPROVAL_PENDING, Some(a)) => {
                return Err(Error::ApprovalPending(Box::new(self.approval_ticket(a)?)));
            }
            (GRANT_APPROVAL_PENDING | GRANT_ALLOW, None) => {}
            _ => return Err(Error::GrantRefused(GRANT_APPROVAL_DENIED)),
        }
        let row = self
            .new_approval(
                grant,
                integration,
                &log.method,
                &log.path,
                hash,
                log.goal.clone(),
                log.intent.clone(),
                now,
            )
            .await?;
        Err(Error::ApprovalPending(Box::new(
            self.approval_ticket(&row)?,
        )))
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

    async fn log_grant_call(&self, row: GrantCallRow) {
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
fn chain_needs_approval(chain: &[GrantRow], needs_write: bool) -> bool {
    chain
        .iter()
        .any(|g| approval_needed(g.approval.policy(), needs_write))
}

/// The verdict of the chain for one call: the first refusal, root first,
/// or [`GRANT_ALLOW`] when each grant allows the call.
fn chain_verdict(
    chain: &[GrantRow],
    now: DateTime<Utc>,
    integration: &str,
    same_end_user: bool,
    needs_write: bool,
    (has_goal, has_intent): (bool, bool),
) -> u8 {
    for g in chain {
        let entry = g.integrations.iter().find(|i| i.key == integration);
        let verdict = grant_check(
            g.revoked_at.is_some(),
            ms(now),
            ms(g.expires_at),
            g.uses,
            g.max_uses.unwrap_or(u64::MAX),
            same_end_user,
            entry.is_some(),
            entry.is_some_and(|i| i.write),
            needs_write,
        );
        let verdict = if verdict == GRANT_ALLOW {
            purpose_check(g.require_purpose, has_goal, has_intent)
        } else {
            verdict
        };
        if verdict != GRANT_ALLOW {
            return verdict;
        }
    }
    GRANT_ALLOW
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
        let gi = |k: &str, w: bool| GrantIntegration {
            key: k.to_owned(),
            write: w,
        };
        let parent = [gi("github", false), gi("linear", true)];
        let asked = [gi("linear", true), gi("github", true), gi("slack", true)];
        assert_eq!(
            narrow_integrations(&parent, &asked),
            vec![gi("linear", true), gi("github", false)]
        );
        assert!(narrow_integrations(&parent, &[gi("slack", true)]).is_empty());
    }
}
