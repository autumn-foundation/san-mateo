//! Decoy grants: a grant token that opens nothing, and that tells the owner
//! when somebody uses it (ADR 0069).
//!
//! The owner puts the token of a decoy where only a thief looks: an
//! environment file, a repository, the memory of an agent. No agent has a
//! reason to use it, so each use means that somebody read that place.
//!
//! A decoy is a grant that lists no integration. [`SanMateo::create_grant`]
//! and [`SanMateo::narrow_grant`] never make such a grant, and the grant
//! check refuses each call of one. Each route answers a decoy token as it
//! answers an unknown token, so the reply does not tell a thief what the
//! token is.

use super::grants::{from_ms, ms};
use super::{Grant, GrantCall, GrantCreated, GrantSpec, Principal, SanMateo};
use crate::error::Result;
use crate::policy::{DECOY_ALERT, DECOY_NONE, GRANT_DECOY, decoy_use};
use crate::purpose::CallPurpose;
use crate::store::{ApprovalMode, GrantCharge, GrantRow};
use crate::webhook::{DecoyEvent, WebhookEvent};

/// The shortest time between two alerts of one decoy: 5 minutes. The call
/// log has each use.
pub const DECOY_ALERT_WINDOW_MS: u64 = 5 * 60 * 1000;

/// The method that the call log shows for the use of a decoy token with no
/// HTTP request: a call of a method of [`SanMateo`]. Its path is empty.
pub const TOKEN_USE_METHOD: &str = "TOKEN";

/// What a new decoy shows to its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoySpec {
    /// The name to show, for example the place where the token is.
    pub display_name: String,
    /// The end user of the agent that the decoy watches. The alert names
    /// this person.
    pub end_user_id: String,
    /// The life of the decoy, in milliseconds.
    pub expires_in_ms: u64,
}

/// Where somebody used a token: the method and the path of the request,
/// with no query string.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TokenUse<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
}

impl TokenUse<'_> {
    /// A use with no HTTP request.
    pub(crate) const IN_PROCESS: Self = Self {
        method: TOKEN_USE_METHOD,
        path: "",
    };
}

impl Grant {
    /// `true` for a decoy grant (ADR 0069).
    #[must_use]
    pub const fn is_decoy(&self) -> bool {
        self.integrations.is_empty()
    }
}

impl GrantRow {
    /// `true` for a decoy grant (ADR 0069).
    #[must_use]
    pub const fn is_decoy(&self) -> bool {
        self.integrations.is_empty()
    }
}

impl SanMateo {
    /// Adds a decoy grant as `principal`, as `POST /grants/decoy`. A caller
    /// key with an expiry cuts the life of the decoy to that expiry.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::create_decoy_grant`].
    pub async fn create_decoy_grant_as(
        &self,
        principal: &Principal,
        mut spec: DecoySpec,
    ) -> Result<GrantCreated> {
        super::grants::check_ttl(spec.expires_in_ms)?;
        spec.expires_in_ms = principal.life_within(self.now(), spec.expires_in_ms);
        self.create_decoy_grant(&principal.environment, spec).await
    }

    /// Adds a decoy grant. Its token looks as each other grant token, and
    /// it opens nothing. Each use of the token gets an entry in the call
    /// log of the decoy and sends a `grant_decoy` webhook, at most one in
    /// [`DECOY_ALERT_WINDOW_MS`].
    ///
    /// [`Self::revoke_grant`] ends a decoy. [`Self::revoke_agent_access`]
    /// and a security event of an identity provider do not: a decoy gives
    /// no access.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a bad name, end user, life or
    /// environment.
    pub async fn create_decoy_grant(&self, env: &str, spec: DecoySpec) -> Result<GrantCreated> {
        let spec = GrantSpec {
            display_name: spec.display_name,
            end_user_id: spec.end_user_id,
            integrations: Vec::new(),
            expires_in_ms: spec.expires_in_ms,
            max_uses: None,
            require_purpose: false,
            approval: ApprovalMode::None,
            require_dpop: false,
            dpop_jkt: None,
        };
        self.check_root(env, &spec)?;
        self.insert_root_grant(env, spec, None).await
    }

    /// Returns `true` when `grant` is a decoy: the caller must then answer
    /// as for an unknown token. A live decoy alerts its owner in a tracked
    /// task, so the time of the reply tells a thief nothing and a hang-up
    /// does not stop the alert.
    pub(super) fn trips_decoy(&self, grant: &GrantRow, used: TokenUse<'_>) -> bool {
        let meaning = decoy_use(
            grant.integrations.len(),
            grant.revoked_at.is_some(),
            ms(self.now()),
            ms(grant.expires_at),
        );
        if meaning == DECOY_ALERT {
            let san = self.clone();
            let grant = grant.clone();
            let (method, path) = (used.method.to_owned(), used.path.to_owned());
            self.spawn_tracked(async move { san.alert_decoy(grant, method, path).await });
        }
        meaning != DECOY_NONE
    }

    /// Looks at a grant token on a route that takes none, for example a
    /// secret key route. A thief tries a token there too.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub(super) async fn watch_for_decoy(&self, token: &str, used: TokenUse<'_>) -> Result<()> {
        let hash = self.inner.keys.lookup_hash(token);
        if let Some(grant) = self.inner.store.get_grant_by_hash(&hash).await? {
            self.trips_decoy(&grant, used);
        }
        Ok(())
    }

    /// Counts and logs one use of a decoy, and alerts the owner. A store
    /// error does not stop the alert.
    async fn alert_decoy(&self, grant: GrantRow, method: String, path: String) {
        let call = GrantCall::Proxy {
            method: &method,
            path: Some(&path),
        };
        // The use opens no integration, so the entry names none.
        let mut log = self.call_entry(&grant, "", &call, CallPurpose::default());
        log.verdict = GRANT_DECOY;
        let at = log.at;
        let charge = GrantCharge {
            id: grant.id,
            rate: None,
        };
        match self.inner.store.charge_grants(&[charge], at).await {
            Ok(true) => {}
            // The owner revoked the decoy a moment ago.
            Ok(false) => return,
            Err(e) => {
                tracing::warn!(grant = %grant.id, code = e.code(), "the use of a decoy was not counted");
            }
        }
        self.log_grant_call(log).await;
        tracing::warn!(grant = %grant.id, "somebody used a decoy grant");
        let quiet_until = ms(at).saturating_add(DECOY_ALERT_WINDOW_MS);
        let id = grant.id.to_string();
        // All processes share the window: it is in the store.
        if matches!(
            self.first_use(&["decoy", &id], quiet_until, at).await,
            Ok(false)
        ) {
            return;
        }
        let event = WebhookEvent::Decoy(DecoyEvent {
            environment: grant.environment.clone(),
            grant_id: grant.id,
            display_name: grant.display_name,
            end_user_id: grant.end_user_id,
            method,
            path,
            used_at: from_ms(ms(at)),
        });
        self.spawn_webhook(&grant.environment, None, event);
    }
}
