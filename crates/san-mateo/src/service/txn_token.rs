//! Transaction tokens on grant calls (ADR 0045).
//!
//! A grant call goes upstream with the credential of the end user. The
//! upstream sees the end user and nothing more: not the agent, not the
//! grants that it narrowed, and not why it calls. For an integration that
//! asks for it, the grant proxy adds a short signed JWT in the `Txn-Token`
//! header. Its shape follows OAuth Transaction Tokens
//! (`draft-ietf-oauth-transaction-tokens`) and Transaction Tokens for
//! Agents (`draft-oauth-transaction-tokens-for-agents`):
//!
//! - `sub` is the end user of the grant.
//! - `act` is the grant that made the call.
//! - `actchain` holds the grants above it, root first.
//! - `txn` is the id of the call log entry. It is also the `metadata.uid`
//!   of the OCSF event of the call (ADR 0022), so a downstream log joins
//!   the log of San Mateo.
//! - `agentic_ctx.intent` is the intent of the call, only when the owner
//!   turns it on.
//!
//! The upstream checks the signature with the key set at
//! `GET /txn-token/{env}/jwks`. The token never outlives its grant chain
//! and lives at most [`MAX_TXN_TOKEN_TTL_MS`]: the Verus spec proves both.
//! Each retry of a call gets a new token with the same `txn`, so a token is
//! live when it goes out.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{SanMateo, invalid};
use crate::error::{Error, Result};
use crate::policy::{GRANT_EXPIRED, MAX_TXN_TOKEN_TTL_MS, txn_token_expiry_ms, txn_token_live};
use crate::secret::Secret;
use crate::store::GrantRow;

/// The header that carries a transaction token, in lower case.
pub const TXN_TOKEN_HEADER: &str = "txn-token";

/// The JWT `typ` of a transaction token.
pub const TXN_TOKEN_TYP: &str = "txntoken+jwt";

/// The default life of a transaction token: 1 minute.
pub const DEFAULT_TXN_TOKEN_TTL_MS: u64 = 60_000;

/// The prefix of the `sub` of each actor: the grant id follows.
pub const GRANT_ACTOR_PREFIX: &str = "urn:san-mateo:grant:";

/// The `req_wl` of each transaction token: the workload that asked for
/// it.
pub const TXN_TOKEN_WORKLOAD: &str = "san-mateo-grant-proxy";

/// The transaction tokens of an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnTokenConfig {
    /// The RSA private key that signs, as PEM (PKCS#1 or PKCS#8), 2048 to
    /// 8192 bits.
    pub key: Secret,
    /// The `kid` of the key in the key set.
    pub kid: String,
    /// The life of each token, in milliseconds: 1000 to
    /// [`MAX_TXN_TOKEN_TTL_MS`].
    pub ttl_ms: u64,
    /// Put the intent of the call in `agentic_ctx.intent`. The intent is
    /// untrusted text of the agent, so it is off by default (ADR 0023).
    pub intent: bool,
    /// The integrations whose calls get a token, each with its audience.
    pub audiences: Vec<TxnTokenAudience>,
}

impl TxnTokenConfig {
    /// Makes a configuration with the default life and no intent.
    #[must_use]
    pub fn new(key: impl Into<Secret>, kid: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            kid: kid.into(),
            ttl_ms: DEFAULT_TXN_TOKEN_TTL_MS,
            intent: false,
            audiences: Vec::new(),
        }
    }

    /// Adds an integration whose calls get a token for `audience`.
    #[must_use]
    pub fn audience(mut self, integration: impl Into<String>, audience: impl Into<String>) -> Self {
        self.audiences.push(TxnTokenAudience {
            integration: integration.into(),
            audience: audience.into(),
        });
        self
    }

    /// The audience of the tokens of `integration`. `None`: its calls get
    /// no token.
    #[must_use]
    pub fn audience_of(&self, integration: &str) -> Option<&str> {
        self.audiences
            .iter()
            .find(|a| a.integration == integration)
            .map(|a| a.audience.as_str())
    }

    /// Checks the configuration.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not an RSA PEM key of 2048 to
    /// 8192 bits, an empty `kid`, a life out of range, no audience, an
    /// empty name, or an integration that is listed twice.
    pub fn validate(&self) -> Result<()> {
        let (n, _) = crate::sig::rs256_public(self.key.expose())
            .map_err(|_| invalid("txn_token.key is not an RSA PEM private key"))?;
        let bits = n.len() * 8;
        if !(crate::sig::RSA_MIN_BITS..=crate::sig::RSA_MAX_BITS).contains(&bits) {
            return Err(invalid("txn_token.key must have 2048 to 8192 bits"));
        }
        if self.kid.is_empty() {
            return Err(invalid("txn_token.kid must not be empty"));
        }
        if !(1_000..=MAX_TXN_TOKEN_TTL_MS).contains(&self.ttl_ms) {
            return Err(invalid("txn_token.ttl_ms must be 1000 to 300000"));
        }
        if self.audiences.is_empty() {
            return Err(invalid("txn_token needs at least one integration"));
        }
        let mut seen = BTreeSet::new();
        for a in &self.audiences {
            if a.integration.is_empty() || a.audience.is_empty() {
                return Err(invalid(
                    "each txn_token integration needs a key and an audience",
                ));
            }
            if !seen.insert(a.integration.as_str()) {
                return Err(invalid(format!(
                    "txn_token lists the integration {} twice",
                    a.integration
                )));
            }
        }
        Ok(())
    }
}

/// One integration whose grant calls get a transaction token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnTokenAudience {
    /// The integration key.
    pub integration: String,
    /// The `aud` of its tokens: the trust domain of the upstream, for
    /// example `api.acme.example`.
    pub audience: String,
}

/// The facts of one grant call that a transaction token holds.
#[derive(Debug, Clone, Copy)]
pub struct TxnCall<'a> {
    /// The id of the call log entry.
    pub id: Uuid,
    /// The integration key.
    pub integration: &'a str,
    /// The upper-case HTTP method.
    pub method: &'a str,
    /// The path, with no query string.
    pub path: &'a str,
    /// The call needs write access.
    pub write: bool,
    /// The intent of the call, when the agent gave one.
    pub intent: Option<&'a str>,
    /// The time of the send.
    pub at: DateTime<Utc>,
}

/// The transaction tokens of the sends of one grant call.
pub(super) struct TxnTokens<'a> {
    /// The grants of the call, root first.
    pub(super) chain: &'a [GrantRow],
    /// The facts of the call. Its `at` is not used: each token has the time
    /// of its send.
    pub(super) call: TxnCall<'a>,
    /// The token of the next send.
    pub(super) current: SignedTxnToken,
}

/// One signed transaction token.
pub(super) struct SignedTxnToken {
    pub(super) token: String,
    expires_at_ms: u64,
}

impl SignedTxnToken {
    /// Tells whether the token is live at `now_ms`, as the upstream reads
    /// it.
    pub(super) const fn live(&self, now_ms: u64) -> bool {
        txn_token_live(now_ms, self.expires_at_ms)
    }
}

/// The `sub` of the actor of a grant.
#[must_use]
pub fn grant_actor(id: Uuid) -> String {
    format!("{GRANT_ACTOR_PREFIX}{id}")
}

fn ms(t: DateTime<Utc>) -> u64 {
    u64::try_from(t.timestamp_millis()).unwrap_or(0)
}

/// The expiry of a token that is made at `now` for a call through `chain`.
fn expiry_ms(chain: &[GrantRow], now: u64, ttl_ms: u64) -> u64 {
    let chain_end = chain.iter().map(|g| ms(g.expires_at)).min().unwrap_or(0);
    txn_token_expiry_ms(now, ttl_ms, chain_end)
}

/// The claims of the transaction token of `call` through `chain` (root
/// first, the grant of the token last). `with_intent` adds the intent of
/// the call.
///
/// # Errors
///
/// [`Error::Internal`] for an empty chain.
pub fn txn_token_claims(
    issuer: &str,
    audience: &str,
    ttl_ms: u64,
    with_intent: bool,
    chain: &[GrantRow],
    call: &TxnCall<'_>,
) -> Result<Value> {
    let (grant, above) = chain
        .split_last()
        .ok_or_else(|| Error::Internal("a grant call has no grant chain".to_owned()))?;
    let now = ms(call.at);
    let exp = expiry_ms(chain, now, ttl_ms);
    let actchain: Vec<Value> = above
        .iter()
        .map(|g| {
            json!({
                "sub": grant_actor(g.id),
                "iss": issuer,
                "iat": ms(g.created_at) / 1000,
            })
        })
        .collect();
    let class = if call.write { "write" } else { "read" };
    let mut claims = json!({
        "iss": issuer,
        "aud": audience,
        "iat": now / 1000,
        "exp": exp / 1000,
        "txn": call.id.to_string(),
        "sub": grant.end_user_id,
        "scope": format!("{}:{class}", call.integration),
        "req_wl": TXN_TOKEN_WORKLOAD,
        "tctx": {
            "integration": call.integration,
            "method": call.method,
            "path": call.path,
        },
        "act": {"sub": grant_actor(grant.id)},
        "actchain": actchain,
    });
    if with_intent && let Some(intent) = call.intent {
        claims["agentic_ctx"] = json!({"intent": intent});
    }
    Ok(claims)
}

impl SanMateo {
    /// The `iss` of the transaction tokens of an environment. Its key set
    /// is at `<issuer>/jwks`.
    #[must_use]
    pub fn txn_token_issuer(&self, env: &str) -> String {
        format!(
            "{}/txn-token/{env}",
            self.inner.config.server_url.trim_end_matches('/')
        )
    }

    /// The public key set of the transaction tokens of an environment, as
    /// a JWK Set (`GET /txn-token/{env}/jwks`). `None` for an unknown
    /// environment and for one with no transaction tokens.
    ///
    /// # Errors
    ///
    /// [`Error::Internal`] when the key is not valid. The build of the
    /// service checks it, so this does not occur.
    pub fn txn_token_jwks(&self, env: &str) -> Result<Option<Value>> {
        let Some(config) = self
            .environment(env)
            .ok()
            .and_then(|e| e.txn_tokens.as_ref())
        else {
            return Ok(None);
        };
        let (n, e) = crate::sig::rs256_public(config.key.expose())
            .map_err(|_| Error::Internal("the transaction token key is not valid".to_owned()))?;
        Ok(Some(json!({"keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": config.kid,
            "n": URL_SAFE_NO_PAD.encode(n),
            "e": URL_SAFE_NO_PAD.encode(e),
        }]})))
    }

    /// Tells whether a token that is made at `now_ms` for a call to
    /// `integration` through `chain` is live. `true` when the environment
    /// gives no token to the integration: the call needs none.
    pub(super) fn txn_token_can_live(
        &self,
        env: &str,
        chain: &[GrantRow],
        integration: &str,
        now_ms: u64,
    ) -> Result<bool> {
        Ok(self
            .environment(env)?
            .txn_tokens
            .as_ref()
            .filter(|c| c.audience_of(integration).is_some())
            .is_none_or(|c| txn_token_live(now_ms, expiry_ms(chain, now_ms, c.ttl_ms))))
    }

    /// The signed transaction token of one send of a grant call. `None` when
    /// the environment gives none to the integration of the call.
    ///
    /// # Errors
    ///
    /// [`Error::GrantRefused`] with [`GRANT_EXPIRED`] when the chain ends
    /// before the next whole second, because `exp` has whole seconds and the
    /// token is dead at once. [`Error::Internal`] when the key does not sign.
    pub(super) fn txn_token(
        &self,
        env: &str,
        chain: &[GrantRow],
        call: &TxnCall<'_>,
    ) -> Result<Option<SignedTxnToken>> {
        let Some(config) = self.environment(env)?.txn_tokens.as_ref() else {
            return Ok(None);
        };
        let Some(audience) = config.audience_of(call.integration) else {
            return Ok(None);
        };
        let now = ms(call.at);
        let expires_at_ms = expiry_ms(chain, now, config.ttl_ms);
        if !txn_token_live(now, expires_at_ms) {
            return Err(Error::GrantRefused(GRANT_EXPIRED));
        }
        let claims = txn_token_claims(
            &self.txn_token_issuer(env),
            audience,
            config.ttl_ms,
            config.intent,
            chain,
            call,
        )?;
        let header = json!({"alg": "RS256", "typ": TXN_TOKEN_TYP, "kid": config.kid});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = crate::sig::rs256_sign(config.key.expose(), input.as_bytes())
            .map_err(|_| Error::Internal("the transaction token key does not sign".to_owned()))?;
        Ok(Some(SignedTxnToken {
            token: format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)),
            expires_at_ms,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    use crate::store::GrantIntegration;

    fn row(id: u128, parent: Option<u128>, expires_s: i64) -> GrantRow {
        GrantRow {
            id: Uuid::from_u128(id),
            environment: "dev".to_owned(),
            parent_id: parent.map(Uuid::from_u128),
            display_name: format!("agent {id}"),
            end_user_id: "user-1".to_owned(),
            token_hash: String::new(),
            integrations: vec![GrantIntegration::new("billing", true)],
            expires_at: Utc.timestamp_opt(expires_s, 0).unwrap(),
            require_purpose: false,
            approval: crate::store::ApprovalMode::None,
            require_dpop: false,
            dpop_jkt: None,
            max_uses: None,
            uses: 0,
            created_at: Utc
                .timestamp_opt(1_700_000_000 + i64::try_from(id).unwrap(), 0)
                .unwrap(),
            revoked_at: None,
            last_used_at: None,
            actor: None,
        }
    }

    fn call(at_s: i64) -> TxnCall<'static> {
        TxnCall {
            id: Uuid::from_u128(42),
            integration: "billing",
            method: "POST",
            path: "/v1/invoices",
            write: true,
            intent: Some("send the March invoice"),
            at: Utc.timestamp_opt(at_s, 0).unwrap(),
        }
    }

    #[test]
    fn the_claims_name_the_end_user_the_actor_and_the_chain_root_first() {
        let chain = [
            row(1, None, 1_800_000_000),
            row(2, Some(1), 1_800_000_000),
            row(3, Some(2), 1_800_000_000),
        ];
        let c = txn_token_claims(
            "https://sm/txn-token/dev",
            "billing.acme",
            60_000,
            false,
            &chain,
            &call(1_700_000_100),
        )
        .unwrap();
        assert_eq!(c["sub"], "user-1");
        assert_eq!(c["aud"], "billing.acme");
        assert_eq!(c["iss"], "https://sm/txn-token/dev");
        assert_eq!(c["txn"], Uuid::from_u128(42).to_string());
        assert_eq!(c["act"]["sub"], grant_actor(Uuid::from_u128(3)));
        let ac = c["actchain"].as_array().unwrap();
        assert_eq!(ac.len(), 2, "the actor is not in its own chain");
        assert_eq!(ac[0]["sub"], grant_actor(Uuid::from_u128(1)));
        assert_eq!(ac[1]["sub"], grant_actor(Uuid::from_u128(2)));
        assert_eq!(ac[0]["iat"], 1_700_000_001);
        assert_eq!(c["scope"], "billing:write");
        assert_eq!(c["tctx"]["method"], "POST");
        assert_eq!(c["tctx"]["path"], "/v1/invoices");
        assert_eq!(c["req_wl"], TXN_TOKEN_WORKLOAD);
        assert_eq!(c["iat"], 1_700_000_100);
        assert_eq!(c["exp"], 1_700_000_160);
        assert!(c.get("agentic_ctx").is_none(), "no intent by default");
    }

    #[test]
    fn a_root_grant_has_an_empty_chain_and_a_read_scope() {
        let chain = [row(1, None, 1_800_000_000)];
        let mut read = call(1_700_000_100);
        read.write = false;
        let c = txn_token_claims("i", "a", 60_000, true, &chain, &read).unwrap();
        assert_eq!(c["actchain"], json!([]));
        assert_eq!(c["scope"], "billing:read");
        assert_eq!(c["agentic_ctx"]["intent"], "send the March invoice");
        read.intent = None;
        let c = txn_token_claims("i", "a", 60_000, true, &chain, &read).unwrap();
        assert!(c.get("agentic_ctx").is_none());
    }

    #[test]
    fn the_token_ends_with_the_first_grant_of_the_chain_to_expire() {
        let chain = [
            row(1, None, 1_800_000_000),
            row(2, Some(1), 1_700_000_110),
            row(3, Some(2), 1_800_000_000),
        ];
        let c = txn_token_claims("i", "a", 300_000, false, &chain, &call(1_700_000_100)).unwrap();
        assert_eq!(c["exp"], 1_700_000_110);
    }

    #[test]
    fn an_empty_chain_is_an_internal_error() {
        assert!(txn_token_claims("i", "a", 1_000, false, &[], &call(1)).is_err());
    }

    #[cfg(feature = "aws-lc")]
    #[test]
    fn the_configuration_is_checked() {
        let pem = crate::jwt::testing::rsa_pem();
        let ok = TxnTokenConfig::new(pem.clone(), "k1").audience("billing", "billing.acme");
        assert!(ok.validate().is_ok());
        assert_eq!(ok.audience_of("billing"), Some("billing.acme"));
        assert_eq!(ok.audience_of("github"), None);
        let bad = [
            TxnTokenConfig::new("not a key", "k1").audience("billing", "b"),
            TxnTokenConfig::new(pem.clone(), "").audience("billing", "b"),
            TxnTokenConfig {
                ttl_ms: 999,
                ..ok.clone()
            },
            TxnTokenConfig {
                ttl_ms: MAX_TXN_TOKEN_TTL_MS + 1,
                ..ok.clone()
            },
            TxnTokenConfig::new(pem.clone(), "k1"),
            TxnTokenConfig::new(pem.clone(), "k1").audience("billing", ""),
            TxnTokenConfig::new(pem, "k1").audience("", "b"),
            ok.audience("billing", "other"),
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{:?}", b.audiences);
        }
    }
}
