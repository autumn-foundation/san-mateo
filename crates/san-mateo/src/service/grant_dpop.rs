//! The DPoP sender check of a grant request (ADR 0046).
//!
//! A grant with `require_dpop` takes only `Authorization: DPoP` requests
//! with a good proof of the key of the grant. A grant with no key yet is
//! bound by the first good proof, with a compare-and-swap in the store.
//! A grant without `require_dpop` takes only bearer requests.
//!
//! [`SanMateo::grant_sender`] makes the check. The HTTP routes of a grant
//! holder call it before they act. The in-process API (`GrantCaller`) has
//! no network sender to prove, so it does not call it.

use super::SanMateo;
use crate::dpop::{ProofRequest, check_proof};
use crate::error::{Error, Result};
use crate::policy::{SENDER_ALLOW, SENDER_BIND, SENDER_WRONG_KEY, sender_check};
use crate::store::GrantRow;

/// How one HTTP request presents a grant token.
#[derive(Debug, Clone, Copy)]
pub struct GrantPresentation<'a> {
    /// The grant token.
    pub token: &'a str,
    /// `true` for `Authorization: DPoP`, `false` for `Authorization: Bearer`.
    pub dpop_scheme: bool,
    /// The `DPoP` header, if the request has one.
    pub proof: Option<&'a str>,
    /// The HTTP method, in upper case.
    pub method: &'a str,
    /// The URLs of the request that a proof can name, each normalized with
    /// [`crate::dpop::normalize_htu`].
    pub urls: &'a [String],
}

impl SanMateo {
    /// Checks the sender of a grant request, and binds a grant that
    /// requires DPoP and has no key to the key of a good proof. Returns
    /// the grant.
    ///
    /// A proof is good when [`check_proof`] accepts it and its `jti` is new.
    /// The store keeps each `jti` until the proof is too old.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::DpopRefused`] with the `SENDER_*` verdict when the check
    /// fails.
    pub async fn grant_sender(&self, p: &GrantPresentation<'_>) -> Result<GrantRow> {
        let mut grant = self.grant_by_token(p.token).await?;
        let now = self.now();
        let checked = match (p.dpop_scheme, p.proof) {
            (true, Some(proof)) => check_proof(
                proof,
                &ProofRequest {
                    method: p.method,
                    urls: p.urls,
                    token: p.token,
                    now_ms: crate::clock::to_ms(now),
                },
            )
            .ok(),
            _ => None,
        };
        let key_match = |g: &GrantRow| {
            checked
                .as_ref()
                .is_some_and(|c| g.dpop_jkt.as_deref() == Some(c.jkt.as_str()))
        };
        let verdict = |g: &GrantRow, proof_ok: bool| {
            sender_check(
                g.require_dpop,
                g.dpop_jkt.is_some(),
                p.dpop_scheme,
                proof_ok,
                key_match(g),
            )
        };
        let mut v = verdict(&grant, checked.is_some());
        if let Some(c) = checked
            .as_ref()
            .filter(|_| matches!(v, SENDER_ALLOW | SENDER_BIND))
        {
            let first = self
                .first_use(&["dpop", &c.jkt, &c.jti], c.keep_until_ms(), now)
                .await?;
            if !first {
                v = verdict(&grant, false);
            }
        }
        if v == SENDER_BIND
            && let Some(c) = &checked
        {
            let won = self
                .inner
                .store
                .bind_grant_key(&grant.environment, grant.id, &c.jkt)
                .await?;
            if won {
                tracing::info!(grant = %grant.id, "grant bound to a DPoP key");
                grant.dpop_jkt = Some(c.jkt.clone());
                v = SENDER_ALLOW;
            } else {
                // Another request bound the grant first: compare again.
                grant = self.grant_by_token(p.token).await?;
                v = if key_match(&grant) {
                    SENDER_ALLOW
                } else {
                    SENDER_WRONG_KEY
                };
            }
        }
        if v == SENDER_ALLOW {
            Ok(grant)
        } else {
            Err(Error::DpopRefused(v))
        }
    }
}
