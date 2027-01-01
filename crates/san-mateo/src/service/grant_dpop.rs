//! The DPoP sender check of a request (ADR 0046).
//!
//! A grant with `require_dpop` takes only `Authorization: DPoP` requests
//! with a good proof of the key of the grant. A grant with no key yet is
//! bound by the first good proof, with a compare-and-swap in the store.
//! A grant without `require_dpop` takes only bearer requests.
//!
//! An API key from a DPoP sign-in has a key too. It takes only DPoP
//! requests with a proof of that key. Other secret keys take only bearer
//! requests.
//!
//! [`SanMateo::grant_sender`] and [`SanMateo::authorize_sender`] make the
//! check. The HTTP routes call them before they act. A token exchange
//! makes the same check of its subject grant. The in-process API
//! (`GrantCaller`) has no network sender to prove, so it does not call
//! them.

use super::{Principal, SanMateo, TokenUse};
use crate::dpop::{CheckedProof, ProofRequest, check_proof};
use crate::error::{Error, Result};
use crate::policy::{SENDER_ALLOW, SENDER_BIND, SENDER_WRONG_KEY, sender_check};
use crate::store::GrantRow;

/// How one HTTP request presents an access token: a grant token or a
/// secret key.
#[derive(Debug, Clone, Copy)]
pub struct TokenPresentation<'a> {
    /// The access token.
    pub token: &'a str,
    /// `true` for `Authorization: DPoP`, `false` for `Authorization: Bearer`.
    pub dpop_scheme: bool,
    /// The `DPoP` header, if the request has one.
    pub proof: Option<&'a str>,
    /// The HTTP method, in upper case.
    pub method: &'a str,
    /// The URLs of the request that a proof can name, each normalized with
    /// [`crate::dpop::normalize_htu`]. Read only for a DPoP request with a
    /// proof, so it can be empty for any other request.
    pub urls: &'a [String],
}

impl SanMateo {
    /// Checks a proof against a request and records its `jti`. Returns the
    /// proof when [`check_proof`] accepts it and its `jti` is new. The
    /// store keeps each `jti` until the proof is too old. `token` is the
    /// access token of a resource request, `None` at the token endpoint.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub(super) async fn fresh_proof(
        &self,
        proof: &str,
        method: &str,
        urls: &[String],
        token: Option<&str>,
    ) -> Result<Option<CheckedProof>> {
        let now = self.now();
        let Ok(checked) = check_proof(
            proof,
            &ProofRequest {
                method,
                urls,
                token,
                now_ms: crate::clock::to_ms(now),
            },
        ) else {
            return Ok(None);
        };
        let first = self
            .first_use(
                &["dpop", &checked.jkt, &checked.jti],
                checked.keep_until_ms(),
                now,
            )
            .await?;
        Ok(first.then_some(checked))
    }

    /// The proof of a resource request: `None` without the DPoP scheme or
    /// without a fresh proof.
    async fn presented_proof(&self, p: &TokenPresentation<'_>) -> Result<Option<CheckedProof>> {
        match (p.dpop_scheme, p.proof) {
            (true, Some(proof)) => {
                self.fresh_proof(proof, p.method, p.urls, Some(p.token))
                    .await
            }
            _ => Ok(None),
        }
    }

    /// Checks the sender of a grant request, and binds a grant that
    /// requires DPoP and has no key to the key of a good proof. Returns
    /// the grant.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::DpopRefused`] with the `SENDER_*` verdict when the check
    /// fails.
    pub async fn grant_sender(&self, p: &TokenPresentation<'_>) -> Result<GrantRow> {
        self.grant_sender_at(p, "").await
    }

    /// Does [`Self::grant_sender`] for a request to `path`. The call log of
    /// a decoy shows the path (ADR 0069).
    pub(crate) async fn grant_sender_at(
        &self,
        p: &TokenPresentation<'_>,
        path: &str,
    ) -> Result<GrantRow> {
        let used = TokenUse {
            method: p.method,
            path,
        };
        let grant = self.grant_by_token_at(p.token, used).await?;
        let checked = self.presented_proof(p).await?;
        let jkt = checked.as_ref().map(|c| c.jkt.as_str());
        let (grant, v) = self.check_or_bind(grant, p.dpop_scheme, jkt).await?;
        if v == SENDER_ALLOW {
            Ok(grant)
        } else {
            Err(Error::DpopRefused(v))
        }
    }

    /// Runs [`sender_check`] for a grant, and binds a grant that requires
    /// DPoP and has no key to `jkt`. `jkt` is the key of a fresh proof.
    /// Returns the grant with its key and the `SENDER_*` verdict. The
    /// verdict is never `SENDER_BIND`.
    ///
    /// # Errors
    ///
    /// Store errors, and [`Error::Unauthorized`] when the grant is gone
    /// after a lost bind.
    pub(super) async fn check_or_bind(
        &self,
        mut grant: GrantRow,
        dpop_scheme: bool,
        jkt: Option<&str>,
    ) -> Result<(GrantRow, u8)> {
        let key_match = |g: &GrantRow| jkt.is_some() && g.dpop_jkt.as_deref() == jkt;
        let v = sender_check(
            grant.require_dpop,
            grant.dpop_jkt.is_some(),
            dpop_scheme,
            jkt.is_some(),
            key_match(&grant),
        );
        let (SENDER_BIND, Some(key)) = (v, jkt) else {
            return Ok((grant, v));
        };
        let store = &self.inner.store;
        if store
            .bind_grant_key(&grant.environment, grant.id, key)
            .await?
        {
            tracing::info!(grant = %grant.id, "grant bound to a DPoP key");
            grant.dpop_jkt = Some(key.to_owned());
            return Ok((grant, SENDER_ALLOW));
        }
        // Another request bound the grant first: compare again.
        let grant = store
            .get_grant(&grant.environment, grant.id)
            .await?
            .ok_or_else(|| Error::Unauthorized("the grant token is not valid".to_owned()))?;
        let v = if key_match(&grant) {
            SENDER_ALLOW
        } else {
            SENDER_WRONG_KEY
        };
        Ok((grant, v))
    }

    /// Finds the caller of a request that sends a secret key, and checks
    /// its sender. A key from a DPoP sign-in needs a good proof of its
    /// key. Every other key needs the bearer scheme. A secret key is never
    /// bound at first use: its key comes from the token endpoint.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] when no key matches, and
    /// [`Error::DpopRefused`] with the `SENDER_*` verdict when the check
    /// fails.
    pub async fn authorize_sender(&self, p: &TokenPresentation<'_>) -> Result<Principal> {
        self.authorize_sender_at(p, "").await
    }

    /// Does [`Self::authorize_sender`] for a request to `path`. The call log
    /// of a decoy shows the path (ADR 0069).
    pub(crate) async fn authorize_sender_at(
        &self,
        p: &TokenPresentation<'_>,
        path: &str,
    ) -> Result<Principal> {
        let used = TokenUse {
            method: p.method,
            path,
        };
        let (principal, jkt) = self.authorize_key(p.token, used).await?;
        let checked = self.presented_proof(p).await?;
        let key_match = checked
            .as_ref()
            .is_some_and(|c| jkt.as_deref() == Some(c.jkt.as_str()));
        let v = sender_check(
            jkt.is_some(),
            true,
            p.dpop_scheme,
            checked.is_some(),
            key_match,
        );
        if v == SENDER_ALLOW {
            Ok(principal)
        } else {
            Err(Error::DpopRefused(v))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::policy::{SENDER_BAD_PROOF, SENDER_NEEDS_DPOP};
    use crate::service::{EnvironmentConfig, GrantSpec, NewIntegration};
    use crate::store::{ApprovalMode, GrantIntegration};

    /// A service and a grant that requires DPoP and has no key.
    async fn unbound_grant() -> (SanMateo, GrantRow) {
        let san = SanMateo::builder()
            .server_url("https://sm.example.com")
            .environment(EnvironmentConfig::new("dev", "sk_test"))
            .key_ring(crate::KeyRing::new("k1", rand::random()).unwrap())
            .transport(Arc::new(crate::MemoryTransport::new()))
            .build()
            .unwrap();
        san.create_integration(
            "dev",
            NewIntegration {
                unique_key: "github".to_owned(),
                provider: "github".to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(crate::Secret::new("secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
        let created = san
            .create_grant(
                "dev",
                GrantSpec {
                    display_name: "agent".to_owned(),
                    end_user_id: "user-1".to_owned(),
                    integrations: vec![GrantIntegration::new("github", false)],
                    expires_in_ms: 60_000,
                    max_uses: None,
                    require_purpose: false,
                    approval: ApprovalMode::None,
                    require_dpop: true,
                    dpop_jkt: None,
                },
            )
            .await
            .unwrap();
        let row = san
            .inner
            .store
            .get_grant("dev", created.grant.id)
            .await
            .unwrap()
            .unwrap();
        (san, row)
    }

    #[tokio::test]
    async fn a_request_that_loses_the_bind_is_compared_with_the_winner() {
        let (san, stale) = unbound_grant().await;
        let (won, v) = san
            .check_or_bind(stale.clone(), true, Some("key-a"))
            .await
            .unwrap();
        assert_eq!(v, SENDER_ALLOW);
        assert_eq!(won.dpop_jkt.as_deref(), Some("key-a"));

        // Both requests read the grant before the bind.
        for (key, want) in [("key-a", SENDER_ALLOW), ("key-b", SENDER_WRONG_KEY)] {
            let (now, v) = san
                .check_or_bind(stale.clone(), true, Some(key))
                .await
                .unwrap();
            assert_eq!(v, want, "{key}");
            assert_eq!(now.dpop_jkt.as_deref(), Some("key-a"));
        }
    }

    #[tokio::test]
    async fn a_request_with_no_good_proof_binds_nothing() {
        let (san, row) = unbound_grant().await;
        for (scheme, want) in [(false, SENDER_NEEDS_DPOP), (true, SENDER_BAD_PROOF)] {
            let (now, v) = san.check_or_bind(row.clone(), scheme, None).await.unwrap();
            assert_eq!(v, want);
            assert_eq!(now.dpop_jkt, None);
        }
        let stored = san.inner.store.get_grant("dev", row.id).await.unwrap();
        assert_eq!(stored.unwrap().dpop_jkt, None);
    }
}
