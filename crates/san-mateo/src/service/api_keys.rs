//! Environment API keys with scopes, and the webhook signing key rotation.
//!
//! The secret key of an environment in the configuration has full access.
//! More keys live in the store, each with a set of scopes. The store keeps
//! only the lookup hash of a key secret: the secret shows one time, in the
//! reply of [`SanMateo::create_api_key`].

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{GRANT_TOKEN_PREFIX, SanMateo, TokenUse, invalid};
use crate::error::{Error, Result};
use crate::scopes::{FULL_ACCESS, ScopeSet};
use crate::secret::Secret;
use crate::store::{ApiKeyRow, EnvironmentStateRow};

/// The prefix of an environment API key secret.
pub const API_KEY_PREFIX: &str = "smk_";

/// A request writes `last_used_at` only when the stored value is older than
/// this, so a busy key does not write on each request.
pub const LAST_USED_RESOLUTION_MS: i64 = 60_000;

/// The caller of an API request: an environment and the scopes of its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// The environment id.
    pub environment: String,
    /// The scopes of the key.
    pub scopes: ScopeSet,
    /// The id of a stored API key. `None` for the key in the configuration.
    pub api_key: Option<Uuid>,
    /// The expiry of the key. `None`: no expiry. An MCP sign-in token has
    /// one (ADR 0018).
    pub expires_at: Option<DateTime<Utc>>,
}

impl Principal {
    /// Returns a life of `ms` from `now`, cut so that it does not end
    /// after the expiry of the key. A key cannot make access that lives
    /// longer than the key. The result is at least 1.
    #[must_use]
    pub fn life_within(&self, now: DateTime<Utc>, ms: u64) -> u64 {
        self.expires_at.map_or(ms, |end| {
            let left = u64::try_from((end - now).num_milliseconds()).unwrap_or(0);
            ms.min(left).max(1)
        })
    }
}

/// An environment API key, with no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKey {
    /// The id.
    pub id: Uuid,
    /// The name to show.
    pub display_name: String,
    /// The scopes.
    pub scopes: Vec<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The last time that a request used the key, to the minute.
    pub last_used_at: Option<DateTime<Utc>>,
    /// The key works only before this time. `None`: no expiry.
    pub expires_at: Option<DateTime<Utc>>,
}

/// A new API key and its secret. The secret shows only this one time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyCreated {
    /// The key.
    pub key: ApiKey,
    /// The secret.
    pub secret: Secret,
}

fn to_api_key(row: ApiKeyRow) -> ApiKey {
    ApiKey {
        id: row.id,
        display_name: row.display_name,
        scopes: row.scopes,
        created_at: row.created_at,
        last_used_at: row.last_used_at,
        expires_at: row.expires_at,
    }
}

fn signing_key_aad(env: &str) -> Vec<u8> {
    crate::crypto::aad(&["environment_webhook_signing_key", env])
}

impl SanMateo {
    /// Finds the caller of an API request from its secret key: the key of
    /// an environment in the configuration (full access), or a stored API
    /// key with its scopes.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] when no key matches.
    /// [`Error::DpopRefused`] for a key from a DPoP sign-in: it needs
    /// [`Self::authorize_sender`] with a proof.
    pub async fn authorize(&self, secret_key: &str) -> Result<Principal> {
        match self.authorize_key(secret_key, TokenUse::IN_PROCESS).await? {
            (p, None) => Ok(p),
            (_, Some(_)) => Err(Error::DpopRefused(crate::policy::SENDER_NEEDS_DPOP)),
        }
    }

    /// Finds the caller of a secret key. Returns the principal and the
    /// DPoP key thumbprint of the key, if it has one (ADR 0046). The token
    /// of a decoy grant alerts the owner, with the request `used` (ADR 0069).
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] when no key matches.
    pub(super) async fn authorize_key(
        &self,
        secret_key: &str,
        used: TokenUse<'_>,
    ) -> Result<(Principal, Option<String>)> {
        if let Ok(env) = self.authenticate(secret_key) {
            return Ok((
                Principal {
                    environment: env.id.clone(),
                    scopes: ScopeSet::full(),
                    api_key: None,
                    expires_at: None,
                },
                None,
            ));
        }
        let deny = || Error::Unauthorized("the secret key is not valid".to_owned());
        if secret_key.starts_with(GRANT_TOKEN_PREFIX) {
            self.watch_for_decoy(secret_key, used).await?;
        }
        if !secret_key.starts_with(API_KEY_PREFIX) {
            return Err(deny());
        }
        let hash = self.inner.keys.lookup_hash(secret_key);
        let row = self
            .inner
            .store
            .get_api_key_by_hash(&hash)
            .await?
            .ok_or_else(deny)?;
        // A key of an environment that the configuration no longer has
        // does not work.
        self.environment(&row.environment).map_err(|_| deny())?;
        let now = self.now();
        if row.expires_at.is_some_and(|end| end <= now) {
            return Err(deny());
        }
        // The create call checks the scopes, so a parse error means a
        // changed row: the key then gets no scope.
        let scopes = ScopeSet::parse(&row.scopes).unwrap_or_else(|_| ScopeSet::none());
        let stale = row
            .last_used_at
            .is_none_or(|t| (now - t).num_milliseconds() >= LAST_USED_RESOLUTION_MS);
        if stale && let Err(e) = self.inner.store.touch_api_key(row.id, now).await {
            tracing::warn!(code = e.code(), "the API key use time was not written");
        }
        Ok((
            Principal {
                environment: row.environment,
                scopes,
                api_key: Some(row.id),
                expires_at: row.expires_at,
            },
            row.dpop_jkt,
        ))
    }

    /// Adds an API key to an environment. With no scopes, the key has full
    /// access (`environment:*`).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad name or an unknown scope,
    /// [`Error::Conflict`] when the name is in use.
    pub async fn create_api_key(
        &self,
        env: &str,
        display_name: &str,
        scopes: Option<Vec<String>>,
    ) -> Result<ApiKeyCreated> {
        self.insert_api_key(env, display_name, scopes, None).await
    }

    /// Adds an API key as `principal`, as `POST
    /// /environments/{env}/api-keys`. A caller key with an expiry gives
    /// the new key the same expiry, so a short-lived key cannot make a key
    /// that lives longer.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::create_api_key`].
    pub async fn create_api_key_as(
        &self,
        principal: &Principal,
        display_name: &str,
        scopes: Option<Vec<String>>,
    ) -> Result<ApiKeyCreated> {
        self.insert_api_key(
            &principal.environment,
            display_name,
            scopes,
            principal.expires_at,
        )
        .await
    }

    async fn insert_api_key(
        &self,
        env: &str,
        display_name: &str,
        scopes: Option<Vec<String>>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<ApiKeyCreated> {
        self.environment(env)?;
        if display_name.is_empty() || display_name.chars().count() > 255 {
            return Err(invalid("display_name must be 1 to 255 characters"));
        }
        let scopes = match scopes {
            None => vec![FULL_ACCESS.to_owned()],
            Some(s) if s.is_empty() => return Err(invalid("scopes must not be empty")),
            Some(s) => s,
        };
        ScopeSet::parse(&scopes)?;
        let secret = format!("{API_KEY_PREFIX}{}", self.inner.entropy.hex(32));
        let row = ApiKeyRow {
            id: self.inner.entropy.uuid(),
            environment: env.to_owned(),
            display_name: display_name.to_owned(),
            key_hash: self.inner.keys.lookup_hash(&secret),
            scopes,
            created_at: self.now(),
            last_used_at: None,
            expires_at,
            dpop_jkt: None,
        };
        self.inner.store.insert_api_key(row.clone()).await?;
        Ok(ApiKeyCreated {
            key: to_api_key(row),
            secret: Secret::new(secret),
        })
    }

    /// Lists the API keys of an environment. The key in the configuration
    /// is not in the list.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn list_api_keys(&self, env: &str) -> Result<Vec<ApiKey>> {
        self.environment(env)?;
        Ok(self
            .inner
            .store
            .list_api_keys(env)
            .await?
            .into_iter()
            .map(to_api_key)
            .collect())
    }

    /// Reads one API key.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownApiKey`].
    pub async fn get_api_key(&self, env: &str, id: Uuid) -> Result<ApiKey> {
        self.list_api_keys(env)
            .await?
            .into_iter()
            .find(|k| k.id == id)
            .ok_or_else(|| Error::UnknownApiKey(id.to_string()))
    }

    /// Deletes an API key. Requests with it fail at once.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownApiKey`].
    pub async fn delete_api_key(&self, env: &str, id: Uuid) -> Result<()> {
        self.environment(env)?;
        if self.inner.store.delete_api_key(env, id).await? {
            Ok(())
        } else {
            Err(Error::UnknownApiKey(id.to_string()))
        }
    }

    /// Sets a new webhook signing key for an environment and returns it.
    /// `key` imports a UUID v4; with `None`, San Mateo makes a random one.
    /// Events from now on use the new key. Receivers should accept the old
    /// and the new key for 5 minutes, as with Nango.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not a UUID v4.
    pub async fn rotate_webhook_signing_key(&self, env: &str, key: Option<&str>) -> Result<Secret> {
        self.environment(env)?;
        let key = match key {
            Some(k) => {
                let id = Uuid::parse_str(k)
                    .ok()
                    .filter(|u| u.get_version_num() == 4 && k.len() == 36)
                    .ok_or_else(|| invalid("webhook_signing_key must be a UUID v4"))?;
                id.to_string()
            }
            None => self.inner.entropy.uuid().to_string(),
        };
        let sealed = self
            .inner
            .keys
            .seal(key.as_bytes(), &signing_key_aad(env))?;
        self.inner
            .store
            .put_environment_state(EnvironmentStateRow {
                environment: env.to_owned(),
                webhook_signing_key: Some(sealed),
                updated_at: self.now(),
            })
            .await?;
        Ok(Secret::new(key))
    }

    /// Returns the stored webhook signing key of an environment, if one was
    /// set with [`SanMateo::rotate_webhook_signing_key`].
    pub(crate) async fn stored_signing_key(&self, env: &str) -> Result<Option<Secret>> {
        let Some(state) = self.inner.store.get_environment_state(env).await? else {
            return Ok(None);
        };
        state
            .webhook_signing_key
            .map(|sealed| {
                let bytes = self.inner.keys.open(&sealed, &signing_key_aad(env))?;
                String::from_utf8(bytes)
                    .map(Secret::new)
                    .map_err(|_| Error::Crypto)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::Principal;
    use crate::scopes::ScopeSet;

    fn principal(expires_in_ms: Option<i64>) -> (Principal, chrono::DateTime<Utc>) {
        let now = Utc
            .timestamp_opt(1_700_000_000, 0)
            .single()
            .unwrap_or_default();
        let p = Principal {
            environment: "dev".to_owned(),
            scopes: ScopeSet::full(),
            api_key: None,
            expires_at: expires_in_ms.map(|ms| now + Duration::milliseconds(ms)),
        };
        (p, now)
    }

    #[test]
    fn a_key_with_no_expiry_keeps_each_life() {
        let (p, now) = principal(None);
        assert_eq!(p.life_within(now, 5), 5);
        assert_eq!(p.life_within(now, u64::MAX), u64::MAX);
    }

    #[test]
    fn a_life_stops_at_the_expiry_of_the_key() {
        let (p, now) = principal(Some(1_000));
        assert_eq!(p.life_within(now, 999), 999);
        assert_eq!(p.life_within(now, 1_000), 1_000);
        assert_eq!(p.life_within(now, 1_001), 1_000);
        assert_eq!(p.life_within(now + Duration::milliseconds(400), 5_000), 600);
    }

    #[test]
    fn a_life_at_or_after_the_expiry_is_one_ms() {
        let (p, now) = principal(Some(1_000));
        assert_eq!(p.life_within(now + Duration::milliseconds(1_000), 5_000), 1);
        assert_eq!(p.life_within(now + Duration::days(1), 5_000), 1);
    }
}
