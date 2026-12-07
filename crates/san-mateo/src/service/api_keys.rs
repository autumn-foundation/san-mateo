//! Environment API keys with scopes, and the webhook signing key rotation.
//!
//! The secret key of an environment in the configuration has full access.
//! More keys live in the store, each with a set of scopes. The store keeps
//! only the lookup hash of a key secret: the secret shows one time, in the
//! reply of [`SanMateo::create_api_key`].

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{SanMateo, invalid};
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
    pub async fn authorize(&self, secret_key: &str) -> Result<Principal> {
        if let Ok(env) = self.authenticate(secret_key) {
            return Ok(Principal {
                environment: env.id.clone(),
                scopes: ScopeSet::full(),
                api_key: None,
            });
        }
        let deny = || Error::Unauthorized("the secret key is not valid".to_owned());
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
        Ok(Principal {
            environment: row.environment,
            scopes,
            api_key: Some(row.id),
        })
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
            expires_at: None,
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
