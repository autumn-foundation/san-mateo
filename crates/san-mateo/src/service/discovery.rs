//! Fetches the metadata of an OAuth server that San Mateo does not know
//! before, and registers clients there. The rules are in
//! [`crate::discovery`]. See ADR 0064.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use serde::de::DeserializeOwned;
use url::Url;

use super::SanMateo;
use crate::discovery::{
    self, ClientAuthMethod, ClientMetadata, RegisteredClient, ResourceMetadata, ServerMetadata,
};
use crate::error::{Error, Result};
use crate::oauth2::USER_AGENT;
use crate::secret::Secret;
use crate::transport::{HttpRequest, HttpResponse, TransportError};

/// The largest metadata document or registration reply.
pub(super) const MAX_DOC_BYTES: usize = 64 * 1024;
/// How long the metadata of a server stays in memory.
const SERVER_TTL_MS: i64 = 5 * 60 * 1000;
/// How long a dynamic client stays in memory for the next connections.
const DYNAMIC_CLIENT_TTL_MS: i64 = 60 * 60 * 1000;
/// The most entries of a cache. A full cache starts again.
const MAX_CACHED: usize = 256;

/// A cache with an expiry for each entry.
type Cache<T> = Mutex<HashMap<String, (DateTime<Utc>, T)>>;
/// The metadata of authorization servers, by issuer.
pub(crate) type ServerCache = Cache<Arc<AuthServer>>;
/// The clients of dynamic registrations.
pub(crate) type DynamicClientCache = Cache<DynamicClient>;
/// The last DPoP nonce of each server, by origin.
pub(crate) type NonceCache = Cache<String>;

/// The metadata of an authorization server that passed the checks.
#[derive(Debug)]
pub(crate) struct AuthServer {
    pub(super) meta: ServerMetadata,
    pub(super) authorization_endpoint: String,
    pub(super) token_endpoint: String,
}

/// The client of a dynamic registration.
#[derive(Debug, Clone)]
pub(crate) struct DynamicClient {
    pub(super) client_id: String,
    pub(super) client_secret: Option<Secret>,
    pub(super) auth_method: ClientAuthMethod,
}

/// The error of a failed discovery.
pub(super) fn discovery_error(message: impl Into<String>) -> Error {
    Error::Provider {
        code: "discovery_failed",
        status: None,
        message: message.into(),
    }
}

fn registration_error(status: Option<u16>, message: impl Into<String>) -> Error {
    Error::Provider {
        code: "client_registration_failed",
        status,
        message: message.into(),
    }
}

pub(super) fn cache_get<T: Clone>(cache: &Cache<T>, key: &str, now: DateTime<Utc>) -> Option<T> {
    cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(key)
        .filter(|(until, _)| *until > now)
        .map(|(_, v)| v.clone())
}

pub(super) fn cache_put<T>(cache: &Cache<T>, key: String, until: DateTime<Utc>, value: T) {
    let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    if cache.len() >= MAX_CACHED {
        cache.clear();
    }
    cache.insert(key, (until, value));
}

impl SanMateo {
    /// Checks a URL that another party gave: the scheme, a public host, and
    /// no fragment.
    pub(super) fn check_discovered(&self, url: &str) -> Result<()> {
        if Url::parse(url).is_ok_and(|u| u.fragment().is_some()) {
            return Err(Error::Invalid("the URL has a fragment".to_owned()));
        }
        crate::proxy::check_upstream(url, None, false, &self.inner.config.proxy)
    }

    /// Sends one discovery request. A URL that is not permitted is an error
    /// of the caller, a network failure is an error of the transport.
    pub(super) async fn send_discovery(
        &self,
        request: HttpRequest,
    ) -> Result<std::result::Result<HttpResponse, TransportError>> {
        self.check_discovered(&request.url)?;
        let request = request.header("user-agent", USER_AGENT);
        Ok(self.inner.transport.send(request).await)
    }

    /// Reads the first of `urls` that gives a JSON document `T`. `None` when
    /// no URL does. A URL that is not permitted, a network failure, a status
    /// other than 200 and a document that does not parse go on to the next
    /// URL.
    pub(super) async fn first_document<T: DeserializeOwned>(&self, urls: &[String]) -> Option<T> {
        for url in urls {
            let request = HttpRequest::new("GET", url).header("accept", "application/json");
            let Ok(Ok(reply)) = self.send_discovery(request).await else {
                continue;
            };
            if reply.status == 200
                && reply.body.len() <= MAX_DOC_BYTES
                && let Ok(doc) = serde_json::from_slice(&reply.body)
            {
                return Some(doc);
            }
        }
        None
    }

    /// Reads the protected resource metadata of `server`: from `hint` (the
    /// URL of a Bearer challenge), else from the well-known URLs. `None` when
    /// the server has none.
    pub(super) async fn resource_metadata(
        &self,
        server: &Url,
        hint: Option<String>,
    ) -> Result<Option<ResourceMetadata>> {
        let mut urls: Vec<String> = hint.into_iter().collect();
        for url in discovery::resource_metadata_urls(server) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        let Some(doc) = self.first_document::<ResourceMetadata>(&urls).await else {
            return Ok(None);
        };
        if !discovery::resource_covers(&doc.resource, server) {
            return Err(discovery_error(format!(
                "the resource metadata of {server} is for another resource: {}",
                doc.resource
            )));
        }
        Ok(Some(doc))
    }

    /// Returns the metadata of the authorization server `issuer`, from
    /// memory or from the network, after the checks of ADR 0064.
    pub(super) async fn auth_server(&self, issuer: &str) -> Result<Arc<AuthServer>> {
        let now = self.now();
        if let Some(found) = cache_get(&self.inner.auth_servers, issuer, now) {
            return Ok(found);
        }
        let url = Url::parse(issuer)
            .ok()
            .filter(|u| u.query().is_none() && self.check_discovered(u.as_str()).is_ok())
            .ok_or_else(|| {
                discovery_error(format!("the issuer {issuer} is not a public https URL"))
            })?;
        let meta: ServerMetadata = self
            .first_document(&discovery::server_metadata_urls(&url))
            .await
            .ok_or_else(|| {
                discovery_error(format!("no authorization server metadata for {issuer}"))
            })?;
        if !discovery::same_issuer(&meta.issuer, issuer) {
            return Err(discovery_error(format!(
                "the metadata of {issuer} names another issuer: {}",
                meta.issuer
            )));
        }
        if !meta.supports_s256() {
            return Err(discovery_error(format!(
                "{issuer} does not say that it supports PKCE with S256"
            )));
        }
        let endpoint = |name: &str, value: &Option<String>| {
            value
                .clone()
                .filter(|v| self.check_discovered(v).is_ok())
                .ok_or_else(|| {
                    discovery_error(format!(
                        "the {name} of {issuer} is missing or is not a public https URL"
                    ))
                })
        };
        let server = Arc::new(AuthServer {
            authorization_endpoint: endpoint(
                "authorization_endpoint",
                &meta.authorization_endpoint,
            )?,
            token_endpoint: endpoint("token_endpoint", &meta.token_endpoint)?,
            meta,
        });
        cache_put(
            &self.inner.auth_servers,
            issuer.to_owned(),
            now + Duration::milliseconds(SERVER_TTL_MS),
            server.clone(),
        );
        Ok(server)
    }

    /// Returns the dynamic client for `owner` with this `metadata`: the one
    /// in memory, or a new registration.
    pub(super) async fn dynamic_client(
        &self,
        server: &AuthServer,
        owner: &str,
        mut metadata: ClientMetadata,
    ) -> Result<DynamicClient> {
        let issuer = &server.meta.issuer;
        let wanted = [
            ClientAuthMethod::None,
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::ClientSecretPost,
        ];
        metadata.token_endpoint_auth_method =
            server.meta.auth_method(&wanted).ok_or_else(|| {
                registration_error(
                    None,
                    format!("{issuer} has no client auth method that San Mateo has"),
                )
            })?;
        let body = serde_json::to_string(&metadata)
            .map_err(|e| Error::Internal(format!("client metadata: {e}")))?;
        let now = self.now();
        let key = dynamic_client_key(owner, issuer, &metadata.redirect_uris);
        // The body is part of the key: a new name or new scopes make a new
        // client.
        let slot = format!("{key}{body}");
        if let Some(found) = cache_get(&self.inner.dynamic_clients, &slot, now) {
            return Ok(found);
        }
        let url = server
            .meta
            .registration_endpoint
            .clone()
            .unwrap_or_default();
        let request = HttpRequest::new("POST", url)
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .body(body.into_bytes());
        let reply = self
            .send_discovery(request)
            .await
            .map_err(|_| {
                registration_error(
                    None,
                    format!("the registration_endpoint of {issuer} is not a public https URL"),
                )
            })?
            .map_err(|e| registration_error(None, e.to_string()))?;
        if !(200..300).contains(&reply.status) {
            return Err(registration_error(
                Some(reply.status),
                crate::oauth2::reply_error(&reply.body)
                    .unwrap_or_else(|| format!("HTTP {}", reply.status)),
            ));
        }
        let made: RegisteredClient = Some(&reply.body)
            .filter(|b| b.len() <= MAX_DOC_BYTES)
            .and_then(|b| serde_json::from_slice(b).ok())
            // San Mateo registers no key, so it cannot sign for this client.
            .filter(|c: &RegisteredClient| {
                !c.client_id.is_empty()
                    && c.token_endpoint_auth_method != Some(ClientAuthMethod::PrivateKeyJwt)
            })
            .ok_or_else(|| {
                registration_error(
                    Some(reply.status),
                    format!("the registration reply of {issuer} is not valid"),
                )
            })?;
        let client = DynamicClient {
            client_id: made.client_id,
            client_secret: made.client_secret.filter(|s| !s.is_empty()),
            auth_method: made
                .token_endpoint_auth_method
                .unwrap_or(metadata.token_endpoint_auth_method),
        };
        let mut until = now + Duration::milliseconds(DYNAMIC_CLIENT_TTL_MS);
        if let Some(end) = made.client_secret_expires_at.filter(|s| *s > 0) {
            until = until.min(crate::clock::from_ms(crate::policy::secs_to_ms(end)));
        }
        cache_put(&self.inner.dynamic_clients, slot, until, client.clone());
        Ok(client)
    }

    /// Forgets the dynamic clients of `owner` at `issuer` with this redirect
    /// URI. The next connect registers a new one.
    pub(super) fn forget_dynamic_client(&self, owner: &str, issuer: &str, redirect_uri: &str) {
        let key = dynamic_client_key(owner, issuer, &[redirect_uri.to_owned()]);
        self.inner
            .dynamic_clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k, _| !k.starts_with(&key));
    }
}

/// The start of the cache key of a dynamic client. No part has a line break.
fn dynamic_client_key(owner: &str, issuer: &str, redirect_uris: &[String]) -> String {
    format!("{owner}\n{issuer}\n{}\n", redirect_uris.join(" "))
}
