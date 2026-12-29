//! The proxy send loop and pagination. See ADR 0004.

use std::time::Duration;

use futures::future::select;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::connections::RefreshMode;
use super::txn_token::{TXN_TOKEN_HEADER, TxnCall, TxnTokens};
use super::{Connection, GetOptions, SanMateo, invalid};
use crate::error::{Error, Result};
use crate::functions::PaginateOptions;
use crate::model::ConnectionKey;
use crate::paginate::Paginator;
use crate::policy::{self, Outcome, RetryRule, Step};
use crate::provider::{AuthMode, Provider};
use crate::proxy::{self as px, ProxyRequest, ProxyResponse};
use crate::store::{GrantCharge, GrantRow};
use crate::transport::{HttpRequest, HttpResponse, TransportError};

/// The default page limit of [`SanMateo::paginate`].
const DEFAULT_MAX_PAGES: u32 = 100;

/// A request after the URL and header rules.
pub(super) struct Prepared {
    pub(super) url: String,
    headers: Vec<(String, String)>,
}

/// The grants that pay for the sends of one proxy call. A call with a
/// secret key has none.
#[derive(Clone, Copy, Default)]
pub(super) struct PayingGrants<'a> {
    /// The grants of the call, root first, as the admission read them.
    pub(super) chain: &'a [GrantRow],
    /// The charges for each retry.
    pub(super) charges: &'a [GrantCharge],
    /// Cancelled when the caller of the grant call goes away. `None`: the
    /// caller drops the future of the call, so there is nothing to tell.
    pub(super) caller: Option<&'a CancellationToken>,
}

impl PayingGrants<'_> {
    /// Whether the caller of the call went away before the reply.
    fn caller_gone(&self) -> bool {
        self.caller.is_some_and(CancellationToken::is_cancelled)
    }
}

/// The step after a send with no reply. An error for a failure that a retry
/// does not change.
fn step_after_failure(
    e: &TransportError,
    attempt: u32,
    idempotent: bool,
    rule: &RetryRule,
) -> Result<Step> {
    match e {
        TransportError::BodyTooLarge => Err(Error::UpstreamTooLarge),
        TransportError::Invalid(m) => {
            Err(invalid(format!("the upstream request is not valid: {m}")))
        }
        _ => Ok(policy::decide(
            Outcome::NetworkError,
            attempt,
            idempotent,
            false,
            None,
            rule,
        )),
    }
}

/// Makes the request of one send, before its signature.
fn request_of(
    prepared: &Prepared,
    request: &ProxyRequest,
    txn: Option<&TxnTokens<'_>>,
) -> HttpRequest {
    let mut send =
        HttpRequest::new(&request.method, prepared.url.clone()).body(request.body.clone());
    send.headers.clone_from(&prepared.headers);
    if let Some(t) = txn {
        send.headers.retain(|(name, _)| name != TXN_TOKEN_HEADER);
        send.headers
            .push((TXN_TOKEN_HEADER.to_owned(), t.current.token.clone()));
    }
    send
}

impl SanMateo {
    pub(super) fn prepare(
        &self,
        conn: &Connection,
        provider: &Provider,
        request: &ProxyRequest,
        client: (Option<&str>, Option<&str>),
    ) -> Result<Prepared> {
        // A template with no placeholder does not read the values. Most
        // OAuth2 providers have no placeholder: do not make the values for them.
        let vars = if px::reads_vars(provider) {
            let mut vars =
                Self::vars_for(&conn.credentials, &conn.connection_config, &conn.metadata);
            crate::credentials::add_client_vars(&mut vars, client.0, client.1);
            vars
        } else {
            Value::Null
        };
        let provider_base = provider
            .base_url()
            .map(|b| crate::template::render_url(b, &vars))
            .transpose();
        let (base, is_override) = match &request.base_url_override {
            Some(b) => (b.clone(), true),
            None => (
                provider_base.clone()?.ok_or_else(|| {
                    invalid(format!("provider {} has no proxy base URL", provider.name))
                })?,
                false,
            ),
        };
        let mut query = px::provider_query(provider, &vars)?;
        query.extend(request.params.iter().cloned());
        let root = (provider.auth_mode == AuthMode::McpOAuth2 && !is_override)
            .then(|| px::mcp_root_url(&base, &request.endpoint))
            .flatten();
        let url = if let Some(root) = root {
            let url = px::add_query(&root, &query)?;
            px::check_upstream(&url, None, false, &self.inner.config.proxy)?;
            url
        } else {
            px::upstream_url(
                &base,
                &request.endpoint,
                &query,
                provider_base.ok().flatten().as_deref(),
                is_override,
                &self.inner.config.proxy,
            )?
        };
        let headers = px::merge_headers(
            px::provider_headers(provider, &vars)?,
            px::auth_headers(&conn.credentials, provider),
        );
        let headers = px::strip_hop_by_hop(px::merge_headers(headers, request.headers.clone()));
        Ok(Prepared { url, headers })
    }

    pub(super) const fn can_refresh(conn: &Connection) -> bool {
        match &conn.credentials {
            crate::Credentials::OAuth2(o) => o.refresh_token.is_some(),
            crate::Credentials::McpOAuth2(m) => m.refresh_token.is_some() && m.client.is_some(),
            crate::Credentials::AtprotoOAuth2(a) => a.refresh_token.is_some(),
            crate::Credentials::OAuth2ClientCredentials(_)
            | crate::Credentials::TwoStep(_)
            | crate::Credentials::Jwt(_)
            | crate::Credentials::App(_) => true,
            crate::Credentials::AwsSigV4(c) => c.role_arn.is_some(),
            _ => false,
        }
    }

    /// Returns the integration client that the proxy uses for a connection:
    /// the client ID and the client secret.
    // OAuth2 templates can use the integration client, as in Nango. Client
    // credentials connections hold their own client. OAuth1 signs with the
    // integration client. Open the client secret only when a step uses it:
    // most OAuth2 providers have no template that reads it.
    pub(super) async fn proxy_client(
        &self,
        env: &str,
        key: &ConnectionKey,
        conn: &Connection,
        provider: &Provider,
    ) -> Result<(Option<String>, Option<crate::secret::Secret>)> {
        let needs_client = match conn.credentials {
            crate::Credentials::OAuth1(_) => true,
            crate::Credentials::OAuth2(_) => px::reads_client(provider),
            _ => false,
        };
        if !needs_client {
            return Ok((None, None));
        }
        let integration = self.integration_row(env, &key.provider_config_key).await?;
        let secret = self.client_secret(&integration)?;
        Ok((integration.client_id, secret))
    }

    /// Sends a call to the provider of a connection, with its auth.
    ///
    /// # Errors
    ///
    /// Connection errors, [`Error::ForbiddenHost`], [`Error::Upstream`],
    /// [`Error::UpstreamTooLarge`].
    pub async fn proxy(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: ProxyRequest,
    ) -> Result<ProxyResponse> {
        let conn = self.get_connection(env, key, GetOptions::default()).await?;
        self.proxy_charged(env, key, conn, request, PayingGrants::default(), None)
            .await
    }

    /// Does [`Self::proxy`], and charges one call to each grant of
    /// `grants` before each retry. The caller charged the first send. When
    /// a grant has no call left, the proxy sends no retry and gives the last
    /// reply. Thus the budget of a grant counts each send that goes
    /// upstream, also a retry that the grant holder asked for (ADR 0014).
    /// A retry counts against the rate window of each charge too (ADR
    /// 0047).
    /// The send after a token refresh is not charged: the provider refused
    /// the first send with a 401. The send with a new DPoP nonce is not
    /// charged for the same reason (ADR 0066). `conn` is the connection of `key`, which
    /// the caller has read with [`Self::get_connection`] or
    /// [`Self::connection_from_row`].
    ///
    /// No send goes out after a grant of the chain expires, and no send
    /// after the first one goes out after a revocation: a wait before a
    /// retry, a token refresh and the policy hook take time. The proxy then
    /// gives the last reply, or [`Error::GrantRefused`] when there is none.
    ///
    /// With `txn`, each send carries a transaction token that is live at
    /// the time of the send (ADR 0045). When the grant chain ends before a
    /// send, no live token exists: the proxy sends nothing more and gives
    /// the last reply, or [`Error::GrantRefused`] when there is none.
    ///
    /// When the caller of a grant call goes away, no send after the first
    /// one goes out, and a wait before a retry ends. The proxy gives the
    /// last reply, for the call log (ADR 0014).
    pub(super) async fn proxy_charged(
        &self,
        env: &str,
        key: &ConnectionKey,
        mut conn: Connection,
        request: ProxyRequest,
        grants: PayingGrants<'_>,
        mut txn: Option<TxnTokens<'_>>,
    ) -> Result<ProxyResponse> {
        let provider = self.catalog().require(&conn.provider)?;
        let retry = provider.proxy.as_ref().and_then(|p| p.retry.as_ref());
        let (client_id, client_secret) = self.proxy_client(env, key, &conn, &provider).await?;
        let client = (
            client_id.as_deref(),
            client_secret.as_ref().map(crate::secret::Secret::expose),
        );
        let mut prepared = self.prepare(&conn, &provider, &request, client)?;
        let idempotent = px::is_idempotent(&request.method);
        let mut rule = RetryRule {
            max_attempts: request.retries.saturating_add(1),
            initial_backoff_ms: self.inner.config.proxy.initial_backoff_ms,
            max_wait_ms: self.inner.config.proxy.max_wait_ms,
        };
        let mut refreshed = false;
        let mut nonced = false;
        let mut attempt = 1_u32;
        // The result of the send before this one.
        let mut last = None;
        loop {
            // A first send has no `last`, so it always goes out.
            if grants.caller_gone()
                && let Some(last) = last
            {
                return proxy_result(last);
            }
            let end = self.chain_end(env, grants.chain, attempt).await?;
            if end != policy::GRANT_ALLOW {
                return last.map_or(Err(Error::GrantRefused(end)), proxy_result);
            }
            if let Some(t) = &mut txn {
                match self.renew_txn_token(env, t, attempt) {
                    Ok(()) => {}
                    Err(e @ Error::GrantRefused(_)) => return last.map_or(Err(e), proxy_result),
                    Err(e) => return Err(e),
                }
            }
            let send = request_of(&prepared, &request, txn.as_ref());
            let send = self.oauth1_sign(&provider, &conn.credentials, client, send)?;
            let send = self.aws_sign(&provider, &conn, send)?;
            let send = self.dpop_sign(&conn.credentials, send)?;
            let result = self.inner.transport.send(send).await;
            let step = match &result {
                Ok(reply) => {
                    let wants_nonce = self.dpop_retry(&conn.credentials, &prepared.url, reply);
                    // One more send with the new nonce, for each token. The
                    // server checks the proof before the call, so it did
                    // nothing, and a method that is not idempotent goes too.
                    if wants_nonce && !nonced && attempt < policy::MAX_ATTEMPTS {
                        nonced = true;
                        attempt += 1;
                        rule.max_attempts = rule.max_attempts.saturating_add(1);
                        last = Some(result);
                        continue;
                    }
                    // One refresh and one more send. The send counts as an
                    // attempt, so all sends stay within `MAX_ATTEMPTS`.
                    if reply.status == 401
                        && !wants_nonce
                        && !refreshed
                        && attempt < policy::MAX_ATTEMPTS
                        && Self::can_refresh(&conn)
                    {
                        refreshed = true;
                        nonced = false;
                        if let Ok((row, creds)) =
                            self.refresh(env, key, RefreshMode::Rejected).await
                        {
                            conn = Self::to_connection(row, creds);
                            prepared = self.prepare(&conn, &provider, &request, client)?;
                            attempt += 1;
                            rule.max_attempts = rule.max_attempts.saturating_add(1);
                            last = Some(result);
                            continue;
                        }
                    }
                    let (outcome, opted_in) =
                        px::classify(reply.status, &reply.headers, retry, &request.retry_on);
                    let wait = px::header_wait_ms(&reply.headers, retry, self.now_ms());
                    policy::decide(outcome, attempt, idempotent, opted_in, wait, &rule)
                }
                Err(e) => step_after_failure(e, attempt, idempotent, &rule)?,
            };
            let step = match step {
                Step::Retry(wait) if !self.admit_retry(env, grants, txn.as_ref(), wait).await? => {
                    Step::GiveUp
                }
                other => other,
            };
            match step {
                Step::Retry(wait_ms) => {
                    self.wait_before_retry(grants, wait_ms).await;
                    attempt += 1;
                    last = Some(result);
                }
                Step::Done | Step::GiveUp => return proxy_result(result),
            }
        }
    }

    /// Tells whether a grant of `chain` ended before send number `attempt`:
    /// [`policy::GRANT_REVOKED`], [`policy::GRANT_EXPIRED`], or
    /// [`policy::GRANT_ALLOW`] while each grant lives. The budget is not part
    /// of it: the charge of the send decided that.
    ///
    /// The first send uses the rows that the admission read, so the usual
    /// call needs no more store reads. A later send comes after a wait or a
    /// token refresh, so it reads the rows again.
    async fn chain_end(&self, env: &str, chain: &[GrantRow], attempt: u32) -> Result<u8> {
        for g in chain {
            let revoked = attempt > 1
                && self
                    .inner
                    .store
                    .get_grant(env, g.id)
                    .await?
                    .is_none_or(|now| now.revoked_at.is_some());
            let end = grant_end(g, revoked, self.now_ms());
            if end != policy::GRANT_ALLOW {
                return Ok(end);
            }
        }
        Ok(policy::GRANT_ALLOW)
    }

    /// Waits `wait_ms`, or until the caller of the grant call goes away.
    async fn wait_before_retry(&self, grants: PayingGrants<'_>, wait_ms: u64) {
        let wait = self.inner.runtime.sleep(Duration::from_millis(wait_ms));
        match grants.caller {
            Some(caller) => {
                select(wait, std::pin::pin!(caller.cancelled())).await;
            }
            None => wait.await,
        }
    }

    /// Charges one retry after `wait_ms` to `grants`. `false`: the retry must
    /// not go out, because the caller went away, a grant expires before then,
    /// no transaction token can be live then, or a grant has no call left.
    /// Such a retry is not charged.
    async fn admit_retry(
        &self,
        env: &str,
        grants: PayingGrants<'_>,
        txn: Option<&TxnTokens<'_>>,
        wait_ms: u64,
    ) -> Result<bool> {
        if grants.caller_gone() {
            return Ok(false);
        }
        let at = self.now_ms().saturating_add(wait_ms);
        if grants
            .chain
            .iter()
            .any(|g| grant_end(g, false, at) != policy::GRANT_ALLOW)
        {
            return Ok(false);
        }
        if let Some(t) = txn
            && !self.txn_token_can_live(env, t.chain, t.call.integration, at)?
        {
            return Ok(false);
        }
        if grants.charges.is_empty() {
            return Ok(true);
        }
        let store = &self.inner.store;
        if !store.charge_grants(grants.charges, self.now()).await? {
            return Ok(false);
        }
        let ids: Vec<uuid::Uuid> = grants.charges.iter().map(|g| g.id).collect();
        self.signal_exhausted(env, &ids).await?;
        Ok(true)
    }

    /// Makes the token of `txn` ready for send number `attempt`. The first
    /// send uses the token that the grant check made, while it is live.
    /// Each other send gets a new token with the same `txn` claim.
    fn renew_txn_token(&self, env: &str, txn: &mut TxnTokens<'_>, attempt: u32) -> Result<()> {
        if attempt == 1 && txn.current.live(self.now_ms()) {
            return Ok(());
        }
        let call = TxnCall {
            at: self.now(),
            ..txn.call
        };
        if let Some(token) = self.txn_token(env, txn.chain, &call)? {
            txn.current = token;
        }
        Ok(())
    }

    /// Reads all pages of a list call and returns all records.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::proxy`], and [`Error::Invalid`] when there is no
    /// pagination config. [`Error::Upstream`] when a page is not a 2xx JSON
    /// reply.
    pub async fn paginate(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: ProxyRequest,
        options: PaginateOptions,
    ) -> Result<Vec<Value>> {
        self.paginate_through(env, key, request, options, |page| {
            self.proxy(env, key, page)
        })
        .await
    }

    /// Reads all pages as [`SanMateo::paginate`], with `send` for the call
    /// of each page.
    pub(crate) async fn paginate_through<F, R>(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: ProxyRequest,
        options: PaginateOptions,
        send: F,
    ) -> Result<Vec<Value>>
    where
        F: Fn(ProxyRequest) -> R + Send + Sync,
        R: Future<Output = Result<ProxyResponse>> + Send,
    {
        let row = self.connection_row(env, key).await?;
        let provider = self.catalog().require(&row.provider)?;
        let config = options
            .config
            .clone()
            .or_else(|| provider.proxy.as_ref().and_then(|p| p.paginate.clone()))
            .ok_or_else(|| {
                invalid(format!(
                    "provider {} has no pagination config",
                    provider.name
                ))
            })?;
        let mut paginator = Paginator::new(config, options.limit);
        let max_pages = options.max_pages.unwrap_or(DEFAULT_MAX_PAGES).max(1);
        let mut page = request.clone();
        set_params(&mut page, &request.params, paginator.first().params);
        let mut records = Vec::new();
        for _ in 0..max_pages {
            let reply = send(page.clone()).await?;
            if !reply.is_success() {
                return Err(Error::Upstream(format!(
                    "a page reply has status {}",
                    reply.status
                )));
            }
            let mut body: Value = reply.json()?;
            // `advance` counts the records in the body, so take them after it.
            let next = paginator.advance(&reply.headers, &body);
            records.extend(paginator.take_records(&mut body));
            let Some(next) = next else {
                break;
            };
            match next.link {
                Some(link) => {
                    let (base, endpoint) = split_link(
                        &link,
                        page.base_url_override.as_deref(),
                        provider.base_url(),
                    )?;
                    page.base_url_override = base;
                    page.endpoint = endpoint;
                    page.params.clear();
                }
                None => set_params(&mut page, &request.params, next.params),
            }
        }
        Ok(records)
    }
}

/// The verdict of [`policy::grant_check`] on the life of `grant` alone, for
/// a call that the admission allowed and charged.
fn grant_end(grant: &GrantRow, revoked: bool, now_ms: u64) -> u8 {
    policy::grant_check(
        revoked,
        now_ms,
        crate::clock::to_ms(grant.expires_at),
        0,
        u64::MAX,
        true,
        true,
        true,
        true,
    )
}

/// The answer of the proxy for the result of its last send.
fn proxy_result(
    result: std::result::Result<HttpResponse, TransportError>,
) -> Result<ProxyResponse> {
    match result {
        Ok(reply) => Ok(ProxyResponse {
            status: reply.status,
            headers: px::strip_hop_by_hop(reply.headers),
            body: reply.body,
        }),
        Err(e) => Err(Error::Upstream(e.to_string())),
    }
}

/// Sets the query of a page: the caller params, with the page params in place
/// of params with the same name.
fn set_params(
    page: &mut ProxyRequest,
    caller: &[(String, String)],
    page_params: Vec<(String, String)>,
) {
    let mut params: Vec<(String, String)> = caller
        .iter()
        .filter(|(k, _)| !page_params.iter().any(|(p, _)| p == k))
        .cloned()
        .collect();
    params.extend(page_params);
    page.params = params;
}

/// Splits a next-page link into a base URL override and an endpoint.
///
/// An absolute link uses its own origin, so the proxy checks its host. A path
/// uses the origin of the current base.
fn split_link(
    link: &str,
    current_override: Option<&str>,
    provider_base: Option<&str>,
) -> Result<(Option<String>, String)> {
    let origin = |u: &url::Url| u.origin().ascii_serialization();
    if let Ok(abs) = url::Url::parse(link) {
        let mut endpoint = abs.path().to_owned();
        if let Some(q) = abs.query() {
            endpoint.push('?');
            endpoint.push_str(q);
        }
        return Ok((Some(origin(&abs)), endpoint));
    }
    if !link.starts_with('/') {
        return Err(invalid("a next-page link is not a URL or a path"));
    }
    let base = current_override
        .or(provider_base)
        .and_then(|b| url::Url::parse(b).ok())
        .map(|u| origin(&u));
    Ok((base, link.to_owned()))
}
