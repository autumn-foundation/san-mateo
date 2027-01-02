//! The REST API as an axum [`Router`].
//!
//! Paths and JSON shapes follow the Nango public API. See `docs/plan.md`
//! section 8. `Authorization: Bearer <secret key>` selects the environment.
//! Connect routes take a connect session token in the query
//! (`connect_session_token` or `session_token`) or in
//! `Authorization: Bearer smcs_...`.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequestParts, MatchedPath, OriginalUri, Path, RawQuery, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, patch, post, put};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::credentials::Credentials;
use crate::error::Error;
use crate::inbound::InboundRequest;
use crate::model::{ConnectionKey, EndUser, IntegrationDefaults, Organization, Tags};
use crate::proxy::ProxyRequest;
use crate::secret::Secret;
use crate::service::{
    APP_LINK, ApiKey, CONNECT_TOKEN_PREFIX, ConnectOptions, ConnectSession, ConnectSessionCreated,
    ConnectSessionInput, Connection, ConnectionPatch, GetOptions, HealthQuery, ImportConnection,
    InboundReply, Integration, IntegrationHealthItem, IntegrationPatch, NewIntegration, Principal,
    RecordsRequest, SanMateo, SyncRehearsalOptions, SyncStatusEntry, TriggerOptions,
};
use crate::store::ConnectionFilter;

mod dpop;
mod grant_approvals;
mod grant_items;
mod grant_mcp;
mod grants;
mod html;
mod list_items;
pub mod mcp;
mod mcp_oauth;
mod mcp_protocol;
pub mod reach;
mod ssf;
mod tool_router;
mod txn_token;

/// One route of the API, for route listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    /// The HTTP method, or `ANY`.
    pub method: &'static str,
    /// The path, with `{name}` for path parameters.
    pub path: &'static str,
    /// `true` when the route needs the secret key.
    pub secret_key: bool,
    /// The scope that the API key must have, in the Nango notation. `None`
    /// for a route with no secret key.
    pub scope: Option<&'static str>,
}

/// A route with no secret key.
const fn open(method: &'static str, path: &'static str) -> RouteSpec {
    RouteSpec {
        method,
        path,
        secret_key: false,
        scope: None,
    }
}

/// A route that needs a secret key with `scope`.
const fn r(method: &'static str, path: &'static str, scope: &'static str) -> RouteSpec {
    RouteSpec {
        method,
        path,
        secret_key: true,
        scope: Some(scope),
    }
}

const INTEGRATIONS_LIST: &str = "environment:integrations:list";
const INTEGRATIONS_READ: &str = "environment:integrations:read";
const CONNECTIONS_LIST: &str = "environment:connections:list";
const CONNECTIONS_READ_CREDENTIALS: &str = "environment:connections:read_credentials";
const CONNECTIONS_UPDATE: &str = "environment:connections:update";
const CONNECTIONS_DELETE: &str = "environment:connections:delete";
const CONNECT_SESSIONS: &str = "environment:connect_sessions:write";
const RECORDS_READ: &str = "environment:records:read";
const SYNCS_EXECUTE: &str = "environment:syncs:execute";
const TOOLS_CALL: &str = "environment:tools:call";
const FULL: &str = crate::scopes::FULL_ACCESS;

/// All routes of the API.
///
/// `{*path}` does not match an empty path. So each proxy route has a second
/// entry for `/`, the root path of the provider, with the same scope.
pub const ROUTES: &[RouteSpec] = &[
    open("GET", "/health"),
    open("GET", "/openapi.yaml"),
    r("GET", "/providers", INTEGRATIONS_LIST),
    r("GET", "/providers/{name}", INTEGRATIONS_READ),
    r("GET", "/integrations", INTEGRATIONS_LIST),
    r("POST", "/integrations", "environment:integrations:create"),
    r("GET", "/integrations/{key}", INTEGRATIONS_READ),
    r(
        "PATCH",
        "/integrations/{key}",
        "environment:integrations:update",
    ),
    r(
        "DELETE",
        "/integrations/{key}",
        "environment:integrations:delete",
    ),
    r("GET", "/integrations/{key}/scope-gaps", CONNECTIONS_LIST),
    r(
        "GET",
        "/integrations/{key}/delete-impact",
        "environment:integrations:delete",
    ),
    r("POST", "/connect/sessions", CONNECT_SESSIONS),
    r("POST", "/connect/sessions/reconnect", CONNECT_SESSIONS),
    open("GET", "/connect/session"),
    open("DELETE", "/connect/session"),
    open("GET", "/connect"),
    open("GET", "/oauth/connect/{key}"),
    open("GET", "/oauth/callback"),
    open("GET", "/oauth/callback/{key}"),
    open("GET", "/oauth/callback/{key}/{issuer_tag}"),
    open("GET", "/oauth/client/{env}/{key}"),
    open("GET", "/oauth/client/{env}/{key}/{issuer_tag}"),
    open("POST", "/oauth2/auth/{key}"),
    open("POST", "/api-auth/api-key/{key}"),
    open("POST", "/api-auth/basic/{key}"),
    open("POST", "/auth/unauthenticated/{key}"),
    open("POST", "/auth/two-step/{key}"),
    open("POST", "/auth/aws-sigv4/{key}"),
    open("POST", "/auth/jwt/{key}"),
    r("GET", "/connections", CONNECTIONS_LIST),
    r("GET", "/health/connections", CONNECTIONS_LIST),
    r("GET", "/health/integrations", "environment:audit:read"),
    r("POST", "/connections", "environment:connections:create"),
    r("POST", "/connections/metadata", CONNECTIONS_UPDATE),
    r("PATCH", "/connections/metadata", CONNECTIONS_UPDATE),
    r("GET", "/connections/{id}", CONNECTIONS_READ_CREDENTIALS),
    r("PATCH", "/connections/{id}", CONNECTIONS_UPDATE),
    r("DELETE", "/connections/{id}", CONNECTIONS_DELETE),
    r("POST", "/connections/{id}/check", "environment:proxy"),
    r("GET", "/connection", CONNECTIONS_LIST),
    r("GET", "/connection/{id}", CONNECTIONS_READ_CREDENTIALS),
    r("DELETE", "/connection/{id}", CONNECTIONS_DELETE),
    r("ANY", "/proxy/", "environment:proxy"),
    r("ANY", "/proxy/{*path}", "environment:proxy"),
    r("ANY", "/explain/proxy/", "environment:proxy"),
    r("ANY", "/explain/proxy/{*path}", "environment:proxy"),
    r("GET", "/records", RECORDS_READ),
    r("PATCH", "/records/prune", "environment:records:write"),
    r("POST", "/sync/trigger", SYNCS_EXECUTE),
    r("POST", "/sync/rehearse", SYNCS_EXECUTE),
    r("POST", "/sync/pause", SYNCS_EXECUTE),
    r("POST", "/sync/start", SYNCS_EXECUTE),
    r("GET", "/sync/status", "environment:syncs:read"),
    r(
        "PUT",
        "/sync/update-connection-frequency",
        "environment:syncs:update",
    ),
    r("POST", "/action/trigger", TOOLS_CALL),
    r("POST", "/connections/{id}/tools/{name}/calls", TOOLS_CALL),
    open("POST", "/webhook/{env}/{key}"),
    r("POST", "/explain/webhook/{key}", CONNECTIONS_LIST),
    r(
        "POST",
        "/environment/webhook-signing-key/rotate",
        "environment:webhook_signing_key:rotate",
    ),
    r("POST", "/mcp", "environment:mcp"),
    r("GET", "/environments/{env}/api-keys", FULL),
    r("POST", "/environments/{env}/api-keys", FULL),
    r("POST", "/environments/{env}/api-keys/reach", FULL),
    r("GET", "/environments/{env}/api-keys/{id}", FULL),
    r("DELETE", "/environments/{env}/api-keys/{id}", FULL),
    r("GET", "/environments/{env}/api-keys/{id}/reach", FULL),
    r("GET", "/grants", "environment:grants:list"),
    r("POST", "/grants", "environment:grants:create"),
    r("GET", "/grants/access", "environment:grants:list"),
    r("POST", "/grants/revoke", "environment:grants:delete"),
    r("GET", "/grants/{id}", "environment:grants:read"),
    r("DELETE", "/grants/{id}", "environment:grants:delete"),
    r("GET", "/grants/{id}/calls", "environment:grants:read"),
    r("GET", "/grants/{id}/fit", "environment:grants:read"),
    r("GET", "/grants/{id}/fit/paths", "environment:grants:read"),
    r("POST", "/grants/{id}/rehearse", "environment:grants:read"),
    r("GET", "/grants/{id}/tree", "environment:grants:read"),
    r("GET", "/grants/{id}/runway", "environment:grants:read"),
    r("GET", "/audit/ocsf", "environment:audit:read"),
    r(
        "GET",
        "/grant-approvals",
        "environment:grant_approvals:read",
    ),
    r(
        "GET",
        "/grant-approvals/{id}",
        "environment:grant_approvals:read",
    ),
    r(
        "GET",
        "/grant-approvals/{id}/history",
        "environment:grant_approvals:read",
    ),
    r(
        "POST",
        "/grant-approvals/{id}/approve",
        "environment:grant_approvals:write",
    ),
    r(
        "POST",
        "/grant-approvals/{id}/deny",
        "environment:grant_approvals:write",
    ),
    open("POST", "/grants/narrow"),
    open("ANY", "/grant/proxy/{key}/"),
    open("ANY", "/grant/proxy/{key}/{*path}"),
    open("POST", "/grant/tools/{key}/{name}"),
    open("GET", "/grant"),
    open("POST", "/grant/check"),
    open("POST", "/grant/release"),
    open("GET", "/grant/tree"),
    open("GET", "/grant/runway"),
    open("GET", "/grant/approvals/{id}"),
    open("GET", "/txn-token/{env}/jwks"),
    open("POST", "/grant/mcp"),
    open("GET", "/.well-known/oauth-protected-resource/mcp"),
    open("GET", "/.well-known/oauth-protected-resource/grant/mcp"),
    open(
        "GET",
        "/.well-known/oauth-authorization-server/oauth2/{env}",
    ),
    open("GET", "/oauth2/{env}/authorize"),
    open("POST", "/oauth2/{env}/token"),
    open("POST", "/oauth2/{env}/revoke"),
    open("POST", "/ssf/{env}/push"),
    open("GET", "/ssf/{env}/jwks.json"),
    open("GET", "/.well-known/ssf-configuration/ssf/{env}"),
    r(
        "GET",
        "/oauth2/requests/{id}",
        "environment:mcp_sign_ins:read",
    ),
    r(
        "POST",
        "/oauth2/requests/{id}/approve",
        "environment:mcp_sign_ins:write",
    ),
    r(
        "POST",
        "/oauth2/requests/{id}/deny",
        "environment:mcp_sign_ins:write",
    ),
];

/// Returns the scope of a route, by its method and its router path.
fn route_scope(method: &Method, path: &str) -> Option<&'static str> {
    ROUTES
        .iter()
        .find(|r| r.path == path && (r.method == "ANY" || r.method == method.as_str()))
        .and_then(|r| r.scope)
}

/// The routes of `/integrations`.
fn integration_routes() -> Router<SanMateo> {
    Router::new()
        .route(
            "/integrations",
            get(list_integrations).post(create_integration),
        )
        .route(
            "/integrations/{key}",
            get(get_integration)
                .patch(update_integration)
                .delete(delete_integration),
        )
        .route(
            "/integrations/{key}/scope-gaps",
            get(integration_scope_gaps),
        )
        .route(
            "/integrations/{key}/delete-impact",
            get(integration_delete_impact),
        )
}

/// The health routes: the server, its connections and integrations, and the
/// check of one connection.
fn health_routes() -> Router<SanMateo> {
    Router::new()
        .route("/health", get(health))
        .route("/health/connections", get(connection_health))
        .route("/health/integrations", get(integration_health))
        .route("/connections/{id}/check", post(check_connection))
}

/// The proxy routes: the call and its explain (ADR 0034). `{*path}` does
/// not match the root path of the provider, so `/` has its own route.
fn proxy_routes() -> Router<SanMateo> {
    Router::new()
        .route("/proxy/", any(proxy))
        .route("/proxy/{*path}", any(proxy))
        .route("/explain/proxy/", any(explain_proxy))
        .route("/explain/proxy/{*path}", any(explain_proxy))
}

/// The routes of the owner of the grants. The caller holds a secret key.
/// `/grants/narrow` is with them: it takes a grant token.
fn grant_owner_routes() -> Router<SanMateo> {
    Router::new()
        .route(
            "/grants",
            get(grants::list_grants).post(grants::create_grant),
        )
        .route("/grants/narrow", post(grants::narrow_grant))
        .route("/grants/access", get(grants::agent_access))
        .route("/grants/revoke", post(grants::revoke_agent_access))
        .route(
            "/grants/{id}",
            get(grants::get_grant).delete(grants::revoke_grant),
        )
        .route("/grants/{id}/calls", get(grants::grant_calls))
        .route("/grants/{id}/fit", get(grants::grant_fit))
        .route("/grants/{id}/fit/paths", get(grants::grant_path_fit))
        .route("/grants/{id}/rehearse", post(grants::rehearse_grant))
        .route("/grants/{id}/tree", get(grants::grant_tree))
        .route("/grants/{id}/runway", get(grants::grant_runway))
}

/// The routes of a grant holder: calls with the grant token (ADR 0047 for
/// the tool route).
fn grant_holder_routes() -> Router<SanMateo> {
    Router::new()
        .route("/grant/proxy/{key}/", any(grants::grant_proxy))
        .route("/grant/proxy/{key}/{*path}", any(grants::grant_proxy))
        .route("/grant/tools/{key}/{name}", post(grants::grant_tool))
        .route("/grant", get(grants::view_grant))
        .route("/grant/check", post(grants::check_grant))
        .route("/grant/release", post(grants::release_grant))
        .route("/grant/tree", get(grants::holder_tree))
        .route("/grant/runway", get(grants::holder_runway))
}

/// Returns the API router.
pub fn router(san: SanMateo) -> Router {
    Router::new()
        .merge(health_routes())
        .route("/openapi.yaml", get(openapi))
        .route("/providers", get(list_providers))
        .route("/providers/{name}", get(get_provider))
        .merge(integration_routes())
        .route("/connect/sessions", post(create_session))
        .route(
            "/connect/sessions/reconnect",
            post(create_reconnect_session),
        )
        .route("/connect/session", get(get_session).delete(delete_session))
        .route("/connect", get(html::connect_page))
        .route("/oauth/connect/{key}", get(oauth_connect))
        .route("/oauth/callback", get(html::oauth_callback))
        .route("/oauth/callback/{key}", get(html::oauth_callback_of))
        .route(
            "/oauth/callback/{key}/{issuer_tag}",
            get(html::oauth_callback_of_issuer),
        )
        .route("/oauth/client/{env}/{key}", get(atproto_client_document))
        .route(
            "/oauth/client/{env}/{key}/{issuer_tag}",
            get(client_document),
        )
        .route("/oauth2/auth/{key}", post(connect_client_credentials))
        .route("/api-auth/api-key/{key}", post(connect_api_key))
        .route("/api-auth/basic/{key}", post(connect_basic))
        .route("/auth/unauthenticated/{key}", post(connect_unauthenticated))
        .route("/auth/two-step/{key}", post(connect_two_step))
        .route("/auth/aws-sigv4/{key}", post(connect_aws_sigv4))
        .route("/auth/jwt/{key}", post(connect_jwt))
        .route(
            "/connections",
            get(list_connections).post(import_connection),
        )
        .route(
            "/connections/metadata",
            post(set_metadata).patch(update_metadata),
        )
        .route(
            "/connections/{id}",
            get(get_connection)
                .patch(patch_connection)
                .delete(delete_connection),
        )
        .route("/connection", get(list_connections))
        .route(
            "/connection/{id}",
            get(get_connection).delete(delete_connection),
        )
        .merge(proxy_routes())
        .route("/records", get(list_records))
        .route("/records/prune", patch(prune_records))
        .route("/sync/trigger", post(trigger_syncs))
        .route("/sync/rehearse", post(rehearse_sync))
        .route("/sync/pause", post(pause_syncs))
        .route("/sync/start", post(start_syncs))
        .route("/sync/status", get(sync_status))
        .route(
            "/sync/update-connection-frequency",
            put(update_connection_frequency),
        )
        .route("/action/trigger", post(trigger_action))
        .route("/connections/{id}/tools/{name}/calls", post(call_tool))
        .route("/webhook/{env}/{key}", post(receive_webhook))
        .route("/explain/webhook/{key}", post(explain_webhook))
        .route(
            "/environment/webhook-signing-key/rotate",
            post(rotate_webhook_signing_key),
        )
        .route(
            "/environments/{env}/api-keys",
            get(list_api_keys).post(create_api_key),
        )
        .route(
            "/environments/{env}/api-keys/{id}",
            get(get_api_key).delete(delete_api_key),
        )
        .route(
            "/environments/{env}/api-keys/reach",
            post(reach::preview_reach),
        )
        .route(
            "/environments/{env}/api-keys/{id}/reach",
            get(reach::api_key_reach),
        )
        .merge(grant_owner_routes())
        .route("/audit/ocsf", get(grants::audit_ocsf))
        .merge(grant_holder_routes())
        .merge(grant_approvals::routes())
        .route("/txn-token/{env}/jwks", get(txn_token::jwks))
        .merge(ssf::routes())
        .merge(mcp_oauth::routes(&san))
        // After all routes: it applies only to the routes before it. It is
        // not a router fallback, so a merge with an app fallback still works.
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(san)
}

// ------------------------------------------------------------------ errors

/// An API error: `{"error": {"code", "message"}}` with the error status.
pub(crate) struct ApiError(pub(crate) Error);

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status.is_server_error() {
            tracing::error!(code = self.0.code(), "request failed");
        }
        // Internal details stay in the log: the body has the public message.
        let mut res = (
            status,
            [(crate::caller::ERROR_HEADER, self.0.code())],
            axum::Json(self.0.body_json()),
        )
            .into_response();
        if let Error::DpopRefused(v) = self.0 {
            res.headers_mut()
                .append(header::WWW_AUTHENTICATE, dpop_challenge(v));
        }
        res
    }
}

/// The `WWW-Authenticate` challenge of a failed DPoP check (RFC 9449,
/// section 7.1).
fn dpop_challenge(verdict: u8) -> HeaderValue {
    let error = match verdict {
        crate::policy::SENDER_NEEDS_DPOP => "",
        crate::policy::SENDER_BAD_PROOF => ", error=\"invalid_dpop_proof\"",
        _ => ", error=\"invalid_token\"",
    };
    let algs = crate::dpop::DPOP_ALGS.join(" ");
    HeaderValue::from_str(&format!("DPoP algs=\"{algs}\"{error}"))
        .unwrap_or_else(|_| HeaderValue::from_static("DPoP"))
}

/// The API error reply: `{"error": {"code", "message"}}`, the status, and
/// the code in the `san-mateo-error` header.
fn error_reply(status: StatusCode, code: &'static str, message: &str) -> Response {
    (
        status,
        [(crate::caller::ERROR_HEADER, code)],
        axum::Json(json!({"error": {"code": code, "message": message}})),
    )
        .into_response()
}

/// The fallback for a path that no route has: 404 with the code
/// `unknown_route` in the API error shape, not an empty body.
///
/// [`router`] has no fallback, so an app can merge it with its own. When San
/// Mateo is the whole app, or a nested part of it, add this one:
///
/// ```no_run
/// # fn app(san: san_mateo::SanMateo) -> axum::Router {
/// san_mateo::api::router(san).fallback(san_mateo::api::unknown_route)
/// # }
/// ```
///
/// The message names the method and the path, but not the query: a query
/// can hold a token.
#[allow(clippy::unused_async, reason = "axum takes an async fn as a fallback")]
pub async fn unknown_route(method: Method, OriginalUri(uri): OriginalUri) -> Response {
    let path = uri.path();
    let hint = if path.len() > 1 && path.ends_with('/') {
        " Try the path with no slash at the end."
    } else {
        ""
    };
    error_reply(
        StatusCode::NOT_FOUND,
        "unknown_route",
        &format!(
            "no route matches {method} {path}.{hint} The API document (openapi.yaml) lists the routes."
        ),
    )
}

/// The fallback for a known path with a wrong method: 405 with the code
/// `method_not_allowed`. The `Allow` header names the methods of the path.
async fn method_not_allowed(method: Method, OriginalUri(uri): OriginalUri) -> Response {
    let path = uri.path();
    error_reply(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        &format!(
            "{method} is not a method of {path}. The Allow header names the methods of this path."
        ),
    )
}

type ApiResult<T> = std::result::Result<T, ApiError>;

fn invalid(msg: impl Into<String>) -> ApiError {
    ApiError(Error::Invalid(msg.into()))
}

/// The largest JSON body that the API reads: 1 MiB. A larger body gives
/// 400 before any parse (CWE-502: no unbounded parse of client data).
pub const MAX_JSON_BODY: usize = 1024 * 1024;

/// Parses a JSON body. An empty body gives `Value::Null`.
fn body_json<T: serde::de::DeserializeOwned>(bytes: &Bytes) -> ApiResult<T> {
    if bytes.len() > MAX_JSON_BODY {
        return Err(invalid(format!(
            "the body is larger than {MAX_JSON_BODY} bytes"
        )));
    }
    // An empty body is JSON `null`, so a body of all-optional fields can be
    // left out.
    let bytes: &[u8] = if bytes.is_empty() { b"null" } else { bytes };
    // The parse goes into fixed plain-data types, through the axum JSON
    // reader with the size limit above. No type comes from the input.
    axum::Json::<T>::from_bytes(bytes)
        .map(|axum::Json(v)| v)
        .map_err(|e| match e {
            JsonRejection::JsonSyntaxError(e) => {
                invalid(format!("the body is not valid JSON: {}", e.body_text()))
            }
            other => invalid(format!("the body is not valid: {}", other.body_text())),
        })
}

// ------------------------------------------------------------- extractors

fn bearer(parts: &Parts) -> Option<&str> {
    let v = parts.headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// The environment of the secret key.
pub(crate) struct Env(pub(crate) String);

impl FromRequestParts<SanMateo> for Env {
    type Rejection = ApiError;

    /// Finds the caller and checks the scope of the route. A route that is
    /// not in [`ROUTES`] needs full access.
    async fn from_request_parts(parts: &mut Parts, san: &SanMateo) -> ApiResult<Self> {
        let principal = principal(parts, san).await?;
        let path = parts
            .extensions
            .get::<MatchedPath>()
            .map(MatchedPath::as_str)
            .unwrap_or_default();
        let scope = route_scope(&parts.method, path).unwrap_or(crate::scopes::FULL_ACCESS);
        principal.scopes.require(scope)?;
        Ok(Self(principal.environment))
    }
}

async fn principal(parts: &mut Parts, san: &SanMateo) -> ApiResult<Principal> {
    if let Some(p) = parts.extensions.get::<Principal>() {
        return Ok(p.clone());
    }
    let (dpop_scheme, key) = dpop::presented_token(&parts.headers)
        .ok_or_else(|| ApiError(Error::Unauthorized("a secret key is required".to_owned())))?;
    let proof = dpop::one_proof(&parts.headers)?;
    let urls = dpop::request_urls(san, parts, proof.filter(|_| dpop_scheme));
    let p = san
        .authorize_sender(&crate::service::TokenPresentation {
            token: key,
            dpop_scheme,
            proof,
            method: parts.method.as_str(),
            urls: &urls,
        })
        .await?;
    parts.extensions.insert(p.clone());
    Ok(p)
}

/// The caller of a request. Use it after [`Env`] for a check that depends
/// on the request, for example `include=credentials`.
pub(crate) struct Caller(pub(crate) Principal);

impl FromRequestParts<SanMateo> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, san: &SanMateo) -> ApiResult<Self> {
        Ok(Self(principal(parts, san).await?))
    }
}

/// Query pairs in order.
fn query_pairs(raw: Option<&str>) -> Vec<(String, String)> {
    raw.map(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .into_owned()
            .collect()
    })
    .unwrap_or_default()
}

fn query_get<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// The connect session token, from the query or the `Authorization` header.
pub(crate) struct SessionToken(pub(crate) String);

impl FromRequestParts<SanMateo> for SessionToken {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _san: &SanMateo) -> ApiResult<Self> {
        let pairs = query_pairs(parts.uri.query());
        let token = query_get(&pairs, "connect_session_token")
            .or_else(|| query_get(&pairs, "session_token"))
            .map(str::to_owned)
            .or_else(|| {
                bearer(parts)
                    .filter(|t| t.starts_with(CONNECT_TOKEN_PREFIX))
                    .map(str::to_owned)
            })
            .ok_or(ApiError(Error::InvalidConnectSession))?;
        Ok(Self(token))
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The connection of a request, from `Connection-Id` and `Provider-Config-Key`.
fn connection_from_headers(headers: &HeaderMap) -> ApiResult<ConnectionKey> {
    let id = header_str(headers, "connection-id")
        .ok_or_else(|| ApiError(Error::MissingField("Connection-Id".to_owned())))?;
    let key = header_str(headers, "provider-config-key")
        .ok_or_else(|| ApiError(Error::MissingField("Provider-Config-Key".to_owned())))?;
    Ok(ConnectionKey::new(key, id))
}

// ----------------------------------------------------------------- shapes

pub(crate) fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn end_user_json(user: Option<&EndUser>, org: Option<&Organization>) -> Value {
    let Some(u) = user else {
        return Value::Null;
    };
    let org = org.or(u.organization.as_ref());
    json!({
        "id": u.id,
        "email": u.email,
        "display_name": u.display_name,
        "tags": u.tags,
        "organization": org.map(|o| json!({"id": o.id, "display_name": o.display_name})),
    })
}

fn integration_json(i: &Integration, provider_mode: Option<&str>, credentials: bool) -> Value {
    let mut v = json!({
        "unique_key": i.unique_key,
        "provider": i.provider,
        "display_name": i.display_name,
        "webhook_url": i.webhook_url,
        "allow_unverified_webhooks": i.allow_unverified_webhooks,
        "created_at": rfc3339(i.created_at),
        "updated_at": rfc3339(i.updated_at),
    });
    if credentials {
        v["credentials"] = json!({
            "type": provider_mode,
            "client_id": i.client_id,
            "scopes": i.scopes.join(","),
            "has_webhook_secret": i.has_webhook_secret,
        });
    }
    v
}

fn connection_json(c: &Connection) -> Value {
    json!({
        "id": c.id,
        "connection_id": c.connection_id,
        "provider_config_key": c.provider_config_key,
        "provider": c.provider,
        "connection_config": c.connection_config,
        "metadata": c.metadata,
        "created_at": rfc3339(c.created_at),
        "updated_at": rfc3339(c.updated_at),
        "last_fetched_at": c.last_fetched_at.map(rfc3339),
        "credentials": c.credentials,
        "end_user": end_user_json(c.end_user.as_ref(), None),
        "tags": c.tags,
        "errors": [],
        "webhook_url_override": c.webhook_url_override,
    })
}

/// Returns `true` for a refresh token key. Only the letters count, in any
/// case: `refresh_token`, `refreshToken` and `Refresh-Token` match.
fn is_refresh_token_key(key: &str) -> bool {
    key.chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase())
        .eq("refreshtoken".chars())
}

/// Removes the refresh token keys at all depths.
fn strip_refresh_tokens(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.retain(|k, _| !is_refresh_token_key(k));
            map.values_mut().for_each(strip_refresh_tokens);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_refresh_tokens),
        _ => {}
    }
}

fn session_json(s: &ConnectSession) -> Value {
    json!({
        "allowed_integrations": s.allowed_integrations,
        "integrations_config_defaults": s.integrations_config_defaults,
        "endUser": end_user_json(s.end_user.as_ref(), s.organization.as_ref()),
        "isReconnecting": s.reconnect.is_some(),
        "tags": s.tags,
        "webhook_url_override": s.webhook_url_override,
        "expires_at": rfc3339(s.expires_at),
    })
}

fn created_json(c: &ConnectSessionCreated) -> Response {
    (
        StatusCode::CREATED,
        axum::Json(json!({"data": {"token": c.token.expose(), "connect_link": c.connect_link, "expires_at": rfc3339(c.expires_at)}})),
    )
        .into_response()
}

fn auth_result(c: &Connection) -> axum::Json<Value> {
    axum::Json(json!({"connectionId": c.connection_id, "providerConfigKey": c.provider_config_key}))
}

// --------------------------------------------------------------- handlers

/// The `OpenAPI` 3.1 document of this API. The test `tests/openapi.rs` keeps
/// it the same as [`ROUTES`].
pub const OPENAPI_YAML: &str = include_str!("../../openapi.yaml");

async fn openapi() -> Response {
    (
        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
        OPENAPI_YAML,
    )
        .into_response()
}

/// A webhook from a provider. It has no secret key: the signature check
/// of [`SanMateo::receive_webhook`] is the auth. The reply has no
/// connection ids.
async fn receive_webhook(
    State(san): State<SanMateo>,
    Path((env, key)): Path<(String, String)>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let request = inbound_request(q.as_deref(), &headers, &body, &[])?;
    Ok(match san.receive_webhook(&env, &key, request).await? {
        InboundReply::Challenge(text) if text.is_empty() => StatusCode::NO_CONTENT.into_response(),
        // The text can come from the query of a request with no auth. A
        // browser must not guess that it is HTML.
        InboundReply::Challenge(text) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            text,
        )
            .into_response(),
        InboundReply::Accepted(r) if r.empty_reply => StatusCode::NO_CONTENT.into_response(),
        InboundReply::Accepted(_) => axum::Json(json!({"success": true})).into_response(),
    })
}

/// `POST /explain/webhook/{key}`: what `POST /webhook/{env}/{key}` would
/// do with the same headers, query and body. Nothing goes out. The
/// `authorization` header holds the API key of the caller, so it does not
/// go into the checks. ADR 0035.
async fn explain_webhook(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let request = inbound_request(q.as_deref(), &headers, &body, &["authorization"])?;
    let explain = san.explain_webhook(&env, &key, &request).await?;
    Ok(axum::Json(json!({ "data": explain })))
}

/// Builds an inbound webhook request from the route request, with no
/// header in `drop`.
fn inbound_request(
    query: Option<&str>,
    headers: &HeaderMap,
    body: &Bytes,
    drop: &[&str],
) -> ApiResult<InboundRequest> {
    if body.len() > MAX_JSON_BODY {
        return Err(invalid(format!(
            "the body is larger than {MAX_JSON_BODY} bytes"
        )));
    }
    Ok(InboundRequest {
        headers: headers
            .iter()
            .filter(|(k, _)| !drop.contains(&k.as_str()))
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect(),
        query: query_pairs(query).into_iter().collect(),
        body: body.to_vec(),
    })
}

// ---------------------------------------------------------------- API keys

fn api_key_json(k: &ApiKey) -> Value {
    json!({
        "id": k.id,
        "display_name": k.display_name,
        "scopes": k.scopes,
        "created_at": rfc3339(k.created_at),
        "last_used_at": k.last_used_at.map(rfc3339),
        "expires_at": k.expires_at.map(rfc3339),
    })
}

/// The `{env}` of a key route must be the environment of the caller.
fn same_environment(caller: &str, path: &str) -> ApiResult<()> {
    if caller == path {
        Ok(())
    } else {
        Err(ApiError(Error::Forbidden(
            "a key manages only the API keys of its own environment".to_owned(),
        )))
    }
}

fn api_key_id(id: &str) -> ApiResult<uuid::Uuid> {
    uuid::Uuid::parse_str(id).map_err(|_| ApiError(Error::UnknownApiKey(id.to_owned())))
}

async fn list_api_keys(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(path_env): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    same_environment(&env, &path_env)?;
    let keys: Vec<Value> = san
        .list_api_keys(&env)
        .await?
        .iter()
        .map(api_key_json)
        .collect();
    Ok(axum::Json(list_reply("data", keys)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApiKeyBody {
    display_name: String,
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

async fn create_api_key(
    Env(env): Env,
    Caller(caller): Caller,
    State(san): State<SanMateo>,
    Path(path_env): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    same_environment(&env, &path_env)?;
    let b: CreateApiKeyBody = body_json(&body)?;
    let created = san
        .create_api_key_as(&caller, &b.display_name, b.scopes)
        .await?;
    let mut v = api_key_json(&created.key);
    v["secret"] = json!(created.secret.expose());
    Ok(axum::Json(json!({ "data": v })))
}

async fn get_api_key(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path((path_env, id)): Path<(String, String)>,
) -> ApiResult<axum::Json<Value>> {
    same_environment(&env, &path_env)?;
    let k = san.get_api_key(&env, api_key_id(&id)?).await?;
    Ok(axum::Json(json!({ "data": api_key_json(&k) })))
}

async fn delete_api_key(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path((path_env, id)): Path<(String, String)>,
) -> ApiResult<axum::Json<Value>> {
    same_environment(&env, &path_env)?;
    san.delete_api_key(&env, api_key_id(&id)?).await?;
    Ok(axum::Json(json!({ "success": true })))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RotateBody {
    #[serde(default)]
    webhook_signing_key: Option<String>,
}

async fn rotate_webhook_signing_key(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Option<RotateBody> = body_json(&body)?;
    let key = b
        .unwrap_or_default()
        .webhook_signing_key
        .map(|k| k.to_ascii_lowercase());
    let new = san.rotate_webhook_signing_key(&env, key.as_deref()).await?;
    Ok(axum::Json(
        json!({ "data": { "webhook_signing_key": new.expose() } }),
    ))
}

async fn health() -> axum::Json<Value> {
    axum::Json(json!({"status": "ok"}))
}

async fn list_providers(_env: Env, State(san): State<SanMateo>) -> Response {
    let data = san.catalog().iter().map(|p| (&**p).into()).collect();
    axum::Json(list_items::ProviderList { data }).into_response()
}

async fn get_provider(
    _env: Env,
    State(san): State<SanMateo>,
    Path(name): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let p = san.catalog().require(&name)?;
    Ok(axum::Json(json!({ "data": &*p })))
}

#[derive(Deserialize)]
struct IntegrationCredentials {
    #[serde(rename = "type", default)]
    _kind: Option<String>,
    /// `app_id` for `APP` (Nango form).
    #[serde(default, alias = "app_id")]
    client_id: Option<String>,
    /// `private_key` for `APP` (Nango form).
    #[serde(default, alias = "private_key")]
    client_secret: Option<Secret>,
    #[serde(default)]
    scopes: Option<String>,
    #[serde(default)]
    webhook_secret: Option<Secret>,
    /// `APP`: the public link of the GitHub App. It goes into `custom`.
    #[serde(default)]
    app_link: Option<String>,
}

fn split_scopes(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Deserialize)]
struct CreateIntegrationBody {
    unique_key: String,
    provider: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    credentials: Option<IntegrationCredentials>,
    #[serde(default)]
    custom: BTreeMap<String, String>,
    #[serde(default)]
    allow_unverified_webhooks: bool,
}

fn mode_of(san: &SanMateo, provider: &str) -> Option<String> {
    san.catalog()
        .get(provider)
        .map(|p| p.auth_mode.as_str().to_owned())
}

async fn list_integrations(
    Env(env): Env,
    State(san): State<SanMateo>,
) -> ApiResult<axum::Json<Value>> {
    let list: Vec<Value> = san
        .list_integrations(&env)
        .await?
        .iter()
        .map(|i| integration_json(i, None, false))
        .collect();
    Ok(axum::Json(list_reply("data", list)))
}

async fn create_integration(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: CreateIntegrationBody = body_json(&body)?;
    let creds = b.credentials.unwrap_or(IntegrationCredentials {
        _kind: None,
        client_id: None,
        client_secret: None,
        scopes: None,
        webhook_secret: None,
        app_link: None,
    });
    let mut custom = b.custom;
    if let Some(link) = creds.app_link {
        custom.insert(APP_LINK.to_owned(), link);
    }
    let i = san
        .create_integration(
            &env,
            NewIntegration {
                unique_key: b.unique_key,
                provider: b.provider,
                display_name: b.display_name,
                client_id: creds.client_id,
                client_secret: creds.client_secret,
                scopes: creds
                    .scopes
                    .as_deref()
                    .map(split_scopes)
                    .unwrap_or_default(),
                custom,
                webhook_secret: creds.webhook_secret,
                allow_unverified_webhooks: b.allow_unverified_webhooks,
            },
        )
        .await?;
    Ok(axum::Json(
        json!({ "data": integration_json(&i, None, false) }),
    ))
}

async fn get_integration(
    Env(env): Env,
    Caller(caller): Caller,
    State(san): State<SanMateo>,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let pairs = query_pairs(q.as_deref());
    let include = pairs
        .iter()
        .any(|(k, v)| k.starts_with("include") && v.split(',').any(|x| x == "credentials"));
    if include {
        caller
            .scopes
            .require("environment:integrations:read_credentials")?;
    }
    let i = san.get_integration(&env, &key).await?;
    Ok(axum::Json(
        json!({ "data": integration_json(&i, mode_of(&san, &i.provider).as_deref(), include) }),
    ))
}

/// `GET /integrations/{key}/scope-gaps`: the connections that lack a
/// scope of the integration. ADR 0031.
async fn integration_scope_gaps(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(key): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let g = san.integration_scope_gaps(&env, &key).await?;
    let short: Vec<Value> = g
        .gaps
        .short
        .iter()
        .map(|s| json!({ "connection_id": s.connection_id, "missing_scopes": s.missing }))
        .collect();
    Ok(axum::Json(json!({ "data": {
        "integration": g.integration,
        "scopes": g.scopes,
        "connections": g.gaps.connections,
        "unknown": g.gaps.unknown,
        "short": short,
    } })))
}

/// `GET /integrations/{key}/delete-impact`: what a delete of the
/// integration ends. ADR 0051.
async fn integration_delete_impact(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(key): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let i = san.integration_delete_impact(&env, &key).await?;
    let verdict = match i.verdict {
        crate::policy::IMPACT_BREAKS => "breaks_grants",
        crate::policy::IMPACT_ENDS => "ends_connections",
        _ => "none",
    };
    let grants: Vec<Value> = i
        .grants
        .iter()
        .map(|g| {
            json!({
                "id": g.grant.id,
                "parent_id": g.grant.parent_id,
                "display_name": g.grant.display_name,
                "end_user_id": g.grant.end_user_id,
                "expires_at": g.grant.expires_at,
                "loss": if g.loss == crate::policy::LOSS_DEAD { "dead" } else { "narrowed" },
                "keeps": g.keeps,
                "connected": g.connected,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "integration": i.integration,
        "provider": i.provider,
        "verdict": verdict,
        "connections": i.connections,
        "end_users": i.end_users,
        "syncs": i.syncs,
        "actions": i.actions,
        "grants": grants,
        "grants_total": i.grants_total,
    } })))
}

/// `POST /connections/{id}/check`: does the provider still accept the
/// credentials? ADR 0062.
async fn check_connection(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let (key, _) = key_from_query(id, q.as_deref())?;
    let c = san.check_connection(&env, &key).await?;
    Ok(axum::Json(json!({ "data": {
        "connection_id": key.connection_id,
        "provider_config_key": key.provider_config_key,
        "provider": c.provider,
        "checked_at": c.checked_at,
        "verdict": c.verdict,
        "next_step": c.verdict.next_step(),
        "calls": c.calls,
    } })))
}

/// `GET /health/connections`: the connections that need a reconnect, a
/// refresh or a review, worst first. ADR 0033.
async fn connection_health(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let pairs = query_pairs(q.as_deref());
    let idle_days = match query_get(&pairs, "idle_days") {
        None => crate::service::DEFAULT_IDLE_DAYS,
        Some(v) => v
            .parse::<u32>()
            .ok()
            .filter(|d| *d <= crate::service::MAX_IDLE_DAYS)
            .ok_or_else(|| {
                invalid(format!(
                    "idle_days must be a whole number from 0 to {}",
                    crate::service::MAX_IDLE_DAYS
                ))
            })?,
    };
    let query = HealthQuery {
        provider_config_key: ["integrationId", "provider_config_key"]
            .iter()
            .find_map(|n| query_get(&pairs, n))
            .map(str::to_owned),
        idle_after: (idle_days > 0).then(|| chrono::Duration::days(i64::from(idle_days))),
    };
    let report = san.connection_health(&env, &query).await?;
    let c = report.counts;
    let attention: Vec<Value> = report
        .attention
        .iter()
        .map(|i| {
            json!({
                "connection_id": i.connection_id,
                "provider_config_key": i.provider_config_key,
                "provider": i.provider,
                "state": i.state.as_str(),
                "next_step": i.state.next_step(),
                "refresh_attempts": i.refresh_attempts,
                "failure_days_left": i.failure_days_left,
                "credentials_expires_at": i.credentials_expires_at,
                "last_fetched_at": i.last_fetched_at,
                "last_refresh_success": i.last_refresh_success,
                "last_refresh_failure": i.last_refresh_failure,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "checked_at": report.checked_at,
        "idle_days": (idle_days > 0).then_some(idle_days),
        "counts": {
            "healthy": c.healthy,
            "idle": c.idle,
            "expired": c.expired,
            "failing": c.failing,
            "lapsed": c.lapsed,
            "exhausted": c.exhausted,
        },
        "attention": attention,
    } })))
}

/// `GET /health/integrations`: does a failure come from one connection, or
/// from the provider or the app? ADR 0070.
async fn integration_health(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let (_, window) = grants::runway_query(q.as_deref(), &["window_ms"])?;
    let report = san.integration_health(&env, window).await?;
    let integrations: Vec<Value> = report.integrations.iter().map(integration_item).collect();
    Ok(axum::Json(json!({ "data": {
        "checked_at": report.checked_at,
        "window_ms": report.window_ms,
        "complete": report.complete,
        "integrations": integrations,
    } })))
}

/// One integration of `GET /health/integrations`.
fn integration_item(i: &IntegrationHealthItem) -> Value {
    let faults: Vec<Value> = i
        .faults
        .iter()
        .map(|f| {
            let connections: Vec<Value> = f
                .connections
                .iter()
                .map(
                    |c| json!({ "connection_id": c.connection_id, "status": c.status, "at": c.at }),
                )
                .collect();
            json!({
                "fault": f.kind.as_str(),
                "scope": f.scope.as_str(),
                "next_step": f.next_step(),
                "count": f.count,
                "connections": connections,
            })
        })
        .collect();
    json!({
        "provider_config_key": i.provider_config_key,
        "connections": i.connections,
        "replies": i.replies,
        "no_reply": i.no_reply,
        "faults": faults,
    })
}

#[derive(Deserialize)]
struct UpdateIntegrationBody {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    credentials: Option<IntegrationCredentials>,
    #[serde(default)]
    custom: Option<BTreeMap<String, String>>,
    #[serde(default)]
    allow_unverified_webhooks: Option<bool>,
}

async fn update_integration(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(key): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: UpdateIntegrationBody = body_json(&body)?;
    let (client_id, client_secret, scopes, webhook_secret, app_link) = match b.credentials {
        Some(c) => (
            c.client_id,
            c.client_secret,
            c.scopes.as_deref().map(split_scopes),
            c.webhook_secret,
            c.app_link,
        ),
        None => (None, None, None, None, None),
    };
    let mut custom = b.custom;
    if let Some(link) = app_link {
        let mut map = match custom {
            Some(m) => m,
            None => san.get_integration(&env, &key).await?.custom,
        };
        map.insert(APP_LINK.to_owned(), link);
        custom = Some(map);
    }
    let i = san
        .update_integration(
            &env,
            &key,
            IntegrationPatch {
                display_name: b.display_name,
                client_id,
                client_secret,
                scopes,
                custom,
                webhook_secret,
                allow_unverified_webhooks: b.allow_unverified_webhooks,
            },
        )
        .await?;
    Ok(axum::Json(
        json!({ "data": integration_json(&i, None, false) }),
    ))
}

async fn delete_integration(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(key): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    san.delete_integration(&env, &key).await?;
    Ok(axum::Json(json!({"success": true})))
}

#[derive(Deserialize, Default)]
struct EndUserBody {
    id: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    tags: Tags,
}

#[derive(Deserialize, Default)]
struct OrganizationBody {
    id: String,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize, Default)]
struct SessionBody {
    #[serde(default)]
    end_user: Option<EndUserBody>,
    #[serde(default)]
    organization: Option<OrganizationBody>,
    #[serde(default)]
    allowed_integrations: Vec<String>,
    #[serde(default)]
    integrations_config_defaults: BTreeMap<String, IntegrationDefaults>,
    #[serde(default)]
    tags: Tags,
    #[serde(default)]
    webhook_url_override: Option<String>,
    #[serde(default)]
    connection_id: Option<String>,
    #[serde(default)]
    integration_id: Option<String>,
}

impl SessionBody {
    fn into_input(self) -> ConnectSessionInput {
        let organization = self.organization.map(|o| Organization {
            id: o.id,
            display_name: o.display_name,
        });
        ConnectSessionInput {
            end_user: self.end_user.map(|u| EndUser {
                id: u.id,
                email: u.email,
                display_name: u.display_name,
                tags: u.tags,
                organization: organization.clone(),
            }),
            organization,
            allowed_integrations: self.allowed_integrations,
            integrations_config_defaults: self.integrations_config_defaults,
            tags: self.tags,
            webhook_url_override: self.webhook_url_override,
        }
    }
}

async fn create_session(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<Response> {
    let b: Option<SessionBody> = body_json(&body)?;
    let created = san
        .create_connect_session(&env, b.unwrap_or_default().into_input())
        .await?;
    Ok(created_json(&created))
}

async fn create_reconnect_session(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<Response> {
    let b: SessionBody = body_json(&body)?;
    let connection_id = b
        .connection_id
        .clone()
        .ok_or_else(|| ApiError(Error::MissingField("connection_id".to_owned())))?;
    let integration_id = b
        .integration_id
        .clone()
        .ok_or_else(|| ApiError(Error::MissingField("integration_id".to_owned())))?;
    let key = ConnectionKey::new(integration_id, connection_id);
    let created = san
        .create_reconnect_session(&env, &key, b.into_input())
        .await?;
    Ok(created_json(&created))
}

async fn get_session(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
) -> ApiResult<axum::Json<Value>> {
    let s = san.connect_session_for_holder(&token).await?;
    let mut data = session_json(&s);
    if let Some(id) = san.shown_external_id(&s).await? {
        data["aws_external_id"] = json!(id);
    }
    Ok(axum::Json(json!({ "data": data })))
}

async fn delete_session(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
) -> ApiResult<StatusCode> {
    san.delete_connect_session(&token).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reads `params[x]`, `authorization_params[x]` and `user_scope` from a query.
fn connect_options(pairs: &[(String, String)]) -> ConnectOptions {
    let mut o = ConnectOptions::default();
    for (k, v) in pairs {
        if let Some(name) = k.strip_prefix("params[").and_then(|s| s.strip_suffix(']')) {
            o.connection_config.insert(name.to_owned(), json!(v));
        } else if let Some(name) = k
            .strip_prefix("authorization_params[")
            .and_then(|s| s.strip_suffix(']'))
        {
            o.authorization_params.insert(name.to_owned(), v.clone());
        } else if k == "user_scope" {
            o.user_scopes = Some(v.clone());
        }
    }
    o
}

/// `GET /oauth/connect/{key}`: starts the OAuth flow with a redirect to the
/// provider.
///
/// A person in a browser comes here from the connect page or from a popup of
/// the app. For a browser, an error is the HTML error page, which also tells
/// the opener. An API client gets the JSON error.
async fn oauth_connect(
    State(san): State<SanMateo>,
    token: std::result::Result<SessionToken, ApiError>,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> Response {
    let started = match token {
        Ok(SessionToken(token)) => oauth_redirect(&san, &token, &key, q.as_deref()).await,
        Err(ApiError(e)) => Err(e),
    };
    match started {
        Ok(redirect) => redirect,
        Err(e) if prefers_html(&headers) => {
            if e.status() >= 500 {
                tracing::error!(code = e.code(), "request failed");
            }
            html::error_page(&san, &e, html::ErrorPlace::Start)
        }
        Err(e) => ApiError(e).into_response(),
    }
}

/// `GET /oauth/client/{env}/{key}/{issuer_tag}`: the client document that an
/// authorization server reads (ADR 0064). It has no secret.
async fn client_document(
    State(san): State<SanMateo>,
    Path((env, key, tag)): Path<(String, String, String)>,
) -> ApiResult<axum::Json<crate::discovery::ClientMetadata>> {
    Ok(axum::Json(san.client_document(&env, &key, &tag).await?))
}

/// `GET /oauth/client/{env}/{key}`: the client document of an
/// `ATPROTO_OAUTH2` integration (ADR 0066). It has the public key only.
async fn atproto_client_document(
    State(san): State<SanMateo>,
    Path((env, key)): Path<(String, String)>,
) -> ApiResult<axum::Json<crate::discovery::ClientMetadata>> {
    Ok(axum::Json(san.atproto_client_document(&env, &key).await?))
}

/// Starts the OAuth flow and gives the 302 to the provider. The cookie binds
/// the flow to this browser: the callback requires it.
async fn oauth_redirect(
    san: &SanMateo,
    token: &str,
    key: &str,
    q: Option<&str>,
) -> crate::error::Result<Response> {
    let started = san
        .oauth_start_flow(token, key, connect_options(&query_pairs(q)))
        .await?;
    let binding = started
        .browser_binding
        .ok_or_else(|| Error::Internal("the provider URL has no state".to_owned()))?;
    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, started.url),
            (header::SET_COOKIE, html::flow_cookie(san, &binding)),
        ],
    )
        .into_response())
}

/// Returns `true` when the `Accept` header asks for HTML and not for JSON,
/// as a browser page load does. A missing header, `*/*` and a header that
/// names JSON give `false`.
fn prefers_html(headers: &HeaderMap) -> bool {
    header_str(headers, "accept").is_some_and(|accept| {
        let types = || {
            accept
                .split(',')
                .map(|t| t.split(';').next().unwrap_or("").trim())
        };
        types().any(|t| t.eq_ignore_ascii_case("text/html"))
            && !types().any(|t| t.eq_ignore_ascii_case("application/json"))
    })
}

/// Merges `connection_config` from a JSON body into the query options.
fn body_options(q: Option<&str>, body: &Map<String, Value>) -> ConnectOptions {
    let mut o = connect_options(&query_pairs(q));
    if let Some(Value::Object(cfg)) = body.get("connection_config").or_else(|| body.get("params")) {
        o.connection_config.extend(cfg.clone());
    }
    o
}

fn body_string(body: &Map<String, Value>, name: &str) -> Option<String> {
    body.get(name).and_then(Value::as_str).map(str::to_owned)
}

async fn connect_api_key(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let api_key = body_string(&b, "apiKey")
        .or_else(|| body_string(&b, "api_key"))
        .unwrap_or_default();
    let c = san
        .connect_api_key(
            &token,
            &key,
            Secret::new(api_key),
            body_options(q.as_deref(), &b),
        )
        .await?;
    Ok(auth_result(&c))
}

/// The credential fields of a `TWO_STEP` or `JWT` body: all keys but the
/// connection config.
fn body_fields(b: &Map<String, Value>) -> Map<String, Value> {
    let src = match b.get("credentials") {
        Some(Value::Object(c)) => c,
        _ => b,
    };
    src.iter()
        .filter(|(k, _)| !matches!(k.as_str(), "connection_config" | "params" | "credentials"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

async fn connect_two_step(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let c = san
        .connect_two_step(
            &token,
            &key,
            body_fields(&b),
            body_options(q.as_deref(), &b),
        )
        .await?;
    Ok(auth_result(&c))
}

async fn connect_aws_sigv4(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let c = san
        .connect_aws_sigv4(
            &token,
            &key,
            body_fields(&b),
            body_options(q.as_deref(), &b),
        )
        .await?;
    Ok(auth_result(&c))
}

async fn connect_jwt(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let c = san
        .connect_jwt(
            &token,
            &key,
            body_fields(&b),
            body_options(q.as_deref(), &b),
        )
        .await?;
    Ok(auth_result(&c))
}

async fn connect_basic(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let c = san
        .connect_basic(
            &token,
            &key,
            body_string(&b, "username").unwrap_or_default(),
            Secret::new(body_string(&b, "password").unwrap_or_default()),
            body_options(q.as_deref(), &b),
        )
        .await?;
    Ok(auth_result(&c))
}

async fn connect_client_credentials(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let c = san
        .connect_client_credentials(
            &token,
            &key,
            body_string(&b, "client_id").unwrap_or_default(),
            Secret::new(body_string(&b, "client_secret").unwrap_or_default()),
            body_options(q.as_deref(), &b),
        )
        .await?;
    Ok(auth_result(&c))
}

async fn connect_unauthenticated(
    State(san): State<SanMateo>,
    SessionToken(token): SessionToken,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: Map<String, Value> = body_json::<Option<Map<String, Value>>>(&body)?.unwrap_or_default();
    let c = san
        .connect_unauthenticated(&token, &key, body_options(q.as_deref(), &b))
        .await?;
    Ok(auth_result(&c))
}

async fn list_connections(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<Response> {
    let pairs = query_pairs(q.as_deref());
    let get = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| query_get(&pairs, n))
            .map(str::to_owned)
    };
    let filter = ConnectionFilter {
        provider_config_key: get(&["integrationId", "provider_config_key"]),
        connection_id: get(&["connectionId", "connection_id"]),
        end_user_id: get(&["endUserId", "end_user_id"]),
        connection_config: None,
    };
    let list = san.list_connections(&env, &filter).await?;
    let connections = list.iter().map(Into::into).collect();
    Ok(axum::Json(list_items::ConnectionList { connections }).into_response())
}

fn key_from_query(
    id: String,
    q: Option<&str>,
) -> ApiResult<(ConnectionKey, Vec<(String, String)>)> {
    let pairs = query_pairs(q);
    let key = query_get(&pairs, "provider_config_key")
        .ok_or_else(|| ApiError(Error::MissingField("provider_config_key".to_owned())))?
        .to_owned();
    Ok((ConnectionKey::new(key, id), pairs))
}

fn query_flag(pairs: &[(String, String)], name: &str) -> bool {
    query_get(pairs, name).is_some_and(|v| v == "true" || v == "1")
}

async fn get_connection(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let (key, pairs) = key_from_query(id, q.as_deref())?;
    let options = GetOptions {
        refresh_if_needed: true,
        force_refresh: query_flag(&pairs, "force_refresh"),
    };
    let c = san.get_connection(&env, &key, options).await?;
    let mut body = connection_json(&c);
    // As in Nango, the reply hides refresh tokens unless `refresh_token=true`.
    if !query_flag(&pairs, "refresh_token") {
        for field in ["credentials", "connection_config"] {
            if let Some(v) = body.get_mut(field) {
                strip_refresh_tokens(v);
            }
        }
        // The secret of a dynamic client only helps to refresh.
        if let Some(client) = body
            .pointer_mut("/credentials/client")
            .and_then(Value::as_object_mut)
        {
            client.remove("client_secret");
        }
        // With this key, a copy of the access token works at any place.
        if let Some(creds) = body.get_mut("credentials").and_then(Value::as_object_mut) {
            creds.remove("dpop_key");
        }
    }
    Ok(axum::Json(body))
}

#[derive(Deserialize)]
struct PatchConnectionBody {
    #[serde(default)]
    end_user: Option<EndUserBody>,
    #[serde(default)]
    tags: Option<Tags>,
    #[serde(default, deserialize_with = "double_option")]
    #[allow(clippy::option_option)]
    webhook_url_override: Option<Option<String>>,
}

/// Tells a missing field (`None`) from a JSON `null` (`Some(None)`).
#[allow(clippy::option_option)]
fn double_option<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

async fn patch_connection(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let (key, _) = key_from_query(id, q.as_deref())?;
    let b: PatchConnectionBody = body_json(&body)?;
    let patch = ConnectionPatch {
        end_user: b.end_user.map(|u| EndUser {
            id: u.id,
            email: u.email,
            display_name: u.display_name,
            tags: u.tags,
            organization: None,
        }),
        tags: b.tags,
        webhook_url_override: b.webhook_url_override,
    };
    san.patch_connection(&env, &key, patch).await?;
    Ok(axum::Json(json!({"success": true})))
}

async fn delete_connection(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let (key, _) = key_from_query(id, q.as_deref())?;
    san.delete_connection(&env, &key).await?;
    Ok(axum::Json(json!({"success": true})))
}

#[derive(Deserialize)]
struct ImportBody {
    #[serde(default)]
    connection_id: Option<String>,
    provider_config_key: String,
    credentials: Credentials,
    #[serde(default)]
    connection_config: Map<String, Value>,
    #[serde(default)]
    metadata: Map<String, Value>,
    #[serde(default)]
    tags: Tags,
    #[serde(default)]
    end_user: Option<EndUserBody>,
    #[serde(default)]
    webhook_url_override: Option<String>,
}

async fn import_connection(
    Env(env): Env,
    Caller(caller): Caller,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: ImportBody = body_json(&body)?;
    // The route scope is `connections:create`. To replace a connection that
    // exists is an update, so it needs `connections:update` too.
    let may_replace = caller.scopes.require(CONNECTIONS_UPDATE).is_ok();
    let c = san
        .import_connection_as(
            &env,
            ImportConnection {
                connection_id: b.connection_id,
                provider_config_key: b.provider_config_key,
                credentials: b.credentials,
                connection_config: b.connection_config,
                metadata: b.metadata,
                tags: b.tags,
                end_user: b.end_user.map(|u| EndUser {
                    id: u.id,
                    email: u.email,
                    display_name: u.display_name,
                    tags: u.tags,
                    organization: None,
                }),
                webhook_url_override: b.webhook_url_override,
            },
            may_replace,
        )
        .await?;
    Ok(axum::Json(connection_json(&c)))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct MetadataBody {
    connection_id: OneOrMany,
    provider_config_key: String,
    metadata: Map<String, Value>,
}

async fn metadata(
    env: &str,
    san: &SanMateo,
    body: &Bytes,
    merge: bool,
) -> ApiResult<axum::Json<Value>> {
    let b: MetadataBody = body_json(body)?;
    let ids = match &b.connection_id {
        OneOrMany::One(id) => vec![id.clone()],
        OneOrMany::Many(ids) => ids.clone(),
    };
    for id in &ids {
        san.set_metadata(
            env,
            &ConnectionKey::new(&b.provider_config_key, id),
            b.metadata.clone(),
            merge,
        )
        .await?;
    }
    let connection_id = match b.connection_id {
        OneOrMany::One(id) => json!(id),
        OneOrMany::Many(ids) => json!(ids),
    };
    Ok(axum::Json(
        json!({"connection_id": connection_id, "provider_config_key": b.provider_config_key, "metadata": b.metadata}),
    ))
}

async fn set_metadata(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    metadata(&env, &san, &body, false).await
}

async fn update_metadata(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    metadata(&env, &san, &body, true).await
}

/// Caller headers that go upstream with no prefix.
const PASS_HEADERS: &[&str] = &["content-type"];

async fn proxy(
    Env(env): Env,
    State(san): State<SanMateo>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let key = connection_from_headers(&headers)?;
    let endpoint = endpoint_after(&uri, "/proxy");
    let request = proxy_request(&method, endpoint, &headers, &body)?;
    let reply = san.proxy(&env, &key, request).await?;
    Ok(proxy_response(reply))
}

/// `ANY /explain/proxy/{*path}`: what `/proxy/{*path}` would send, with
/// the same headers, and no send. ADR 0034.
async fn explain_proxy(
    Env(env): Env,
    State(san): State<SanMateo>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let key = connection_from_headers(&headers)?;
    let endpoint = endpoint_after(&uri, "/explain/proxy");
    let request = proxy_request(&method, endpoint, &headers, &body)?;
    let explain = san.explain_proxy(&env, &key, &request).await?;
    Ok(axum::Json(json!({ "data": explain })))
}

/// Returns the upstream path with its query: the request path and query
/// after the route `prefix`.
fn endpoint_after(uri: &Uri, prefix: &str) -> String {
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |p| p.as_str().to_owned());
    path_and_query
        .strip_prefix(prefix)
        .unwrap_or(&path_and_query)
        .to_owned()
}

/// Builds the upstream request of a proxy route from the caller request.
/// `endpoint` is the upstream path with its query string.
fn proxy_request(
    method: &Method,
    endpoint: String,
    headers: &HeaderMap,
    body: &Bytes,
) -> ApiResult<ProxyRequest> {
    let pairs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    let mut forwarded = crate::proxy::forwarded_headers(&pairs);
    for name in PASS_HEADERS {
        if let Some(v) = header_str(headers, name)
            && !forwarded.iter().any(|(k, _)| k == name)
        {
            forwarded.push(((*name).to_owned(), v.to_owned()));
        }
    }
    let retries = match header_str(headers, "retries") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| invalid("Retries must be a whole number"))?,
        None => 0,
    };
    let retry_on = match header_str(headers, "retry-on") {
        Some(v) => v
            .split(',')
            .map(|s| {
                s.trim()
                    .parse::<u16>()
                    .map_err(|_| invalid("Retry-On must be a list of status codes"))
            })
            .collect::<ApiResult<Vec<u16>>>()?,
        None => Vec::new(),
    };
    Ok(ProxyRequest {
        method: method.as_str().to_owned(),
        endpoint,
        headers: forwarded,
        body: body.to_vec(),
        retries,
        retry_on,
        base_url_override: header_str(headers, "base-url-override").map(str::to_owned),
        params: Vec::new(),
        purpose: crate::purpose::CallPurpose::default(),
    })
}

/// Makes a JSON object. It moves the values into the object.
///
/// Do not use `json!` around a `Value` that the code owns: it serializes
/// the value again into a new `Value`, a deep copy. See
/// `docs/perf/records_page/README.md` and `docs/perf/grant_mcp/README.md`.
fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    let mut body = Map::new();
    for (key, value) in fields {
        body.insert(key.to_owned(), value);
    }
    Value::Object(body)
}

/// Makes the reply `{key: [items]}`. It moves the items into the reply.
fn list_reply(key: &str, items: Vec<Value>) -> Value {
    object([(key, Value::Array(items))])
}

/// Turns the reply of the provider into the response of a proxy route.
fn proxy_response(reply: crate::proxy::ProxyResponse) -> Response {
    let mut res = Response::new(Body::from(reply.body));
    *res.status_mut() = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::BAD_GATEWAY);
    for (k, v) in reply.headers {
        // Only San Mateo sets this header. A provider cannot fake a refusal.
        if k.eq_ignore_ascii_case(crate::caller::ERROR_HEADER) {
            continue;
        }
        // `from_str` refuses text that is not ASCII, from `http` 1.6 on.
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            res.headers_mut().append(name, value);
        }
    }
    res
}

async fn list_records(
    Env(env): Env,
    State(san): State<SanMateo>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> ApiResult<Response> {
    let key = connection_from_headers(&headers)?;
    let pairs = query_pairs(q.as_deref());
    let model = query_get(&pairs, "model")
        .ok_or_else(|| ApiError(Error::MissingField("model".to_owned())))?;
    let limit = query_get(&pairs, "limit")
        .map(|l| {
            l.parse::<u32>()
                .map_err(|_| invalid("limit must be a whole number"))
        })
        .transpose()?;
    // Each `ids` value is one external id, as in Nango. Commas stay.
    let ids = pairs
        .iter()
        .filter(|(k, v)| (k == "ids" || k == "ids[]") && !v.is_empty())
        .map(|(_, v)| v.clone())
        .collect();
    let request = RecordsRequest {
        model: model.to_owned(),
        cursor: query_get(&pairs, "cursor").map(str::to_owned),
        modified_after: query_get(&pairs, "modified_after")
            .or_else(|| query_get(&pairs, "delta"))
            .map(str::to_owned),
        limit,
        filter: query_get(&pairs, "filter").map(str::to_owned),
        ids,
    };
    let page = san.list_records_text(&env, &key, request).await?;
    records_reply(&page)
}

/// Writes the reply of `GET /records`: the bytes of
/// `{"next_cursor": cursor, "records": [records]}`. The records text goes
/// into the reply as it is.
fn records_reply(page: &crate::service::RecordsText) -> ApiResult<Response> {
    let mut body = Vec::with_capacity(page.records.len() + 64);
    body.extend_from_slice(b"{\"next_cursor\":");
    serde_json::to_writer(&mut body, &page.next_cursor)
        .map_err(|e| ApiError(Error::Internal(format!("serialize: {e}"))))?;
    body.extend_from_slice(b",\"records\":");
    body.extend_from_slice(&page.records);
    body.push(b'}');
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response())
}

#[derive(Deserialize)]
struct SyncsBody {
    #[serde(default)]
    syncs: Vec<Value>,
    provider_config_key: String,
    #[serde(default)]
    connection_id: Option<String>,
    #[serde(default)]
    opts: TriggerOpts,
}

/// The Nango `opts` of a sync trigger.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TriggerOpts {
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    empty_cache: bool,
}

impl SyncsBody {
    fn names(&self) -> ApiResult<Vec<String>> {
        self.syncs
            .iter()
            .map(|s| match s {
                Value::String(n) => Ok(n.clone()),
                Value::Object(o) => o
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("a sync needs a name")),
                _ => Err(invalid("a sync is a name or an object with a name")),
            })
            .collect()
    }
}

async fn trigger_syncs(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: SyncsBody = body_json(&body)?;
    san.trigger_syncs_with(
        &env,
        &b.provider_config_key,
        b.connection_id.as_deref(),
        &b.names()?,
        TriggerOptions {
            reset: b.opts.reset,
            empty_cache: b.opts.empty_cache,
        },
    )
    .await?;
    Ok(axum::Json(json!({"success": true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RehearseSyncBody {
    provider_config_key: String,
    connection_id: String,
    sync_name: String,
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    max_calls: Option<u32>,
}

/// `POST /sync/rehearse`: what a run would change, with no write (ADR 0061).
async fn rehearse_sync(
    Env(env): Env,
    Caller(caller): Caller,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: RehearseSyncBody = body_json(&body)?;
    let key = ConnectionKey::new(b.provider_config_key, b.connection_id);
    let options = SyncRehearsalOptions {
        reset: b.reset,
        max_calls: b.max_calls,
    };
    let r = san.rehearse_sync(&env, &key, &b.sync_name, options).await?;
    // The route scope is `syncs:execute`. The changes hold record ids and
    // field names, so they need `records:read` too.
    let changes = caller
        .scopes
        .require(RECORDS_READ)
        .is_ok()
        .then_some(&r.changes);
    let models: Vec<Value> = r
        .models
        .iter()
        .map(|(model, c)| {
            json!({
                "model": model,
                "added": c.added,
                "updated": c.updated,
                "unchanged": c.unchanged,
                "deleted": c.deleted,
            })
        })
        .collect();
    Ok(axum::Json(json!({ "data": {
        "sync_name": r.sync_name,
        "connection_id": r.connection.connection_id,
        "provider_config_key": r.connection.provider_config_key,
        "success": r.success,
        "error": r.error,
        "complete": r.complete,
        "last_sync_date": r.last_sync_date,
        "calls": r.calls,
        "max_calls": r.max_calls,
        "limit_reached": r.limit_reached,
        "blocked": r.blocked,
        "models": models,
        "changes": changes,
        "checkpoint_changed": r.checkpoint_changed,
    }})))
}

async fn pause_syncs(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: SyncsBody = body_json(&body)?;
    san.set_sync_paused(
        &env,
        &b.provider_config_key,
        b.connection_id.as_deref(),
        &b.names()?,
        true,
    )
    .await?;
    Ok(axum::Json(json!({"success": true})))
}

async fn start_syncs(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: SyncsBody = body_json(&body)?;
    san.set_sync_paused(
        &env,
        &b.provider_config_key,
        b.connection_id.as_deref(),
        &b.names()?,
        false,
    )
    .await?;
    Ok(axum::Json(json!({"success": true})))
}

/// The body of `PUT /sync/update-connection-frequency`. `frequency` is
/// required and can be `null`.
#[derive(Deserialize)]
struct FrequencyBody {
    provider_config_key: String,
    connection_id: String,
    sync_name: String,
    #[serde(default)]
    sync_variant: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    #[allow(clippy::option_option)]
    frequency: Option<Option<String>>,
}

/// San Mateo has one variant of each sync: `base`.
fn check_variant(v: Option<&str>) -> ApiResult<()> {
    match v {
        None | Some("base") => Ok(()),
        Some(_) => Err(invalid("San Mateo has only the base variant")),
    }
}

async fn update_connection_frequency(
    Env(env): Env,
    State(san): State<SanMateo>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: FrequencyBody = body_json(&body)?;
    check_variant(b.sync_variant.as_deref())?;
    let Some(frequency) = b.frequency else {
        return Err(ApiError(Error::MissingField("frequency".to_owned())));
    };
    let frequency = frequency
        .as_deref()
        .map(crate::functions::parse_frequency)
        .transpose()?;
    let key = ConnectionKey::new(b.provider_config_key, b.connection_id);
    let now = san
        .set_sync_frequency(&env, &key, &b.sync_name, frequency)
        .await?;
    Ok(axum::Json(json!({"frequency": frequency_text(now)})))
}

#[derive(Deserialize)]
struct PruneBody {
    model: String,
    #[serde(default)]
    variant: Option<String>,
    until_cursor: String,
    #[serde(default)]
    limit: Option<u32>,
}

async fn prune_records(
    Env(env): Env,
    State(san): State<SanMateo>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let key = connection_from_headers(&headers)?;
    let b: PruneBody = body_json(&body)?;
    check_variant(b.variant.as_deref())?;
    let out = san
        .prune_records(&env, &key, &b.model, &b.until_cursor, b.limit)
        .await?;
    Ok(axum::Json(
        json!({"count": out.count, "has_more": out.has_more}),
    ))
}

fn frequency_text(d: std::time::Duration) -> String {
    let s = d.as_secs();
    match s {
        s if s % 86_400 == 0 => format!("every {}d", s / 86_400),
        s if s % 3_600 == 0 => format!("every {}h", s / 3_600),
        s if s % 60 == 0 => format!("every {}m", s / 60),
        s => format!("every {s}s"),
    }
}

fn status_json(e: &SyncStatusEntry) -> Value {
    json!({
        "id": format!("{}:{}", e.connection_id, e.name),
        "connection_id": e.connection_id,
        "name": e.name,
        "status": e.status,
        "type": "INCREMENTAL",
        "frequency": frequency_text(e.frequency),
        "finishedAt": e.finished_at.map(rfc3339),
        "nextScheduledSyncAt": e.next_scheduled_at.map(rfc3339),
        "latestResult": e.latest_result,
    })
}

async fn sync_status(
    Env(env): Env,
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
) -> ApiResult<axum::Json<Value>> {
    let pairs = query_pairs(q.as_deref());
    let key = query_get(&pairs, "provider_config_key")
        .ok_or_else(|| ApiError(Error::MissingField("provider_config_key".to_owned())))?;
    let syncs: Vec<String> = query_get(&pairs, "syncs")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let list = san
        .sync_status(&env, key, query_get(&pairs, "connection_id"), &syncs)
        .await?;
    Ok(axum::Json(
        json!({"syncs": list.iter().map(status_json).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct ActionBody {
    action_name: String,
    #[serde(default)]
    input: Value,
}

/// The body of a tool call. As in Nango, it allows no other properties.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallBody {
    #[serde(default)]
    input: Value,
}

async fn call_tool(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path((id, name)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let b: ToolCallBody = body_json(&body)?;
    let key = header_str(&headers, "provider-config-key");
    Ok(axum::Json(
        san.call_tool(&env, &id, key, &name, b.input).await?,
    ))
}

async fn trigger_action(
    Env(env): Env,
    State(san): State<SanMateo>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let key = connection_from_headers(&headers)?;
    let b: ActionBody = body_json(&body)?;
    Ok(axum::Json(
        san.run_action(&env, &key, &b.action_name, b.input).await?,
    ))
}

#[cfg(test)]
mod reply_tests {
    use super::*;

    fn items() -> Vec<Value> {
        vec![
            json!({"id": "a", "n": 1, "tags": ["x"], "_nango_metadata": {"cursor": "c1"}}),
            json!({"id": "b", "nested": {"deep": [1, 2.5, null, true]}}),
        ]
    }

    #[test]
    fn list_reply_writes_the_bytes_of_json() {
        let want = json!({ "data": items() });
        let got = list_reply("data", items());
        assert_eq!(got.to_string(), want.to_string());
        assert_eq!(list_reply("data", Vec::new()).to_string(), r#"{"data":[]}"#);
    }
}
