//! MCP sign-in routes (ADR 0018): the OAuth metadata, the authorize and
//! token endpoints for MCP clients, and the request routes for the app.

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::tool_router::ToolRouter;
use super::{ApiError, ApiResult, Caller, Env, body_json, query_get, query_pairs, rfc3339};
use crate::error::Error;
use crate::service::{
    ID_JAG_PROFILE, JWT_BEARER_GRANT, McpApproval, McpAuthorizeOutcome, McpAuthorizeRequest,
    McpEndpoint, McpSignIn, McpTokenRequest, SanMateo, TOKEN_EXCHANGE_GRANT,
};
use crate::store::GrantIntegration;

/// The two MCP endpoints, with the `WWW-Authenticate` layer, and the
/// sign-in routes. The state comes later.
pub(super) fn routes(san: &SanMateo) -> Router<SanMateo> {
    let tools = ToolRouter::new(san.clone());
    Router::new()
        .route(
            "/mcp",
            post(super::mcp::post_mcp)
                .layer(Extension(tools.clone()))
                .layer(axum::middleware::map_response_with_state(
                    san.clone(),
                    mcp_challenge,
                )),
        )
        .route(
            "/grant/mcp",
            post(super::grant_mcp::post_grant_mcp)
                .layer(Extension(tools))
                .layer(axum::middleware::map_response_with_state(
                    san.clone(),
                    grant_challenge,
                )),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(mcp_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/grant/mcp",
            get(grant_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server/oauth2/{env}",
            get(server_metadata),
        )
        .route("/oauth2/{env}/authorize", get(authorize))
        .route("/oauth2/{env}/token", post(token))
        .route("/oauth2/{env}/revoke", post(revoke))
        .route("/oauth2/requests/{id}", get(get_request))
        .route("/oauth2/requests/{id}/approve", post(approve_request))
        .route("/oauth2/requests/{id}/deny", post(deny_request))
}

/// The largest token request body: 16 KiB.
const MAX_TOKEN_BODY: usize = 16 * 1024;

/// A reply that no cache may keep.
fn no_store(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        axum::Json(body.clone()),
    )
        .into_response()
}

fn see_other(location: &str) -> ApiResult<Response> {
    let value = HeaderValue::from_str(location)
        .map_err(|_| ApiError(Error::Internal("the redirect is not a header".to_owned())))?;
    Ok((
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, value),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response())
}

fn protected_resource(san: &SanMateo, endpoint: McpEndpoint) -> ApiResult<axum::Json<Value>> {
    let envs = san.mcp_sign_in_environments();
    if envs.is_empty() {
        return Err(ApiError(Error::UnknownSignIn("this server".to_owned())));
    }
    let servers: Vec<String> = envs.iter().map(|e| san.mcp_issuer(e)).collect();
    let mut body = json!({
        "resource": san.mcp_resource(endpoint),
        "authorization_servers": servers,
        "bearer_methods_supported": ["header"],
        "resource_name": match endpoint {
            McpEndpoint::Management => "San Mateo management MCP",
            McpEndpoint::Grant => "San Mateo grant MCP",
        },
    });
    // RFC 9728: a token of each endpoint can be DPoP-bound (ADR 0046).
    body["dpop_signing_alg_values_supported"] = json!(crate::dpop::DPOP_ALGS);
    Ok(axum::Json(body))
}

/// `GET /.well-known/oauth-protected-resource/mcp` (RFC 9728).
pub(super) async fn mcp_resource_metadata(
    State(san): State<SanMateo>,
) -> ApiResult<axum::Json<Value>> {
    protected_resource(&san, McpEndpoint::Management)
}

/// `GET /.well-known/oauth-protected-resource/grant/mcp` (RFC 9728).
pub(super) async fn grant_resource_metadata(
    State(san): State<SanMateo>,
) -> ApiResult<axum::Json<Value>> {
    protected_resource(&san, McpEndpoint::Grant)
}

/// `GET /.well-known/oauth-authorization-server/oauth2/{env}` (RFC 8414).
pub(super) async fn server_metadata(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    san.require_mcp_sign_in(&env)?;
    let issuer = san.mcp_issuer(&env);
    let login = san.has_mcp_login(&env);
    let id_jag = san.accepts_id_jag(&env);
    let workloads = san.accepts_workloads(&env);
    let mut grants = Vec::new();
    let mut auth_methods = Vec::new();
    if login {
        grants.extend(["authorization_code", "refresh_token"]);
        auth_methods.push("none");
    }
    if id_jag {
        auth_methods.push("private_key_jwt");
    }
    if id_jag || workloads {
        grants.push(JWT_BEARER_GRANT);
    }
    // Token exchange of a grant token needs no client authentication: the
    // subject token is the proof (ADR 0048).
    grants.push(TOKEN_EXCHANGE_GRANT);
    if workloads && !auth_methods.contains(&"none") {
        auth_methods.push("none");
    }
    let mut body = json!({
        "issuer": issuer,
        "token_endpoint": format!("{issuer}/token"),
        // RFC 9449, section 5.1: the token endpoint takes DPoP proofs.
        "dpop_signing_alg_values_supported": crate::dpop::DPOP_ALGS,
        "response_types_supported": if login { json!(["code"]) } else { json!([]) },
        "grant_types_supported": grants,
        "token_endpoint_auth_methods_supported": auth_methods,
        "client_id_metadata_document_supported": true,
    });
    if login {
        body["authorization_endpoint"] = json!(format!("{issuer}/authorize"));
        body["response_modes_supported"] = json!(["query"]);
        body["revocation_endpoint"] = json!(format!("{issuer}/revoke"));
        body["revocation_endpoint_auth_methods_supported"] = json!(["none"]);
        body["scopes_supported"] = json!(["offline_access"]);
        body["code_challenge_methods_supported"] = json!(["S256"]);
        body["authorization_response_iss_parameter_supported"] = json!(true);
    }
    if id_jag {
        body["authorization_grant_profiles_supported"] = json!([ID_JAG_PROFILE]);
        body["token_endpoint_auth_signing_alg_values_supported"] = json!(["RS256", "ES256"]);
    }
    Ok(axum::Json(body))
}

/// Adds `WWW-Authenticate` with the resource metadata URL to a 401 of an
/// MCP endpoint, when the server has MCP sign-in.
fn challenge(san: &SanMateo, endpoint: McpEndpoint, mut res: Response) -> Response {
    if res.status() == StatusCode::UNAUTHORIZED && !san.mcp_sign_in_environments().is_empty() {
        let url = format!(
            "{}/.well-known/oauth-protected-resource{}",
            san.config().server_url.trim_end_matches('/'),
            endpoint.path()
        );
        if let Ok(v) = HeaderValue::from_str(&format!("Bearer resource_metadata=\"{url}\"")) {
            // Append: a failed DPoP check has its own DPoP challenge.
            res.headers_mut().append(header::WWW_AUTHENTICATE, v);
        }
    }
    res
}

/// The `WWW-Authenticate` layer of `/mcp`.
async fn mcp_challenge(State(san): State<SanMateo>, res: Response) -> Response {
    challenge(&san, McpEndpoint::Management, res)
}

/// The `WWW-Authenticate` layer of `/grant/mcp`.
async fn grant_challenge(State(san): State<SanMateo>, res: Response) -> Response {
    challenge(&san, McpEndpoint::Grant, res)
}

/// `GET /oauth2/{env}/authorize`.
pub(super) async fn authorize(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    let pairs = query_pairs(raw.as_deref());
    let get = |name: &str| query_get(&pairs, name).map(str::to_owned);
    let request = McpAuthorizeRequest {
        response_type: get("response_type"),
        client_id: get("client_id"),
        redirect_uri: get("redirect_uri"),
        code_challenge: get("code_challenge"),
        code_challenge_method: get("code_challenge_method"),
        resource: get("resource"),
        scope: get("scope"),
        state: get("state"),
    };
    match san.mcp_authorize(&env, request).await? {
        McpAuthorizeOutcome::Login(url) | McpAuthorizeOutcome::ClientError(url) => see_other(&url),
    }
}

/// `POST /oauth2/{env}/token`, with a form body.
pub(super) async fn token(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
    parts: Parts,
    body: Bytes,
) -> ApiResult<Response> {
    if body.len() > MAX_TOKEN_BODY {
        return Ok(no_store(
            StatusCode::BAD_REQUEST,
            &json!({"error": "invalid_request", "error_description": "the body is too large"}),
        ));
    }
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(&body).into_owned().collect();
    let get = |name: &str| query_get(&pairs, name).map(str::to_owned);
    // Two proofs give an empty proof, which no check accepts.
    let dpop_proof = super::dpop::one_proof(&parts.headers).unwrap_or(Some(""));
    let request = McpTokenRequest {
        grant_type: get("grant_type"),
        code: get("code"),
        code_verifier: get("code_verifier"),
        client_id: get("client_id"),
        redirect_uri: get("redirect_uri"),
        resource: get("resource"),
        refresh_token: get("refresh_token"),
        assertion: get("assertion"),
        client_assertion: get("client_assertion"),
        client_assertion_type: get("client_assertion_type"),
        dpop_proof: dpop_proof.map(str::to_owned),
        dpop_urls: super::dpop::request_urls(&san, &parts, dpop_proof),
        scope: get("scope"),
        subject_token: get("subject_token"),
        subject_token_type: get("subject_token_type"),
        actor_token: get("actor_token"),
        actor_token_type: get("actor_token_type"),
        requested_token_type: get("requested_token_type"),
        audience: get("audience"),
    };
    Ok(match san.mcp_token(&env, request).await? {
        Ok(t) => {
            let mut body = json!({
                "access_token": t.access_token.expose(),
                "token_type": if t.dpop_jkt.is_some() { "DPoP" } else { "Bearer" },
                "expires_in": t.expires_in,
            });
            if let Some(scope) = t.scope {
                body["scope"] = json!(scope);
            }
            if let Some(refresh) = t.refresh_token {
                body["refresh_token"] = json!(refresh.expose());
            }
            if let Some(details) = t.authorization_details {
                body["authorization_details"] = json!(details);
            }
            if let Some(kind) = t.issued_token_type {
                body["issued_token_type"] = json!(kind);
            }
            no_store(StatusCode::OK, &body)
        }
        Err(e) => no_store(
            StatusCode::BAD_REQUEST,
            &json!({"error": e.error, "error_description": e.description}),
        ),
    })
}

/// `POST /oauth2/{env}/revoke` (RFC 7009), with a form body.
pub(super) async fn revoke(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    if body.len() > MAX_TOKEN_BODY {
        return Ok(no_store(
            StatusCode::BAD_REQUEST,
            &json!({"error": "invalid_request", "error_description": "the body is too large"}),
        ));
    }
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(&body).into_owned().collect();
    let token = query_get(&pairs, "token").map(str::to_owned);
    Ok(match san.mcp_revoke(&env, token).await? {
        Ok(()) => no_store(StatusCode::OK, &json!({})),
        Err(e) => no_store(
            StatusCode::BAD_REQUEST,
            &json!({"error": e.error, "error_description": e.description}),
        ),
    })
}

fn parse_id(id: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| ApiError(Error::UnknownSignIn(id.to_owned())))
}

fn sign_in_json(s: &McpSignIn) -> Value {
    json!({
        "id": s.id,
        "client_id": s.client_id,
        "client_name": s.client_name,
        "redirect_uri": s.redirect_uri,
        "redirect_host": s.redirect_host,
        "resource": s.resource,
        "kind": s.endpoint.as_str(),
        "scope": s.scope,
        "created_at": rfc3339(s.created_at),
        "expires_at": rfc3339(s.expires_at),
        "status": s.status.as_str(),
        "refresh": s.refresh,
    })
}

/// `GET /oauth2/requests/{id}`.
pub(super) async fn get_request(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let s = san.get_mcp_sign_in(&env, parse_id(&id)?).await?;
    Ok(axum::Json(sign_in_json(&s)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpBody {
    scopes: Vec<String>,
    expires_in_ms: u64,
    #[serde(default)]
    refresh_for_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    end_user_id: String,
    integrations: Vec<GrantIntegration>,
    expires_in_ms: u64,
    #[serde(default)]
    max_uses: Option<u64>,
    #[serde(default)]
    refresh_for_ms: Option<u64>,
    #[serde(default)]
    require_purpose: bool,
    #[serde(default)]
    approval: crate::store::ApprovalMode,
}

/// `POST /oauth2/requests/{id}/approve`. The body depends on the endpoint
/// of the request.
pub(super) async fn approve_request(
    Env(env): Env,
    Caller(principal): Caller,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    let id = parse_id(&id)?;
    let approval = match san.get_mcp_sign_in(&env, id).await?.endpoint {
        McpEndpoint::Management => {
            let b: McpBody = body_json(&body)?;
            McpApproval::Mcp {
                scopes: b.scopes,
                expires_in_ms: b.expires_in_ms,
                refresh_for_ms: b.refresh_for_ms,
            }
        }
        McpEndpoint::Grant => {
            let b: GrantBody = body_json(&body)?;
            McpApproval::Grant {
                end_user_id: b.end_user_id,
                integrations: b.integrations,
                expires_in_ms: b.expires_in_ms,
                max_uses: b.max_uses,
                refresh_for_ms: b.refresh_for_ms,
                require_purpose: b.require_purpose,
                approval: b.approval,
            }
        }
    };
    let to = san.approve_mcp_sign_in(&principal, id, approval).await?;
    Ok(axum::Json(json!({"redirect_to": to})))
}

/// `POST /oauth2/requests/{id}/deny`.
pub(super) async fn deny_request(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path(id): Path<String>,
) -> ApiResult<axum::Json<Value>> {
    let to = san.deny_mcp_sign_in(&env, parse_id(&id)?).await?;
    Ok(axum::Json(json!({"redirect_to": to})))
}
