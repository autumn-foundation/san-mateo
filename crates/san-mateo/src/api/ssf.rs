//! SSF routes (ADR 0044): the push receiver `POST /ssf/{env}/push`, and
//! the key set and the metadata of the transmitter.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::json;

use super::ApiResult;
use crate::service::{SET_MEDIA_TYPE, SanMateo, SignalError};

/// The SSF routes. The state comes later.
pub(super) fn routes() -> Router<SanMateo> {
    Router::new()
        .route("/ssf/{env}/push", post(push))
        .route("/ssf/{env}/jwks.json", get(jwks))
        .route(
            "/.well-known/ssf-configuration/ssf/{env}",
            get(configuration),
        )
}

/// The largest pushed SET that the route reads: 16 KiB, as a JWT.
const MAX_SET_BODY: usize = crate::jwt::MAX_JWT_BYTES;

fn refusal(e: &SignalError) -> Response {
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
    (
        status,
        axum::Json(json!({"err": e.err, "description": e.description})),
    )
        .into_response()
}

/// Takes one SET that a transmitter pushes (RFC 8935). `202 Accepted`
/// with no body, or an RFC 8935 error object.
pub(super) async fn push(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim);
    if !media_type.is_some_and(|m| m.eq_ignore_ascii_case(SET_MEDIA_TYPE)) {
        return Ok(refusal(&SignalError {
            status: 400,
            err: "invalid_request",
            description: format!("the Content-Type must be {SET_MEDIA_TYPE}"),
        }));
    }
    let set = match std::str::from_utf8(&body) {
        Ok(s) if body.len() <= MAX_SET_BODY => s,
        _ => {
            return Ok(refusal(&SignalError {
                status: 400,
                err: "invalid_request",
                description: "the body is not a SET".to_owned(),
            }));
        }
    };
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    Ok(match san.receive_signal(&env, authorization, set).await? {
        Ok(_) => StatusCode::ACCEPTED.into_response(),
        Err(e) => refusal(&e),
    })
}

fn no_transmitter(env: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({"error": {
            "code": "unknown_transmitter",
            "message": format!("the environment {env} has no signal transmitter"),
        }})),
    )
        .into_response()
}

/// The public key set of the transmitter (`GET /ssf/{env}/jwks.json`).
pub(super) async fn jwks(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
) -> ApiResult<Response> {
    Ok(san.signal_jwks(&env).map_or_else(
        || no_transmitter(&env),
        |set| axum::Json(set).into_response(),
    ))
}

/// The SSF transmitter metadata
/// (`GET /.well-known/ssf-configuration/ssf/{env}`).
pub(super) async fn configuration(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
) -> ApiResult<Response> {
    Ok(san.ssf_configuration(&env).map_or_else(
        || no_transmitter(&env),
        |doc| axum::Json(doc).into_response(),
    ))
}
