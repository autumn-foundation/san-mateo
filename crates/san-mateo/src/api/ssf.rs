//! The SSF push receiver (ADR 0044): `POST /ssf/{env}/push`.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::ApiResult;
use crate::service::{SET_MEDIA_TYPE, SanMateo, SignalError};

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
