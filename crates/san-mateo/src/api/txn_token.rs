//! `GET /txn-token/{env}/jwks`: the public keys of the transaction tokens
//! of an environment (ADR 0045).
//!
//! An upstream that gets a `Txn-Token` header on a grant call checks it
//! with these keys. The route is open: it holds public keys only.

use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::ApiResult;
use crate::service::SanMateo;

/// The error code of an environment with no transaction tokens.
pub const UNKNOWN_ISSUER: &str = "unknown_txn_token_issuer";

/// `GET /txn-token/{env}/jwks`. An unknown environment and one with no
/// transaction tokens give the same 404, so the route does not tell which
/// environments exist.
pub(super) async fn jwks(
    State(san): State<SanMateo>,
    Path(env): Path<String>,
) -> ApiResult<Response> {
    Ok(san.txn_token_jwks(&env)?.map_or_else(unknown, |keys| {
        (
            [
                (header::CONTENT_TYPE, "application/jwk-set+json"),
                (header::CACHE_CONTROL, "public, max-age=300"),
            ],
            keys.to_string(),
        )
            .into_response()
    }))
}

fn unknown() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(crate::caller::ERROR_HEADER, UNKNOWN_ISSUER)],
        axum::Json(json!({"error": {
            "code": UNKNOWN_ISSUER,
            "message": "this environment signs no transaction tokens",
        }})),
    )
        .into_response()
}
