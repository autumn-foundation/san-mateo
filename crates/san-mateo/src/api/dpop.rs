//! The HTTP side of DPoP (RFC 9449, ADR 0046): the token and its scheme,
//! the one `DPoP` header, and the URLs that a proof can name.

use axum::extract::OriginalUri;
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};

use super::{ApiError, ApiResult};
use crate::dpop::{DPOP_HEADER, normalize_htu};
use crate::error::Error;
use crate::policy::SENDER_BAD_PROOF;
use crate::service::SanMateo;

/// The access token of a request and its scheme: `Authorization: Bearer`
/// (`false`) or `Authorization: DPoP` (`true`). `None` for another
/// scheme or no header.
pub(super) fn presented_token(headers: &HeaderMap) -> Option<(bool, &str)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    let token = token.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        Some((false, token))
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Some((true, token))
    } else {
        None
    }
}

/// The `DPoP` header of a request, if it has one.
///
/// # Errors
///
/// [`Error::DpopRefused`] for two headers or a header that is not text.
/// RFC 9449 permits exactly one proof.
pub(super) fn one_proof(headers: &HeaderMap) -> ApiResult<Option<&str>> {
    let mut proofs = headers.get_all(DPOP_HEADER).iter();
    match (proofs.next(), proofs.next()) {
        (None, _) => Ok(None),
        (Some(one), None) => one
            .to_str()
            .map(Some)
            .map_err(|_| ApiError(Error::DpopRefused(SENDER_BAD_PROOF))),
        (Some(_), Some(_)) => Err(ApiError(Error::DpopRefused(SENDER_BAD_PROOF))),
    }
}

/// The URLs of a request that a DPoP proof can name: the path under the
/// configured server URL, and the path that the client sent on the origin
/// of the server URL, for a router that an app nests under a prefix.
pub(super) fn request_urls(san: &SanMateo, parts: &Parts) -> Vec<String> {
    let base = san.config().server_url.trim_end_matches('/');
    let mut urls: Vec<String> = Vec::with_capacity(2);
    urls.extend(normalize_htu(&format!("{base}{}", parts.uri.path())));
    if let (Some(original), Ok(server)) =
        (parts.extensions.get::<OriginalUri>(), url::Url::parse(base))
    {
        let origin = server.origin().ascii_serialization();
        urls.extend(normalize_htu(&format!("{origin}{}", original.path())));
    }
    urls.dedup();
    urls
}
