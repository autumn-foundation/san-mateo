//! OAuth server discovery and client metadata: the rules, with no I/O. See
//! ADR 0064.
//!
//! - `WWW-Authenticate` Bearer challenges (RFC 6750, RFC 9728).
//! - Protected resource metadata (RFC 9728).
//! - Authorization server metadata (RFC 8414 and OpenID Connect discovery).
//! - Client metadata, for a published client document and for dynamic
//!   client registration (RFC 7591).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::secret::Secret;

/// The well-known name of protected resource metadata.
const RESOURCE_METADATA: &str = "oauth-protected-resource";
/// The well-known name of authorization server metadata.
const SERVER_METADATA: &str = "oauth-authorization-server";
/// The well-known name of OpenID Connect discovery.
const OPENID_METADATA: &str = "openid-configuration";
/// The length of an [`issuer_tag`].
const ISSUER_TAG_LEN: usize = 32;

/// The fields of a Bearer challenge that a client needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerChallenge {
    /// The URL of the protected resource metadata.
    pub resource_metadata: Option<String>,
    /// The scopes that the request needs.
    pub scope: Option<String>,
}

/// One part of a `WWW-Authenticate` value.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    /// A scheme name.
    Scheme(String),
    /// A parameter of the last scheme.
    Param(String, String),
}

/// Reads a token (RFC 9110, section 5.6.2) from the start of `s`.
fn token(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && !"!#$%&'*+-.^_`|~".contains(c))
        .unwrap_or(s.len());
    s.split_at(end)
}

/// Reads a quoted string or a bare value. A bare value ends at a comma or a
/// space.
fn value(s: &str) -> (String, &str) {
    let Some(quoted) = s.strip_prefix('"') else {
        let end = s
            .find(|c: char| c == ',' || c.is_whitespace())
            .unwrap_or(s.len());
        return (s[..end].to_owned(), &s[end..]);
    };
    let mut out = String::new();
    let mut chars = quoted.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return (out, &quoted[i + 1..]),
            '\\' => out.extend(chars.next().map(|(_, c)| c)),
            c => out.push(c),
        }
    }
    (out, "")
}

/// Splits a header value into schemes and parameters.
fn parts(header: &str) -> Vec<Part> {
    let mut out = Vec::new();
    let mut rest = header;
    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        let (name, after) = token(rest);
        if name.is_empty() {
            // A character that no name has: skip it, so the loop ends.
            let mut chars = rest.chars();
            if chars.next().is_none() {
                return out;
            }
            rest = chars.as_str();
            continue;
        }
        // `name=value` is a parameter. A scheme has a space or the end after
        // it. A parameter can have spaces around `=`.
        if let Some(v) = after.trim_start().strip_prefix('=') {
            let (v, after) = value(v.trim_start());
            out.push(Part::Param(name.to_ascii_lowercase(), v));
            rest = after;
        } else {
            out.push(Part::Scheme(name.to_ascii_lowercase()));
            rest = after;
        }
    }
}

/// Returns the first Bearer challenge of the reply headers. A header can
/// have more than one challenge, and a reply more than one header.
#[must_use]
pub fn bearer_challenge(headers: &[(String, String)]) -> Option<BearerChallenge> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("www-authenticate"))
        .find_map(|(_, v)| {
            let mut all = parts(v)
                .into_iter()
                .skip_while(|p| !matches!(p, Part::Scheme(s) if s == "bearer"));
            all.next()?;
            let mut found = BearerChallenge::default();
            for part in all {
                let Part::Param(name, v) = part else { break };
                let v = Some(v).filter(|v| !v.is_empty());
                match name.as_str() {
                    "resource_metadata" => found.resource_metadata = v,
                    "scope" => found.scope = v,
                    _ => {}
                }
            }
            Some(found)
        })
}

/// Returns the `error` of the first challenge with `scheme` (in lower case)
/// that has one.
#[must_use]
pub fn challenge_error(headers: &[(String, String)], scheme: &str) -> Option<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("www-authenticate"))
        .find_map(|(_, v)| {
            let mut inside = false;
            parts(v).into_iter().find_map(|part| match part {
                Part::Scheme(s) => {
                    inside = s == scheme;
                    None
                }
                Part::Param(name, v) => (inside && name == "error").then_some(v),
            })
        })
}

/// Returns `url` with `path` and no fragment and no query.
fn at_path(url: &Url, path: &str) -> String {
    let mut out = url.clone();
    out.set_path(path);
    out.set_query(None);
    out.set_fragment(None);
    out.into()
}

/// Returns the URLs that can hold the metadata of a protected resource: with
/// the path of the resource, then at the root (RFC 9728, section 3.1).
#[must_use]
pub fn resource_metadata_urls(resource: &Url) -> Vec<String> {
    let root = at_path(resource, &format!("/.well-known/{RESOURCE_METADATA}"));
    let path = resource.path();
    if path == "/" && resource.query().is_none() {
        return vec![root];
    }
    let suffix = if path == "/" { "" } else { path };
    let mut own = at_path(
        resource,
        &format!("/.well-known/{RESOURCE_METADATA}{suffix}"),
    );
    if let Some(q) = resource.query() {
        own.push('?');
        own.push_str(q);
    }
    vec![own, root]
}

/// Returns the URLs that can hold the metadata of the authorization server
/// `issuer`, in the order of the MCP authorization spec.
#[must_use]
pub fn server_metadata_urls(issuer: &Url) -> Vec<String> {
    let path = issuer.path().trim_end_matches('/');
    let first = |name: &str| at_path(issuer, &format!("/.well-known/{name}{path}"));
    let mut out = vec![first(SERVER_METADATA), first(OPENID_METADATA)];
    if !path.is_empty() {
        out.push(at_path(
            issuer,
            &format!("{path}/.well-known/{OPENID_METADATA}"),
        ));
    }
    out
}

/// Protected resource metadata (RFC 9728).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ResourceMetadata {
    /// The resource identifier.
    pub resource: String,
    /// The issuers of the authorization servers.
    #[serde(default)]
    pub authorization_servers: Option<Vec<String>>,
    /// The scopes that the resource uses.
    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,
}

/// Returns `true` when a token for `resource` can go to `server`: the same
/// origin, and the path of `resource` is `server` or a parent of it.
///
/// A client that accepts another resource gives a hostile server a token of
/// that resource.
#[must_use]
pub fn resource_covers(resource: &str, server: &Url) -> bool {
    let Ok(r) = Url::parse(resource) else {
        return false;
    };
    if r.origin() != server.origin() || !r.username().is_empty() || r.password().is_some() {
        return false;
    }
    if r.query().is_some() && (r.query() != server.query() || r.path() != server.path()) {
        return false;
    }
    let parent = r.path().trim_end_matches('/');
    server
        .path()
        .strip_prefix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Authorization server metadata (RFC 8414).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServerMetadata {
    /// The issuer identifier.
    pub issuer: String,
    /// The authorization endpoint.
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    /// The token endpoint.
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// The dynamic client registration endpoint.
    #[serde(default)]
    pub registration_endpoint: Option<String>,
    /// The scopes of the server.
    #[serde(default)]
    pub scopes_supported: Option<Vec<String>>,
    /// The PKCE methods. No value: the server does not support PKCE.
    #[serde(default)]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    /// The client auth methods of the token endpoint.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    /// `true` when the server reads client metadata documents.
    #[serde(default)]
    pub client_id_metadata_document_supported: Option<bool>,
    /// `true` when each authorization response has `iss` (RFC 9207).
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: Option<bool>,
    /// The pushed authorization request endpoint (RFC 9126).
    #[serde(default)]
    pub pushed_authorization_request_endpoint: Option<String>,
    /// The algorithms of DPoP proofs (RFC 9449).
    #[serde(default)]
    pub dpop_signing_alg_values_supported: Option<Vec<String>>,
    /// The algorithms of client assertions.
    #[serde(default)]
    pub token_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
}

impl ServerMetadata {
    /// Returns `true` when the server says that it supports PKCE `S256`.
    #[must_use]
    pub fn supports_s256(&self) -> bool {
        self.code_challenge_methods_supported
            .iter()
            .flatten()
            .any(|m| m == "S256")
    }

    /// Chooses the client auth method. `None`: the server has no method that
    /// San Mateo has.
    ///
    /// A server with no list supports only `client_secret_basic` (RFC 8414).
    #[must_use]
    pub fn auth_method(&self, wanted: &[ClientAuthMethod]) -> Option<ClientAuthMethod> {
        let Some(list) = &self.token_endpoint_auth_methods_supported else {
            return wanted
                .iter()
                .copied()
                .find(|m| *m == ClientAuthMethod::ClientSecretBasic);
        };
        wanted
            .iter()
            .copied()
            .find(|m| list.iter().any(|s| s == m.as_str()))
    }
}

/// How a client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    /// No secret. The body has the client id.
    None,
    /// The client id and the secret in a Basic header.
    ClientSecretBasic,
    /// The client id and the secret in the body.
    ClientSecretPost,
    /// A JWT that the client signs (RFC 7523). Only a client document of
    /// `ATPROTO_OAUTH2` has it.
    PrivateKeyJwt,
}

impl ClientAuthMethod {
    /// Returns the registered name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::PrivateKeyJwt => "private_key_jwt",
        }
    }
}

/// Returns `true` when `a` and `b` are the same issuer.
///
/// The compare is exact, with one exception: the `/` of an issuer with no
/// path. `https://a.example` and `https://a.example/` have the same origin
/// and the same metadata URL, so no other party can use the difference.
#[must_use]
pub fn same_issuer(a: &str, b: &str) -> bool {
    let root = |s: &str| {
        let bare = s.strip_suffix('/').unwrap_or(s);
        Url::parse(bare)
            .ok()
            .filter(|u| u.path() == "/" && u.query().is_none() && !bare.ends_with('/'))
            .map(|_| bare.to_owned())
    };
    a == b || root(a).is_some_and(|a| root(b).is_some_and(|b| a == b))
}

/// Returns the name of an issuer in a callback path and in a client document
/// URL: the first 32 hex characters of its SHA-256.
#[must_use]
pub fn issuer_tag(issuer: &str) -> String {
    let mut tag = hex::encode(Sha256::digest(issuer.as_bytes()));
    tag.truncate(ISSUER_TAG_LEN);
    tag
}

/// Returns `true` for text with the form of an [`issuer_tag`].
#[must_use]
pub fn is_issuer_tag(s: &str) -> bool {
    s.len() == ISSUER_TAG_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Client metadata: the body of a published client document, or of a
/// dynamic registration request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientMetadata {
    /// The URL of the document. A registration request has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The name that the authorization server shows to the person.
    pub client_name: String,
    /// The home page of the client.
    pub client_uri: String,
    /// `web`, or `native` for a loopback redirect URI.
    pub application_type: &'static str,
    /// The redirect URIs.
    pub redirect_uris: Vec<String>,
    /// The grant types.
    pub grant_types: Vec<&'static str>,
    /// The response types.
    pub response_types: Vec<&'static str>,
    /// The client auth method.
    pub token_endpoint_auth_method: ClientAuthMethod,
    /// The scopes that the client can ask for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The algorithm of the client assertions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_signing_alg: Option<&'static str>,
    /// `true` when each token of the client is bound to a DPoP key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpop_bound_access_tokens: Option<bool>,
    /// The public keys of the client assertions, as a JWK Set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
}

impl ClientMetadata {
    /// Makes the metadata of a public client with one redirect URI and the
    /// code flow with refresh tokens.
    #[must_use]
    pub fn new(name: &str, uri: &str, redirect_uri: String) -> Self {
        let loopback = Url::parse(&redirect_uri).is_ok_and(|u| match u.host() {
            Some(url::Host::Domain(d)) => d == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        });
        Self {
            client_id: None,
            client_name: name.to_owned(),
            client_uri: uri.to_owned(),
            application_type: if loopback { "native" } else { "web" },
            redirect_uris: vec![redirect_uri],
            grant_types: vec!["authorization_code", "refresh_token"],
            response_types: vec!["code"],
            token_endpoint_auth_method: ClientAuthMethod::None,
            scope: None,
            token_endpoint_auth_signing_alg: None,
            dpop_bound_access_tokens: None,
            jwks: None,
        }
    }
}

/// The reply of a dynamic registration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RegisteredClient {
    /// The client id.
    pub client_id: String,
    /// The client secret, if the server gave one.
    #[serde(default)]
    pub client_secret: Option<Secret>,
    /// The expiry of the secret in seconds since the epoch. `0`: never.
    #[serde(default)]
    pub client_secret_expires_at: Option<u64>,
    /// The auth method that the server chose.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<ClientAuthMethod>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn challenge(v: &str) -> Option<BearerChallenge> {
        bearer_challenge(&[("WWW-Authenticate".to_owned(), v.to_owned())])
    }

    #[test]
    fn a_challenge_error_is_of_its_scheme() {
        let error =
            |v: &str| challenge_error(&[("WWW-Authenticate".to_owned(), v.to_owned())], "dpop");
        let want = Some("use_dpop_nonce".to_owned());
        assert_eq!(error(r#"DPoP error="use_dpop_nonce""#), want);
        assert_eq!(
            error(r#"Bearer error="x", DPoP algs="ES256", error="use_dpop_nonce""#),
            want
        );
        for none in ["", "DPoP", r#"DPoP algs="ES256", Bearer error="x""#] {
            assert_eq!(error(none), None, "{none}");
        }
    }

    #[test]
    fn challenges_parse() {
        let c = |m: Option<&str>, s: Option<&str>| {
            Some(BearerChallenge {
                resource_metadata: m.map(str::to_owned),
                scope: s.map(str::to_owned),
            })
        };
        for (v, want) in [
            ("Bearer", c(None, None)),
            (
                r#"Bearer resource_metadata="https://a.example/x", scope="a b""#,
                c(Some("https://a.example/x"), Some("a b")),
            ),
            (
                r#"bearer realm="a, Bearer scope=\"no\"", scope = "yes""#,
                c(None, Some("yes")),
            ),
            (
                r#"Basic realm="x", Bearer scope=one, resource_metadata=https://a.example/m"#,
                c(Some("https://a.example/m"), Some("one")),
            ),
            (
                r#"Bearer scope="a", DPoP algs="ES256", scope="b""#,
                c(None, Some("a")),
            ),
            (r#"Bearer scope="open"#, c(None, Some("open"))),
            (r#"Bearer scope="""#, c(None, None)),
            (r#"Basic realm="Bearer""#, None),
            ("", None),
            ("@@@,,,", None),
        ] {
            assert_eq!(challenge(v), want, "{v}");
        }
        // The first header has no Bearer challenge.
        let headers = [
            ("www-authenticate".to_owned(), "Basic".to_owned()),
            ("www-authenticate".to_owned(), "Bearer scope=x".to_owned()),
        ];
        assert_eq!(bearer_challenge(&headers), c(None, Some("x")));
    }

    #[test]
    fn well_known_urls() {
        assert_eq!(
            resource_metadata_urls(&url("https://a.example/v1/mcp?t=1#f")),
            [
                "https://a.example/.well-known/oauth-protected-resource/v1/mcp?t=1",
                "https://a.example/.well-known/oauth-protected-resource",
            ]
        );
        assert_eq!(
            resource_metadata_urls(&url("https://a.example")),
            ["https://a.example/.well-known/oauth-protected-resource"]
        );
        assert_eq!(
            resource_metadata_urls(&url("https://a.example/?t=1"))[0],
            "https://a.example/.well-known/oauth-protected-resource?t=1"
        );
        assert_eq!(
            server_metadata_urls(&url("https://a.example/")),
            [
                "https://a.example/.well-known/oauth-authorization-server",
                "https://a.example/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            server_metadata_urls(&url("https://a.example/t/1/")),
            [
                "https://a.example/.well-known/oauth-authorization-server/t/1",
                "https://a.example/.well-known/openid-configuration/t/1",
                "https://a.example/t/1/.well-known/openid-configuration",
            ]
        );
    }

    #[test]
    fn a_resource_covers_only_its_own_paths() {
        let server = url("https://a.example/v1/mcp");
        for r in [
            "https://a.example/v1/mcp",
            "https://a.example/v1/mcp/",
            "https://A.example:443/v1",
            "https://a.example",
            "https://a.example/",
        ] {
            assert!(resource_covers(r, &server), "{r}");
        }
        for r in [
            "https://b.example/v1/mcp",
            "https://a.example/v1/mc",
            "https://a.example/v1/mcp/x",
            "https://a.example/V1",
            "https://a.example/v1?x=1",
            "http://a.example/v1/mcp",
            "https://u@a.example/v1/mcp",
            "a.example",
            "",
        ] {
            assert!(!resource_covers(r, &server), "{r}");
        }
        let with_query = url("https://a.example/mcp?t=1");
        assert!(resource_covers("https://a.example/mcp?t=1", &with_query));
        assert!(!resource_covers("https://a.example/mcp?t=2", &with_query));
        assert!(!resource_covers("https://a.example/?t=1", &with_query));
    }

    #[test]
    fn issuers_compare_with_one_exception() {
        assert!(same_issuer("https://a.example", "https://a.example/"));
        assert!(same_issuer("https://a.example/t", "https://a.example/t"));
        for (a, b) in [
            ("https://a.example/t", "https://a.example/t/"),
            ("https://a.example", "https://a.example//"),
            ("https://a.example", "https://A.example"),
            ("https://a.example", "https://b.example"),
            ("https://a.example?", "https://a.example"),
            ("https:", "https:/"),
        ] {
            assert!(!same_issuer(a, b), "{a} {b}");
        }
    }

    #[test]
    fn auth_methods() {
        use ClientAuthMethod::{ClientSecretBasic, ClientSecretPost, None as NoAuth};
        let meta = |list: serde_json::Value| -> ServerMetadata {
            serde_json::from_value(serde_json::json!({
                "issuer": "https://a.example",
                "token_endpoint_auth_methods_supported": list,
            }))
            .unwrap()
        };
        let secret = [ClientSecretBasic, ClientSecretPost];
        let any = [NoAuth, ClientSecretBasic, ClientSecretPost];
        let none = serde_json::Value::Null;
        assert_eq!(
            meta(none.clone()).auth_method(&secret),
            Some(ClientSecretBasic)
        );
        assert_eq!(meta(none).auth_method(&any), Some(ClientSecretBasic));
        let post = serde_json::json!(["private_key_jwt", "client_secret_post"]);
        assert_eq!(meta(post).auth_method(&any), Some(ClientSecretPost));
        let jwt = serde_json::json!(["private_key_jwt"]);
        assert_eq!(meta(jwt).auth_method(&any), None);
        for m in any {
            assert_eq!(serde_json::to_value(m).unwrap(), m.as_str());
        }
    }

    #[test]
    fn a_loopback_client_is_native() {
        let kind = |uri: &str| ClientMetadata::new("n", "u", uri.to_owned()).application_type;
        assert_eq!(kind("https://a.example/cb"), "web");
        assert_eq!(kind("http://localhost:3000/cb"), "native");
        assert_eq!(kind("http://127.0.0.1/cb"), "native");
        assert_eq!(kind("http://[::1]/cb"), "native");
        assert_eq!(kind("not a url"), "web");
    }

    #[test]
    fn issuer_tags() {
        let tag = issuer_tag("https://a.example");
        assert!(is_issuer_tag(&tag), "{tag}");
        assert_ne!(tag, issuer_tag("https://b.example"));
        assert!(!is_issuer_tag(&tag.to_uppercase()));
        assert!(!is_issuer_tag(&tag[1..]));
    }

    proptest! {
        /// A header comes from the network: no text makes the parser stop or
        /// loop.
        #[test]
        fn a_challenge_parser_ends(s in "\\PC{0,80}") {
            let _ = challenge(&s);
        }

        #[test]
        fn a_quoted_value_comes_back(v in "[ -~]{1,40}") {
            let quoted = v.replace('\\', "\\\\").replace('"', "\\\"");
            let got = challenge(&format!("Basic a=\"b\", Bearer x=y, scope=\"{quoted}\""));
            prop_assert_eq!(got.unwrap().scope, Some(v));
        }

        /// A resource that covers a server has the origin of the server.
        #[test]
        fn a_covering_resource_has_the_same_host(host in "[a-z]{1,8}", path in "[a-z/]{0,8}") {
            let server = url("https://srv.example/a/b");
            let r = format!("https://{host}.example/{path}");
            if resource_covers(&r, &server) {
                prop_assert_eq!(host, "srv");
            }
        }
    }
}
