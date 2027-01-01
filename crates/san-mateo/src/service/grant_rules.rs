//! The finer rules of one integration of a grant (ADR 0047): HTTP methods,
//! path patterns, named tools and a rate window.
//!
//! The kernels in [`crate::policy`] decide each rule over plain values, and
//! the Verus spec proves them. This module turns text into those values,
//! checks the rules of a request, narrows the rules of a child grant, and
//! reads and writes them as RFC 9396 `authorization_details`.

use std::borrow::Cow;
use std::collections::BTreeSet;

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

use super::{MAX_GRANT_TTL_MS, invalid};
use crate::error::Result;
use crate::policy::{
    METHOD_DELETE, METHOD_GET, METHOD_HEAD, METHOD_OPTIONS, METHOD_OTHER, METHOD_PATCH,
    METHOD_POST, METHOD_PUT, METHODS_ANY, SEG_ONE, SEG_REST, grant_detail_check,
    grant_narrow_methods, path_glob_covers, path_glob_matches, tool_check,
};
use crate::provider::Provider;
use crate::proxy::ProxyRequest;
use crate::store::{GrantIntegration, RateWindow};

/// The most entries in one rule list of an integration.
pub const MAX_RULES: usize = 32;

/// The longest path pattern, in bytes.
pub const MAX_PATH_PATTERN: usize = 512;

/// The longest tool name, in characters.
pub const MAX_TOOL_NAME: usize = 255;

/// The shortest rate window: one second.
pub const MIN_RATE_WINDOW_MS: u64 = 1_000;

/// The `type` of an RFC 9396 authorization detail for one integration of a
/// grant.
pub const GRANT_DETAIL_TYPE: &str = "san_mateo_integration";

/// The methods that a method list can name, with their bits, in bit order.
const METHODS: [(&str, u16); 7] = [
    ("GET", METHOD_GET),
    ("HEAD", METHOD_HEAD),
    ("OPTIONS", METHOD_OPTIONS),
    ("POST", METHOD_POST),
    ("PUT", METHOD_PUT),
    ("PATCH", METHOD_PATCH),
    ("DELETE", METHOD_DELETE),
];

/// The bit of `method` for [`grant_detail_check`]: the bit of a listed
/// method, [`METHOD_OTHER`] for each other method, and 0 for no method.
#[must_use]
pub fn method_bit(method: &str) -> u16 {
    if method.is_empty() {
        return 0;
    }
    METHODS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(method))
        .map_or(METHOD_OTHER, |(_, bit)| *bit)
}

/// The method mask of a method list. `None` allows each method.
#[must_use]
pub fn methods_mask(list: Option<&[String]>) -> u16 {
    list.map_or(METHODS_ANY, |names| {
        names
            .iter()
            .map(|n| method_bit(n) & !METHOD_OTHER)
            .fold(0, |mask, bit| mask | bit)
    })
}

/// The method names of a mask, in bit order. [`METHOD_OTHER`] has no name.
pub(super) fn mask_names(mask: u16) -> Vec<String> {
    METHODS
        .iter()
        .filter(|(_, bit)| mask & bit == *bit)
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

/// The name of a segment that has path parameters (`name;a=1`), percent-decoded.
/// `None` for a segment with no `;`.
///
/// A servlet server such as Apache Tomcat cuts the parameters first, and
/// only then resolves the dot segments and joins the slashes. So it serves
/// `/a/..;/b` as `/b`, and `/a/;/b` as `/a/b`.
fn name_before_params(segment: &str) -> Option<Cow<'_, [u8]>> {
    let (name, _) = segment.split_once(';')?;
    Some(percent_decode_str(name).into())
}

/// Returns `true` when a path parameter hides a dot segment: `..;`, `.;a=1`
/// or `%2e%2e;`. See [`name_before_params`].
fn hides_dot_segment(segment: &str) -> bool {
    name_before_params(segment).is_some_and(|name| matches!(&*name, b"." | b".."))
}

/// Returns `true` when a segment has a form that a URL parser or the
/// provider can change into another path: a dot segment, a percent-encoded
/// dot, slash or backslash, a backslash, a `#`, a control character, or a
/// dot segment or an empty segment with path parameters.
fn segment_unsafe(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    segment == "."
        || segment == ".."
        || hides_dot_segment(segment)
        || name_before_params(segment).is_some_and(|name| name.is_empty())
        || ["%2e", "%2f", "%5c"].iter().any(|e| lower.contains(e))
        || segment
            .chars()
            .any(|c| c == '\\' || c == '#' || c.is_control())
}

/// The segments of the path of a call, or `None` when the path is not in
/// its plain form.
///
/// The proxy joins the path to the base URL after it cuts the leading
/// slashes, so the segments here start after them. A dot segment, an
/// encoded dot or slash, a backslash, a `#`, a control character, an empty
/// segment before the last one, or a dot segment or an empty segment with
/// path parameters (`..;`, `;a=1`) is not plain: a URL parser or the
/// provider can turn it into a path that no pattern allowed. A grant with a
/// path list refuses such a call.
#[must_use]
pub fn call_segments(path: &str) -> Option<Vec<&str>> {
    let rest = path.trim_start_matches('/');
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let segments: Vec<&str> = rest.split('/').collect();
    let last = segments.len() - 1;
    for (i, s) in segments.iter().enumerate() {
        if (s.is_empty() && i != last) || segment_unsafe(s) {
            return None;
        }
    }
    Some(segments)
}

/// The path of a proxy call in the form that the proxy sends: with no query
/// string, and with one leading slash. The proxy cuts the leading slashes
/// when it joins the path to the base URL, so `//admin` and `admin` both go
/// upstream as `/admin`.
///
/// A full URL stays as it is: [`path_sent_unchanged`] refuses it.
pub(super) fn call_path(endpoint: &str) -> Cow<'_, str> {
    let path = endpoint.split_once('?').map_or(endpoint, |(p, _)| p);
    let rest = path.trim_start_matches('/');
    if path.len() == rest.len() + 1 || is_full_url(path) {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(format!("/{rest}"))
    }
}

/// The proxy cuts the base URL from an endpoint that starts with it, so the
/// text of a full URL is not the path that goes upstream.
fn is_full_url(path: &str) -> bool {
    !path.starts_with('/') && path.contains("://")
}

/// Returns `true` when the URL parser sends `path` as the same path, and no
/// path parameter hides a dot segment in it.
///
/// The parser removes dot segments (also `%2e`) and tabs, reads `\` as `/`,
/// and ends the path at a `#`. After such a change, the call policy hook,
/// the call log and the person who approves the call see one path, and the
/// provider serves another. The parser itself is the oracle here, so the
/// check has no list of forms that can miss one. The check compares the
/// percent-decoded paths, because the parser also encodes characters such
/// as a space. That does not change the resource.
///
/// The parser keeps `/a/..;/b`, but a servlet server serves it as `/b`. So
/// a dot segment with path parameters gives `false` too.
#[must_use]
pub fn path_sent_unchanged(path: &str) -> bool {
    if is_full_url(path) {
        return false;
    }
    let path = call_path(path);
    if path.split('/').any(hides_dot_segment) {
        return false;
    }
    url::Url::parse(&format!("https://upstream.invalid{path}"))
        .is_ok_and(|url| percent_decode_str(url.path()).eq(percent_decode_str(&path)))
}

/// The names of the headers and the query parameters that ask a provider to
/// run another method, in the form of [`override_name`]:
/// `X-HTTP-Method-Override` (Google APIs), `X-HTTP-Method` (`OData`),
/// `X-Method-Override`, `_method` (`WordPress`) and `_HttpMethod`
/// (Salesforce).
const METHOD_OVERRIDES: [&str; 5] = [
    "x_http_method_override",
    "x_http_method",
    "x_method_override",
    "_method",
    "_httpmethod",
];

/// The form in which a server can read a header or parameter name: PHP and
/// CGI drop the case of a header, read each other character as `_`, cut the
/// leading spaces of a parameter, and read `name[]` as `name`.
fn override_name(name: &str) -> String {
    name.split(['[', '\0'])
        .next()
        .unwrap_or_default()
        .trim_start()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Returns `true` when a header or a query parameter of `request` asks the
/// provider to run a method other than the method of the request.
///
/// The rules of the grant, the call policy hook, the call log and the
/// person who approves the call see the method of the request only. The URL
/// parser reads the query here, because it removes tabs and line ends from
/// the endpoint before the provider gets it. The check does not read the
/// body.
///
/// A `provider` with AWS signatures also gets the check of
/// [`runs_aws_write`].
pub(super) fn overrides_method(request: &ProxyRequest, provider: Option<&Provider>) -> bool {
    let differs = |name: &str, value: &str| {
        METHOD_OVERRIDES.contains(&override_name(name).as_str())
            && !value.trim().eq_ignore_ascii_case(&request.method)
    };
    let query = query_pairs(request);
    request
        .headers
        .iter()
        .chain(&query)
        .any(|(name, value)| differs(name, value))
        || (provider.is_some_and(|p| crate::aws::signing(p).is_some())
            && runs_aws_write(&request.method, &query))
}

/// The query parameters of `request`: those of its list and those of its
/// endpoint, as the provider reads them.
fn query_pairs(request: &ProxyRequest) -> Vec<(String, String)> {
    let query = request.endpoint.split_once('?').map(|(_, query)| query);
    // A query that does not parse never goes upstream.
    let url = query.and_then(|q| url::Url::parse(&format!("https://upstream.invalid/?{q}")).ok());
    let mut pairs = request.params.clone();
    pairs.extend(url.iter().flat_map(|u| u.query_pairs().into_owned()));
    pairs
}

/// Returns `true` when a read method runs an AWS action that is not a read.
///
/// The Query API of AWS (IAM, STS, SQS, SNS, EC2) names the action in the
/// `Action` parameter and takes a `GET` for each action, so
/// `GET /?Action=DeleteUser` deletes a user.
fn runs_aws_write(method: &str, query: &[(String, String)]) -> bool {
    !super::method_needs_write(method)
        && query.iter().any(|(name, value)| {
            override_name(name) == "action" && !crate::aws::is_read_action(value)
        })
}

/// The headers that name another object to read, in the form of
/// [`override_name`]: the copy source of S3, Google Cloud Storage and Azure
/// Blob Storage, and the rename source of Azure Data Lake.
const COPY_SOURCES: [&str; 4] = [
    "x_amz_copy_source",
    "x_goog_copy_source",
    "x_ms_copy_source",
    "x_ms_rename_source",
];

/// Returns `true` when `request` reads another object than its path names.
/// The path list of a grant does not see that object, so a grant with a
/// path list refuses the call.
pub(super) fn reads_other_path(request: &ProxyRequest) -> bool {
    request
        .headers
        .iter()
        .any(|(name, _)| COPY_SOURCES.contains(&override_name(name).as_str()))
}

/// Gives each literal segment text one id, from 2 up. The wildcards are
/// [`SEG_ONE`] and [`SEG_REST`].
#[derive(Default)]
struct Literals<'a> {
    seen: Vec<&'a str>,
}

impl<'a> Literals<'a> {
    fn id(&mut self, text: &'a str) -> u128 {
        let at = self
            .seen
            .iter()
            .position(|s| *s == text)
            .unwrap_or_else(|| {
                self.seen.push(text);
                self.seen.len() - 1
            });
        u128::try_from(at).unwrap_or(u128::MAX - 2) + 2
    }

    fn pattern(&mut self, pattern: &'a str) -> Vec<u128> {
        let rest = pattern.trim_start_matches('/');
        if rest.is_empty() {
            return Vec::new();
        }
        rest.split('/')
            .map(|s| match s {
                "*" => SEG_ONE,
                "**" => SEG_REST,
                literal => self.id(literal),
            })
            .collect()
    }
}

/// Returns `true` when a pattern of `paths` matches `path`. `None` allows
/// each path. A path that is not plain matches no pattern.
#[must_use]
pub fn path_allowed(paths: Option<&[String]>, path: &str) -> bool {
    let Some(patterns) = paths else {
        return true;
    };
    let Some(segments) = call_segments(path) else {
        return false;
    };
    let mut ids = Literals::default();
    let path_ids: Vec<u128> = segments.iter().map(|s| ids.id(s)).collect();
    patterns
        .iter()
        .any(|p| path_glob_matches(&ids.pattern(p), &path_ids))
}

/// Returns `true` when a pattern of `parent` covers `child`.
fn path_covered(parent: &[String], child: &str) -> bool {
    let mut ids = Literals::default();
    let child_ids = ids.pattern(child);
    parent
        .iter()
        .any(|p| path_glob_covers(&ids.pattern(p), &child_ids))
}

/// One call that a grant checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantCall<'a> {
    /// A proxy call. A `None` path is not checked: a preflight that names
    /// no path asks about the method only.
    Proxy {
        /// The HTTP method.
        method: &'a str,
        /// The path, without the query string. Only
        /// [`crate::SanMateo::grant_preflight_call`] also takes a path with
        /// one: it cuts the query, and refuses one that asks for another
        /// method.
        path: Option<&'a str>,
    },
    /// A tool (action) call. It counts as a call that can change
    /// something.
    Tool {
        /// The name of the tool.
        name: &'a str,
    },
}

impl GrantCall<'_> {
    /// Whether the call can change something.
    #[must_use]
    pub fn needs_write(&self) -> bool {
        match self {
            Self::Proxy { method, .. } => super::method_needs_write(method),
            Self::Tool { .. } => true,
        }
    }
}

/// The verdict of the finer rules of `entry` for `call`: [`GRANT_ALLOW`],
/// or `GRANT_METHOD`, `GRANT_PATH` or `GRANT_TOOL`. A path that the URL
/// parser changes gives `GRANT_PATH` also with no path list
/// ([`path_sent_unchanged`]).
#[must_use]
pub fn rules_verdict(entry: &GrantIntegration, call: &GrantCall<'_>) -> u8 {
    match call {
        GrantCall::Proxy { method, path } => grant_detail_check(
            methods_mask(entry.methods.as_deref()),
            method_bit(method),
            path.is_none_or(|p| path_sent_unchanged(p) && path_allowed(entry.paths.as_deref(), p)),
        ),
        GrantCall::Tool { name } => tool_check(
            entry
                .tools
                .as_ref()
                .is_some_and(|t| t.iter().any(|n| n == name)),
        ),
    }
}

/// Checks a path pattern.
fn check_pattern(pattern: &str) -> Result<()> {
    let bad = |why: &str| invalid(format!("path pattern {pattern:?} {why}"));
    if !pattern.starts_with('/') {
        return Err(bad("must start with /"));
    }
    if pattern.len() > MAX_PATH_PATTERN {
        return Err(bad("is too long"));
    }
    let rest = pattern.trim_start_matches('/');
    if rest.is_empty() {
        return Ok(());
    }
    let segments: Vec<&str> = rest.split('/').collect();
    let last = segments.len() - 1;
    for (i, s) in segments.iter().enumerate() {
        match *s {
            "*" => {}
            "**" if i == last => {}
            "**" => return Err(bad("has ** before its last segment")),
            "" if i != last => return Err(bad("has an empty segment")),
            s if s.contains('*') => return Err(bad("has * inside a segment")),
            s if segment_unsafe(s) => {
                return Err(bad(
                    "has a dot segment, an encoded dot, slash or backslash, a \\, a #, a control character or a path parameter with no name before it",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_list_len(name: &str, len: usize) -> Result<()> {
    if len > MAX_RULES {
        return Err(invalid(format!("{name} has more than {MAX_RULES} entries")));
    }
    Ok(())
}

/// Checks the finer rules of one integration of a request and returns them
/// in their stored form: method names in upper case and in bit order, no
/// entry twice.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for an unknown method, a method that writes in
/// a read grant, a bad path pattern, a bad tool name, a bad rate window or
/// a list that is too long.
pub fn checked_rules(mut i: GrantIntegration) -> Result<GrantIntegration> {
    if let Some(methods) = &i.methods {
        check_list_len("methods", methods.len())?;
        for m in methods {
            if !METHODS.iter().any(|(name, _)| name.eq_ignore_ascii_case(m)) {
                return Err(invalid(format!(
                    "method {m:?} is not one of GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE"
                )));
            }
            if !i.write && super::method_needs_write(m) {
                return Err(invalid(format!(
                    "integration {} allows reads only, so it cannot allow {m}",
                    i.key
                )));
            }
        }
        i.methods = Some(mask_names(methods_mask(Some(methods))));
    }
    if let Some(paths) = &mut i.paths {
        check_list_len("paths", paths.len())?;
        for p in paths.iter() {
            check_pattern(p)?;
        }
        dedup_keep_order(paths);
    }
    if let Some(tools) = &mut i.tools {
        check_list_len("tools", tools.len())?;
        for t in tools.iter() {
            if t.is_empty() || t.chars().count() > MAX_TOOL_NAME || t.chars().any(char::is_control)
            {
                return Err(invalid(format!(
                    "tool {t:?} must be 1 to {MAX_TOOL_NAME} characters with no control character"
                )));
            }
        }
        dedup_keep_order(tools);
    }
    if let Some(rate) = i.rate {
        if rate.calls == 0 {
            return Err(invalid("rate.calls must be 1 or more"));
        }
        if rate.window_ms < MIN_RATE_WINDOW_MS || rate.window_ms > MAX_GRANT_TTL_MS {
            return Err(invalid(format!(
                "rate.window_ms must be {MIN_RATE_WINDOW_MS} to {MAX_GRANT_TTL_MS}"
            )));
        }
    }
    Ok(i)
}

fn dedup_keep_order(list: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    list.retain(|s| seen.insert(s.clone()));
}

/// The rules of a child integration, narrowed from `parent` by `asked`.
///
/// An omitted rule of the request keeps the rule of the parent. Write
/// access needs both. Methods: those that both allow, and only the read
/// methods when the child has no write access, because [`checked_rules`]
/// refuses a read grant that names another one. Paths: each asked
/// pattern that a pattern of the parent covers. Tools: those that both
/// name, and none when the parent names none. Rate: the fewer calls in the
/// longer window. The proxy checks each grant of the chain at each call,
/// so the rules of the parent bind the child whatever the child stores.
#[must_use]
pub fn narrow_rules(parent: &GrantIntegration, asked: &GrantIntegration) -> GrantIntegration {
    let write = parent.write && asked.write;
    let methods = match (&parent.methods, &asked.methods) {
        (None, None) => None,
        (p, a) => Some(mask_names(grant_narrow_methods(
            methods_mask(p.as_deref()),
            methods_mask(a.as_deref()),
            write,
        ))),
    };
    let paths = match (&parent.paths, &asked.paths) {
        (p, None) => p.clone(),
        (None, Some(a)) => Some(a.clone()),
        (Some(p), Some(a)) => Some(a.iter().filter(|c| path_covered(p, c)).cloned().collect()),
    };
    let tools = match (&parent.tools, &asked.tools) {
        (None, _) => None,
        (Some(p), None) => Some(p.clone()),
        (Some(p), Some(a)) => Some(a.iter().filter(|t| p.contains(t)).cloned().collect()),
    };
    let rate = match (parent.rate, asked.rate) {
        (p, None) => p,
        (None, Some(a)) => Some(a),
        (Some(p), Some(a)) => Some(RateWindow {
            calls: p.calls.min(a.calls),
            window_ms: p.window_ms.max(a.window_ms),
        }),
    };
    GrantIntegration {
        key: asked.key.clone(),
        write,
        methods,
        paths,
        tools,
        rate,
    }
}

/// One RFC 9396 authorization detail: one integration of a grant and its
/// rules.
///
/// `identifier` is the integration key. `privileges` holds `read`, and
/// `write` for write access. `actions` holds the HTTP methods. `paths`,
/// `tools` and `rate` are the finer rules of [`GrantIntegration`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationDetail {
    /// Always [`GRANT_DETAIL_TYPE`].
    #[serde(rename = "type")]
    pub kind: String,
    /// The integration key.
    pub identifier: String,
    /// `read`, and `write` for write access. Omitted: `read`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileges: Option<Vec<String>>,
    /// The HTTP methods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
    /// The path patterns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    /// The tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<String>>,
    /// The rate window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<RateWindow>,
}

/// The integrations of a list of RFC 9396 authorization details.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for another `type` or an unknown privilege.
pub fn from_authorization_details(list: &[AuthorizationDetail]) -> Result<Vec<GrantIntegration>> {
    list.iter()
        .map(|d| {
            if d.kind != GRANT_DETAIL_TYPE {
                return Err(invalid(format!(
                    "authorization_details type {:?} is not {GRANT_DETAIL_TYPE}",
                    d.kind
                )));
            }
            let mut write = false;
            for p in d.privileges.iter().flatten() {
                match p.as_str() {
                    "read" => {}
                    "write" => write = true,
                    other => {
                        return Err(invalid(format!("privilege {other:?} is not read or write")));
                    }
                }
            }
            Ok(GrantIntegration {
                key: d.identifier.clone(),
                write,
                methods: d.actions.clone(),
                paths: d.paths.clone(),
                tools: d.tools.clone(),
                rate: d.rate,
            })
        })
        .collect()
}

/// The RFC 9396 authorization details of the integrations of a grant.
#[must_use]
pub fn to_authorization_details(list: &[GrantIntegration]) -> Vec<AuthorizationDetail> {
    list.iter()
        .map(|i| AuthorizationDetail {
            kind: GRANT_DETAIL_TYPE.to_owned(),
            identifier: i.key.clone(),
            privileges: Some(if i.write {
                vec!["read".to_owned(), "write".to_owned()]
            } else {
                vec!["read".to_owned()]
            }),
            actions: i.methods.clone(),
            paths: i.paths.clone(),
            tools: i.tools.clone(),
            rate: i.rate,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{GRANT_ALLOW, GRANT_METHOD, GRANT_PATH, GRANT_TOOL};

    #[allow(
        clippy::unnecessary_wraps,
        reason = "each rule list is an `Option` field"
    )]
    fn s(list: &[&str]) -> Option<Vec<String>> {
        Some(list.iter().map(|x| (*x).to_owned()).collect())
    }

    fn proxy<'a>(method: &'a str, path: &'a str) -> GrantCall<'a> {
        GrantCall::Proxy {
            method,
            path: Some(path),
        }
    }

    #[test]
    fn method_bits_name_seven_methods_and_others() {
        assert_eq!(method_bit("get"), METHOD_GET);
        assert_eq!(method_bit("DELETE"), METHOD_DELETE);
        assert_eq!(method_bit("PROPFIND"), METHOD_OTHER);
        assert_eq!(method_bit(""), 0);
        assert_eq!(methods_mask(None), METHODS_ANY);
        assert_eq!(
            methods_mask(s(&["GET", "post"]).as_deref()),
            METHOD_GET | METHOD_POST
        );
    }

    #[test]
    fn a_method_list_refuses_other_methods() {
        let i = GrantIntegration {
            methods: s(&["GET", "POST"]),
            ..GrantIntegration::new("github", true)
        };
        assert_eq!(rules_verdict(&i, &proxy("POST", "/x")), GRANT_ALLOW);
        assert_eq!(rules_verdict(&i, &proxy("DELETE", "/x")), GRANT_METHOD);
        assert_eq!(rules_verdict(&i, &proxy("PROPFIND", "/x")), GRANT_METHOD);
        let open = GrantIntegration::new("github", true);
        assert_eq!(rules_verdict(&open, &proxy("PROPFIND", "/x")), GRANT_ALLOW);
    }

    #[test]
    fn path_patterns_match_by_segment() {
        let p = s(&["/repos/acme/*/issues/**", "/user"]);
        let ok = |path: &str| path_allowed(p.as_deref(), path);
        assert!(ok("/repos/acme/web/issues"));
        assert!(ok("/repos/acme/web/issues/12/comments"));
        assert!(ok("repos/acme/web/issues/12"));
        assert!(ok("/user"));
        assert!(!ok("/user/repos"));
        assert!(!ok("/repos/acme/web"));
        assert!(!ok("/repos/other/web/issues"));
        assert!(!ok("/repos/acme/web/pulls"));
        assert!(path_allowed(None, "/anything/at/all"));
    }

    #[test]
    fn a_path_that_a_parser_can_change_matches_nothing() {
        let p = s(&["/repos/acme/**"]);
        for bad in [
            "/repos/acme/../../admin",
            "/repos/acme/./x",
            "/repos/acme/%2e%2e/x",
            "/repos/acme/%2E./x",
            "/repos/acme/a%2Fb",
            "/repos/acme/a%5cb",
            "/repos/acme/a\\..\\b",
            "/repos/acme/x#/../../b",
            "/repos/acme//x",
            "/repos/acme/a\tb",
            "/repos/acme/..;/x",
            "/repos/acme/.;a=1/x",
            "/repos/acme/;/x",
            "/repos/acme/;a=1",
        ] {
            assert!(!path_allowed(p.as_deref(), bad), "{bad}");
        }
        assert!(path_allowed(p.as_deref(), "/repos/acme/x/"));
        assert!(path_allowed(p.as_deref(), "/repos/acme/x;a=..;b=1/y"));
        assert!(path_allowed(p.as_deref(), "/repos/acme"));
    }

    #[test]
    fn a_path_that_the_parser_changes_is_refused_with_no_path_list() {
        let open = GrantIntegration::new("github", true);
        for bad in [
            "/a/../b",
            "/a/./b",
            "/a/..",
            "/a/%2E%2e/b",
            "/a/.%2e/b",
            "/a\\b",
            "/a#b",
            "/a/.\t./b",
            "/a/.. ",
            "/a ",
            "/a/..;/b",
            "/a/.;v=1/b",
            "/a/%2e%2E;",
            "https://api.example.com/a",
        ] {
            assert_eq!(
                rules_verdict(&open, &proxy("GET", bad)),
                GRANT_PATH,
                "{bad}"
            );
        }
        for good in [
            "",
            "/",
            "/a/",
            "a/b",
            "//a",
            "/a//b",
            "/a%2Fb",
            "/a%2ejson",
            "/...",
            "/a b/c",
            "/caf\u{e9}",
            "/a;v=1",
            "/a..;v=1/b",
            "/a;v=../b",
            "/a/..%3b/b",
            "/a:b",
            "/%zz",
            "/%00",
            "/x/https://e.com",
        ] {
            assert_eq!(
                rules_verdict(&open, &proxy("GET", good)),
                GRANT_ALLOW,
                "{good}"
            );
        }
    }

    #[test]
    fn an_override_of_the_method_is_seen_in_each_form() {
        let post = |endpoint: &str| ProxyRequest::new("POST", endpoint);
        for bad in [
            post("/a?_method=DELETE"),
            post("/a?_method"),
            post("/a?_method[]=DELETE"),
            post("/a?+.method=DELETE"),
            post("/a?x=1&_me\tthod=DELETE"),
            post("/a?x?&_HTTPMETHOD=PATCH"),
            post("/a").query("_method", "DELETE"),
            post("/a").header("X-Http-Method", "MERGE"),
            post("/a")
                .header("x-method-override", "POST")
                .header("x-method-override", "DELETE"),
        ] {
            assert!(overrides_method(&bad, None), "{bad:?}");
        }
        for good in [
            post("/a"),
            post("/a?method=DELETE&q=_method"),
            post("/a?_method=post").header("x-http-method-override", " Post "),
            post("/_method=DELETE"),
            post("/a").header("x-method", "DELETE"),
        ] {
            assert!(!overrides_method(&good, None), "{good:?}");
        }
    }

    #[test]
    fn a_call_path_has_no_query_and_one_leading_slash() {
        for (endpoint, path) in [
            ("/a?b=/../c", "/a"),
            ("//a", "/a"),
            ("a/b", "/a/b"),
            ("", "/"),
            ("https://e.com/a?b", "https://e.com/a"),
        ] {
            assert_eq!(call_path(endpoint), path, "{endpoint}");
        }
    }

    proptest::proptest! {
        /// An allowed path goes upstream below the base URL, and as the
        /// path that the hook and the log get.
        #[test]
        fn an_unchanged_path_stays_below_the_base(
            path in r"(/|\\|\.|%2e|%2E|%2f|\t| |#|a|:|é){0,12}",
        ) {
            if path_sent_unchanged(&path) {
                let sent = crate::proxy::join_url("https://e.com/v1", &path).unwrap();
                let sent = url::Url::parse(&sent).unwrap();
                let want = format!("/v1{}", call_path(&path));
                proptest::prop_assert!(
                    percent_decode_str(sent.path()).eq(percent_decode_str(&want)),
                    "{path:?} went out as {sent}"
                );
            }
        }
    }

    #[test]
    fn tools_need_a_listed_name() {
        let i = GrantIntegration {
            tools: s(&["create-issue"]),
            ..GrantIntegration::new("github", true)
        };
        let tool = |name| GrantCall::Tool { name };
        assert_eq!(rules_verdict(&i, &tool("create-issue")), GRANT_ALLOW);
        assert_eq!(rules_verdict(&i, &tool("delete-repo")), GRANT_TOOL);
        let none = GrantIntegration::new("github", true);
        assert_eq!(rules_verdict(&none, &tool("create-issue")), GRANT_TOOL);
        assert!(tool("x").needs_write());
    }

    #[test]
    fn a_preflight_with_no_path_checks_the_method_only() {
        let i = GrantIntegration {
            paths: s(&["/user"]),
            ..GrantIntegration::new("github", false)
        };
        let call = GrantCall::Proxy {
            method: "GET",
            path: None,
        };
        assert_eq!(rules_verdict(&i, &call), GRANT_ALLOW);
        assert_eq!(rules_verdict(&i, &proxy("GET", "/repos")), GRANT_PATH);
    }

    #[test]
    fn checked_rules_normalize_and_refuse_bad_input() {
        let i = checked_rules(GrantIntegration {
            methods: s(&["post", "get", "GET"]),
            paths: s(&["/a/*", "/a/*"]),
            tools: s(&["t", "t"]),
            rate: Some(RateWindow {
                calls: 10,
                window_ms: 60_000,
            }),
            ..GrantIntegration::new("k", true)
        })
        .unwrap();
        assert_eq!(i.methods, s(&["GET", "POST"]));
        assert_eq!(i.paths, s(&["/a/*"]));
        assert_eq!(i.tools, s(&["t"]));
        let bad = |i: GrantIntegration| checked_rules(i).is_err();
        assert!(bad(GrantIntegration {
            methods: s(&["PROPFIND"]),
            ..GrantIntegration::new("k", true)
        }));
        assert!(bad(GrantIntegration {
            methods: s(&["POST"]),
            ..GrantIntegration::new("k", false)
        }));
        for p in ["a", "/a/**/b", "/a/b*", "/a//b", "/a/../b", "/a/%2e"] {
            assert!(
                bad(GrantIntegration {
                    paths: s(&[p]),
                    ..GrantIntegration::new("k", true)
                }),
                "{p}"
            );
        }
        assert!(bad(GrantIntegration {
            tools: s(&[""]),
            ..GrantIntegration::new("k", true)
        }));
        for (calls, window_ms) in [(0, 60_000), (1, 999), (1, MAX_GRANT_TTL_MS + 1)] {
            assert!(bad(GrantIntegration {
                rate: Some(RateWindow { calls, window_ms }),
                ..GrantIntegration::new("k", true)
            }));
        }
        let long: Vec<String> = (0..=MAX_RULES).map(|n| format!("/p{n}")).collect();
        assert!(bad(GrantIntegration {
            paths: Some(long),
            ..GrantIntegration::new("k", true)
        }));
    }

    #[test]
    fn narrowing_takes_the_smaller_rules() {
        let parent = GrantIntegration {
            methods: s(&["GET", "POST"]),
            paths: s(&["/repos/acme/**"]),
            tools: s(&["a", "b"]),
            rate: Some(RateWindow {
                calls: 10,
                window_ms: 60_000,
            }),
            ..GrantIntegration::new("k", true)
        };
        let asked = GrantIntegration {
            methods: s(&["POST", "DELETE"]),
            paths: s(&["/repos/acme/web/**", "/repos/other/**", "/repos/*/x"]),
            tools: s(&["b", "c"]),
            rate: Some(RateWindow {
                calls: 20,
                window_ms: 1_000,
            }),
            ..GrantIntegration::new("k", true)
        };
        let child = narrow_rules(&parent, &asked);
        assert_eq!(child.methods, s(&["POST"]));
        assert_eq!(child.paths, s(&["/repos/acme/web/**"]));
        assert_eq!(child.tools, s(&["b"]));
        assert_eq!(
            child.rate,
            Some(RateWindow {
                calls: 10,
                window_ms: 60_000
            })
        );
        // An omitted rule keeps the rule of the parent.
        let kept = narrow_rules(&parent, &GrantIntegration::new("k", false));
        // A read child keeps only the read methods of that rule.
        assert_eq!(kept.methods, s(&["GET"]));
        assert_eq!(kept.paths, parent.paths);
        assert_eq!(kept.tools, parent.tools);
        assert_eq!(kept.rate, parent.rate);
        assert!(!kept.write);
        // A parent with no tool list names no tool, whatever the child asks.
        let open = GrantIntegration::new("k", true);
        assert_eq!(narrow_rules(&open, &asked).tools, None);
        assert_eq!(narrow_rules(&open, &asked).paths, asked.paths);
        assert_eq!(narrow_rules(&open, &open), open);
        // A read parent gives a write request its read methods only.
        let read = GrantIntegration::new("k", false);
        assert_eq!(narrow_rules(&read, &asked).methods, s(&[]));
        assert_eq!(narrow_rules(&read, &parent).methods, s(&["GET"]));
        assert_eq!(narrow_rules(&open, &read).methods, None);
    }

    #[test]
    fn authorization_details_round_trip() {
        let list = vec![
            GrantIntegration {
                methods: s(&["GET"]),
                paths: s(&["/user"]),
                tools: s(&["t"]),
                rate: Some(RateWindow {
                    calls: 5,
                    window_ms: 1_000,
                }),
                ..GrantIntegration::new("github", true)
            },
            GrantIntegration::new("linear", false),
        ];
        let details = to_authorization_details(&list);
        assert_eq!(details[0].kind, GRANT_DETAIL_TYPE);
        assert_eq!(details[1].privileges, s(&["read"]));
        assert_eq!(from_authorization_details(&details).unwrap(), list);
        let mut wrong = details.clone();
        wrong[0].kind = "payment_initiation".to_owned();
        assert!(from_authorization_details(&wrong).is_err());
        let mut odd = details;
        odd[0].privileges = s(&["admin"]);
        assert!(from_authorization_details(&odd).is_err());
    }
}
