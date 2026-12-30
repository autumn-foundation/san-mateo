//! `${...}` templates from the provider catalog.
//!
//! - `${a.b}` reads a dotted path from the variables.
//! - `${base64(...)}`, `${sha256Hex(...)}` and `${sha256Base64(...)}` apply a
//!   function to a nested template.
//! - `A || B` uses `A` when all its values exist. Else it uses `B`.
//! - A missing or empty value is an error.
//!
//! [`render_url`] knows the position of each value in a URL:
//!
//! - A value at the start of the template is a full URL. It goes in as it is.
//! - A value in the host part must be a host name part (`[A-Za-z0-9._-]`).
//! - A value in the path or query is percent-encoded.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

use crate::error::{Error, Result};

/// Characters that `encodeURIComponent` keeps: letters, digits and `-_.!~*'()`.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// Percent-encodes like `encodeURIComponent`.
#[must_use]
pub fn encode_component(s: &str) -> String {
    utf8_percent_encode(s, COMPONENT).to_string()
}

/// One part of a parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Text(String),
    Path(String),
    Call(String, Vec<Self>),
}

/// A render failure inside one alternative.
enum Fail {
    Missing(String),
    Bad(String),
}

/// Renders a template with `vars`. See the module docs.
///
/// # Errors
///
/// [`Error::Template`] when the syntax is wrong, a function is unknown, or a
/// value is missing in all alternatives.
pub fn render(template: &str, vars: &Value) -> Result<String> {
    render_with(template, vars, false)
}

/// Renders a URL template with `vars`. See the module docs.
///
/// # Errors
///
/// [`Error::Template`] for the errors of [`render`], and for a value that is
/// not a valid host name part in the host position.
pub fn render_url(template: &str, vars: &Value) -> Result<String> {
    render_with(template, vars, true)
}

/// Returns `true` when the value at `path` can change the site (the last two
/// host labels) of the URL that `template` makes.
///
/// The check renders the template two times with two probe values at
/// `path`. A value at the start of a URL, or a value that is all of the
/// host, changes the site. A value before a fixed domain, as in
/// `https://${sub}.example.com`, does not.
///
/// The probe goes where [`lookup`] finds the value, so a key with dots
/// (`tenant.host`) gets the probe and not an object `tenant`. In an object,
/// each value gets the probe, so the template uses the same `||` part as
/// with the real value.
///
/// A template that does not read `path` gives `false`, also when it does
/// not render: for example a base URL that comes from the token reply.
#[must_use]
pub fn value_sets_host(template: &str, vars: &Value, path: &str) -> bool {
    if paths(template).is_ok_and(|read| !read.iter().any(|p| overlaps(p, path))) {
        return false;
    }
    let site = |probe: &str| -> Option<String> {
        let mut v = vars.clone();
        match lookup_mut(&mut v, path) {
            Some(value) => fill(value, probe),
            None => set_path(&mut v, path, Value::String(probe.to_owned())),
        }
        let url = url::Url::parse(&render_url(template, &v).ok()?).ok()?;
        let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = host.rsplitn(3, '.').take(2).collect();
        Some(labels.join("."))
    };
    let (a, b) = (site("smprobea"), site("smprobeb"));
    // A probe that makes no URL can be a full URL in the real value.
    a.is_none() || b.is_none() || a != b
}

/// Returns `true` when one of two dotted paths is the other path, or holds
/// it.
fn overlaps(a: &str, b: &str) -> bool {
    let holds = |outer: &str, inner: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    holds(a, b) || holds(b, a)
}

/// Replaces `value` with `probe`. An object keeps its keys, and each value
/// in it gets the probe.
fn fill(value: &mut Value, probe: &str) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            map.values_mut().for_each(|v| fill(v, probe));
        }
        _ => *value = Value::String(probe.to_owned()),
    }
}

/// Sets `value` at a dotted `path` in `vars`. It makes objects on the way.
fn set_path(vars: &mut Value, path: &str, value: Value) {
    let mut cur = vars;
    let mut parts = path.split('.').peekable();
    while let Some(part) = parts.next() {
        if !cur.is_object() {
            *cur = Value::Object(serde_json::Map::new());
        }
        let Value::Object(map) = cur else { return };
        if parts.peek().is_none() {
            map.insert(part.to_owned(), value);
            return;
        }
        cur = map
            .entry(part.to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
}

fn render_with(template: &str, vars: &Value, url: bool) -> Result<String> {
    render_or_missing(template, vars, url)?.map_err(|p| missing_value(&p))
}

fn missing_value(path: &str) -> Error {
    Error::Template(format!("missing value: {path}"))
}

/// Renders a template. The inner error is a path with no value, when each
/// alternative has one.
fn render_or_missing(
    template: &str,
    vars: &Value,
    url: bool,
) -> Result<std::result::Result<String, String>> {
    let mut missing = String::new();
    for nodes in &alternatives(template)? {
        match eval(nodes, vars, url) {
            Ok(s) => return Ok(Ok(s)),
            Err(Fail::Missing(p)) => missing = p,
            Err(Fail::Bad(m)) => return Err(Error::Template(m)),
        }
    }
    Ok(Err(missing))
}

/// Does [`render`], but gives `None` when values are missing and
/// `optional` accepts the path of each missing value.
///
/// # Errors
///
/// The errors of [`render`].
pub(crate) fn render_optional(
    template: &str,
    vars: &Value,
    optional: impl Fn(&str) -> bool,
) -> Result<Option<String>> {
    match render_or_missing(template, vars, false)? {
        Ok(s) => Ok(Some(s)),
        Err(first) => {
            if missing_paths(template, vars)?.iter().all(|p| optional(p)) {
                Ok(None)
            } else {
                Err(missing_value(&first))
            }
        }
    }
}

/// Returns the paths that the template reads and that are not in `vars`,
/// are `null` or are empty.
///
/// # Errors
///
/// [`Error::Template`] when the syntax is wrong.
pub(crate) fn missing_paths(template: &str, vars: &Value) -> Result<Vec<String>> {
    let mut paths = paths(template)?;
    paths.retain(|p| match lookup(vars, p) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(_) => false,
    });
    Ok(paths)
}

/// Returns `true` when the template has a `${` placeholder.
#[must_use]
pub fn has_placeholders(template: &str) -> bool {
    template.contains("${")
}

/// Returns the dotted paths that the template reads, in order.
///
/// # Errors
///
/// [`Error::Template`] when the syntax is wrong.
pub fn paths(template: &str) -> Result<Vec<String>> {
    fn walk(nodes: &[Node], out: &mut Vec<String>) {
        for n in nodes {
            match n {
                Node::Text(_) => {}
                Node::Path(p) => out.push(p.clone()),
                Node::Call(_, args) => walk(args, out),
            }
        }
    }
    let mut out = Vec::new();
    for nodes in alternatives(template)? {
        walk(&nodes, &mut out);
    }
    Ok(out)
}

/// Returns the hosts that the URLs of `template` can go to: one for each
/// `||` part. The text identifies the host. Two templates that give the same
/// text go to the same host for the same values.
///
/// The host is the text of the authority after `http://` or `https://`, with
/// no user part and no port. The text of the catalog is in lower case. A
/// placeholder keeps its case, because a path is case-sensitive. A template
/// that starts with a value, and then has a path or nothing, gives that
/// value: it is a full URL.
///
/// An HTTP client does not read each URL as its text shows. It reads `\` as
/// `/`, removes a tab, a line break or a space at the end, and accepts
/// `https:/host`. For a part where the host is not clear from the text, the
/// result is all of the part. Then no change of that part looks like the
/// same host.
pub(crate) fn url_hosts(template: &str) -> Vec<String> {
    alternatives(template).map_or_else(
        |_| vec![template.to_owned()],
        |alts| {
            alts.iter()
                .map(|nodes| clear_host(nodes).unwrap_or_else(|| text_of(nodes)))
                .collect()
        },
    )
}

/// The host of one `||` part, or `None` when the text does not show it. See
/// [`url_hosts`].
fn clear_host(nodes: &[Node]) -> Option<String> {
    let (first, rest) = nodes.split_first()?;
    let Node::Text(text) = first else {
        // The value is a full URL. A `//`, a `:` or a `@` after it can make
        // the text after it the host.
        let full_url = match rest.first() {
            None => true,
            Some(Node::Text(t)) => t.starts_with(['/', '?', '#']) && !t.starts_with("//"),
            Some(_) => false,
        };
        return full_url.then(|| text_of(std::slice::from_ref(first)));
    };
    let (scheme, start) = text.split_once("://")?;
    if !["http", "https"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(scheme))
    {
        return None;
    }
    let mut host = String::new();
    let mut literal = Some(start);
    let mut rest = rest.iter();
    loop {
        if let Some(t) = literal {
            let end = t.find(['/', '?', '#']);
            let part = &t[..end.unwrap_or(t.len())];
            if part.contains(|c: char| c == '\\' || c.is_whitespace() || c.is_control()) {
                return None;
            }
            // The last `@` ends the user part.
            let part = part.rsplit_once('@').map_or(part, |(_, h)| {
                host.clear();
                h
            });
            host.push_str(&part.to_ascii_lowercase());
            if end.is_some() {
                break;
            }
        }
        let Some(node) = rest.next() else { break };
        literal = match node {
            Node::Text(t) => Some(t),
            value => {
                host.push_str(&text_of(std::slice::from_ref(value)));
                None
            }
        };
    }
    if let Some((h, port)) = host.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        host.truncate(h.len());
    }
    // The client skips a third `/`, so the host is then in the path.
    (!host.is_empty()).then_some(host)
}

/// The template text of `nodes`.
fn text_of(nodes: &[Node]) -> String {
    nodes
        .iter()
        .map(|n| match n {
            Node::Text(t) => t.clone(),
            Node::Path(p) => format!("${{{p}}}"),
            Node::Call(name, args) => format!("${{{name}({})}}", text_of(args)),
        })
        .collect()
}

/// Reads a dotted path from a JSON value. A key with dots (for example a
/// token reply path) also matches.
#[must_use]
pub fn lookup<'a>(vars: &'a Value, path: &str) -> Option<&'a Value> {
    let obj = vars.as_object()?;
    if let Some(v) = obj.get(path) {
        return Some(v);
    }
    let (head, rest) = path.split_once('.')?;
    lookup(obj.get(head)?, rest)
}

/// Does [`lookup`], for a change of the value.
pub(crate) fn lookup_mut<'a>(vars: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    let obj = vars.as_object_mut()?;
    if obj.contains_key(path) {
        return obj.get_mut(path);
    }
    let (head, rest) = path.split_once('.')?;
    lookup_mut(obj.get_mut(head)?, rest)
}

/// Splits a template at top-level `||` and parses each part.
fn alternatives(template: &str) -> Result<Vec<Vec<Node>>> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut last = 0;
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"${") {
            depth += 1;
            i += 2;
            continue;
        }
        match bytes[i] {
            b'}' if depth > 0 => depth -= 1,
            b'|' if depth == 0 && bytes.get(i + 1) == Some(&b'|') => {
                parts.push(&template[last..i]);
                last = i + 2;
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&template[last..]);
    let trim = parts.len() > 1;
    parts
        .into_iter()
        .map(|p| parse(if trim { p.trim() } else { p }))
        .collect()
}

fn syntax(msg: &str) -> Error {
    Error::Template(format!("bad template syntax: {msg}"))
}

fn parse(s: &str) -> Result<Vec<Node>> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut rest = s;
    while let Some(at) = rest.find("${") {
        text.push_str(&rest[..at]);
        let inner_start = at + 2;
        let close = matching(rest, inner_start).ok_or_else(|| syntax("a `${` has no `}`"))?;
        if !text.is_empty() {
            out.push(Node::Text(std::mem::take(&mut text)));
        }
        out.push(parse_expr(&rest[inner_start..close])?);
        rest = &rest[close + 1..];
    }
    text.push_str(rest);
    if !text.is_empty() {
        out.push(Node::Text(text));
    }
    Ok(out)
}

/// Returns the index of the `}` that closes a `${` whose content starts at `start`.
fn matching(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1_usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"${") {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_path(s: &str) -> bool {
    s.split('.').all(|part| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }) && s
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
}

fn parse_expr(inner: &str) -> Result<Node> {
    let t = inner.trim();
    if t.is_empty() {
        return Err(syntax("an empty `${}`"));
    }
    if let Some(open) = t.find('(') {
        let name = &t[..open];
        if t.ends_with(')') && is_ident(name) {
            return Ok(Node::Call(
                name.to_owned(),
                parse(&t[open + 1..t.len() - 1])?,
            ));
        }
        return Err(syntax("a function call is not closed"));
    }
    if is_path(t) {
        Ok(Node::Path(t.to_owned()))
    } else {
        Err(syntax("a placeholder is not a dotted path"))
    }
}

fn value_text(vars: &Value, path: &str) -> std::result::Result<String, Fail> {
    match lookup(vars, path) {
        None | Some(Value::Null) => Err(Fail::Missing(path.to_owned())),
        Some(Value::String(s)) if s.is_empty() => Err(Fail::Missing(path.to_owned())),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        Some(Value::Bool(b)) => Ok(b.to_string()),
        Some(_) => Err(Fail::Bad(format!("the value of {path} is not text"))),
    }
}

fn call(name: &str, arg: &str) -> std::result::Result<String, Fail> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let engine = &base64::engine::general_purpose::STANDARD;
    match name {
        "base64" => Ok(engine.encode(arg)),
        "sha256Hex" => Ok(hex::encode(sha2::Sha256::digest(arg.as_bytes()))),
        "sha256Base64" => Ok(engine.encode(sha2::Sha256::digest(arg.as_bytes()))),
        _ => Err(Fail::Bad(format!("unknown template function: {name}"))),
    }
}

fn eval_plain(nodes: &[Node], vars: &Value) -> std::result::Result<String, Fail> {
    let mut out = String::new();
    for n in nodes {
        match n {
            Node::Text(t) => out.push_str(t),
            Node::Path(p) => out.push_str(&value_text(vars, p)?),
            Node::Call(name, args) => out.push_str(&call(name, &eval_plain(args, vars)?)?),
        }
    }
    Ok(out)
}

fn eval(nodes: &[Node], vars: &Value, url: bool) -> std::result::Result<String, Fail> {
    if !url {
        return eval_plain(nodes, vars);
    }
    let mut out = String::new();
    for n in nodes {
        let value = match n {
            Node::Text(t) => {
                out.push_str(t);
                continue;
            }
            Node::Path(p) => value_text(vars, p)?,
            Node::Call(name, args) => call(name, &eval_plain(args, vars)?)?,
        };
        if out.is_empty() {
            out.push_str(&value);
        } else if in_authority(&out) {
            if !is_host_part(&value) {
                return Err(Fail::Bad(
                    "a value in the host part of a URL is not a valid host name part".to_owned(),
                ));
            }
            out.push_str(&value);
        } else {
            out.push_str(&encode_component(&value));
        }
    }
    Ok(out)
}

/// Returns `true` when the next char of `prefix` is in the URL authority.
fn in_authority(prefix: &str) -> bool {
    prefix
        .split_once("://")
        .is_some_and(|(_, rest)| !rest.contains(['/', '?', '#']))
}

fn is_host_part(v: &str) -> bool {
    let edge_ok = |c: char| c.is_ascii_alphanumeric() || c == '_';
    !v.is_empty()
        && !v.contains("..")
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && v.chars().next().is_some_and(edge_ok)
        && v.chars().last().is_some_and(edge_ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_values_that_set_the_host() {
        let v = json!({"connectionConfig": {"d": "x", "sub": "acme"}});
        let p = "connectionConfig.d";
        assert!(value_sets_host(
            "https://${connectionConfig.d}/token",
            &v,
            p
        ));
        assert!(value_sets_host("${connectionConfig.d}/token", &v, p));
        assert!(value_sets_host(
            "https://${connectionConfig.sub}.${connectionConfig.d}/x",
            &v,
            p
        ));
        assert!(!value_sets_host(
            "https://${connectionConfig.d}.example.com/x",
            &v,
            p
        ));
        assert!(!value_sets_host(
            "https://api.example.com/${connectionConfig.d}",
            &v,
            p
        ));
        assert!(!value_sets_host("https://api.example.com/x", &v, p));
        // The template does not read the value, and its own value is not
        // known yet.
        assert!(!value_sets_host("${connectionConfig.later}", &v, p));
        assert!(!value_sets_host("${connectionConfig.dd}", &v, p));
        // A nested read is a read.
        assert!(value_sets_host("${connectionConfig.d.later}", &v, p));
        // The probe also works for a path that has no value.
        assert!(value_sets_host(
            "https://${connectionConfig.new}/x",
            &json!({}),
            "connectionConfig.new"
        ));
        let mut deep = json!({"a": 1});
        set_path(&mut deep, "a.b", json!("v"));
        assert_eq!(deep, json!({"a": {"b": "v"}}));
    }

    #[test]
    fn a_clear_host_has_no_user_part_and_no_port() {
        for (template, host) in [
            ("https://a.example.com/x?y#z", "a.example.com"),
            ("HTTPS://u:p@A.Example.com:8443", "a.example.com"),
            ("http://u@v@a.example.com?q=@b", "a.example.com"),
            ("https://[::1]:80/x", "[::1]"),
            (r"https://a.example.com/x\y", "a.example.com"),
            ("https://${c.Host}/token", "${c.Host}"),
            ("https://${c.sub}.Example.com:80/t", "${c.sub}.example.com"),
            ("https://${c.user}@a.example.com/t", "a.example.com"),
            (
                "https://a.example.com:${c.port}/t",
                "a.example.com:${c.port}",
            ),
            (
                "https://${ base64(x/y@${c.a}) }.example.com/t",
                "${base64(x/y@${c.a})}.example.com",
            ),
            ("${c.url}/services", "${c.url}"),
            ("${c.url}?a=b", "${c.url}"),
            ("${c.url}", "${c.url}"),
        ] {
            assert_eq!(url_hosts(template), [host], "{template}");
        }
        assert_eq!(
            url_hosts("https://${c.a}.example.com/t || https://b.example.com/t"),
            ["${c.a}.example.com", "b.example.com"]
        );
    }

    #[test]
    fn a_host_that_the_text_does_not_show_gives_all_of_the_text() {
        for template in [
            r"http://b.test\@a.test/token",
            r"https://${c.a}\@a.test/token",
            "http:/b.test/token?x=://a.test/",
            "https:b.test/token",
            "https:///b.test/token",
            "https://u@/b.test",
            "https://b.\ttest/token",
            " https://a.test/token",
            "https://a.test ",
            "ftp://a.test/token",
            "a.test/token",
            "${c.url}@a.test/token",
            "${c.url}://a.test/token",
            "${c.url}//a.test/token",
            "${c.url}${c.path}",
            "https://${",
            "",
        ] {
            assert_eq!(url_hosts(template), [template], "{template:?}");
        }
    }

    fn vars() -> Value {
        json!({
            "apiKey": "k-1",
            "accessToken": "at",
            "port": 8443,
            "flag": true,
            "empty": "",
            "obj": {"x": 1},
            "connectionConfig": {"subdomain": "acme", "region": "eu-west-1", "path": "a b/c", "url": "https://x.example.com/v1"},
            "credentials": {"username": "user", "password": "p@ss"}
        })
    }

    #[test]
    fn plain_values() {
        let v = vars();
        assert_eq!(render("Bearer ${apiKey}", &v).unwrap(), "Bearer k-1");
        assert_eq!(
            render(
                "${connectionConfig.subdomain}-${connectionConfig.region}",
                &v
            )
            .unwrap(),
            "acme-eu-west-1"
        );
        assert_eq!(render("${port}/${flag}", &v).unwrap(), "8443/true");
        assert_eq!(render("no placeholders", &v).unwrap(), "no placeholders");
        assert_eq!(render("${ apiKey }", &v).unwrap(), "k-1");
    }

    #[test]
    fn missing_values_fail() {
        let v = vars();
        for t in [
            "${nope}",
            "${connectionConfig.nope}",
            "${empty}",
            "x ${credentials.username.deep}",
        ] {
            assert!(matches!(render(t, &v), Err(Error::Template(_))), "{t}");
        }
        assert!(matches!(render("${obj}", &v), Err(Error::Template(_))));
    }

    #[test]
    fn fallback_uses_the_first_complete_alternative() {
        let v = vars();
        assert_eq!(
            render(
                "https://${connectionConfig.host} || https://default.example.com",
                &v
            )
            .unwrap(),
            "https://default.example.com"
        );
        assert_eq!(
            render(
                "https://${connectionConfig.subdomain}.example.com || https://default.example.com",
                &v
            )
            .unwrap(),
            "https://acme.example.com"
        );
        assert_eq!(
            render("${connectionConfig.version} || 2025-05-05", &v).unwrap(),
            "2025-05-05"
        );
        assert!(matches!(
            render("${a} || ${b}", &v),
            Err(Error::Template(_))
        ));
    }

    #[test]
    fn functions() {
        let v = vars();
        assert_eq!(
            render(
                "Basic ${base64(${credentials.username}:${credentials.password})}",
                &v
            )
            .unwrap(),
            "Basic dXNlcjpwQHNz"
        );
        assert_eq!(
            render("${sha256Hex(abc)}", &v).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            render("${sha256Base64(abc)}", &v).unwrap(),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
        assert!(matches!(render("${nope(x)}", &v), Err(Error::Template(_))));
        assert!(matches!(
            render("${base64(${missing})}", &v),
            Err(Error::Template(_))
        ));
    }

    #[test]
    fn optional_values() {
        let v = json!({"a": "1", "empty": "", "null": null, "list": []});
        let render = |t| render_optional(t, &v, |p| p != "need");
        assert_eq!(render("${a}"), Ok(Some("1".to_owned())));
        for t in [
            "${gone}",
            "${empty}",
            "${null}",
            "x-${a}-${gone}",
            "${base64(${gone})}",
            "${gone} || ${empty}",
        ] {
            assert_eq!(render(t), Ok(None), "{t}");
        }
        assert_eq!(render("${gone} || ${a}"), Ok(Some("1".to_owned())));
        // Each missing value must be optional.
        for t in ["${need}", "${gone}${need}", "${need} || ${gone}"] {
            assert!(
                matches!(render(t), Err(Error::Template(m)) if m.starts_with("missing value: ")),
                "{t}"
            );
        }
        // A value of a wrong type is an error, also next to a missing value.
        assert!(render("${list}${gone}").is_err());
        assert!(render("${gone").is_err());
    }

    #[test]
    fn syntax_errors() {
        let v = vars();
        for (t, msg) in [
            ("${apiKey", "a `${` has no `}`"),
            ("${", "a `${` has no `}`"),
            ("x ${a} ${b", "a `${` has no `}`"),
            ("${}", "an empty `${}`"),
            ("${  }", "an empty `${}`"),
            ("${a b}", "a placeholder is not a dotted path"),
            ("${base64(x}", "a function call is not closed"),
        ] {
            assert_eq!(
                render(t, &v),
                Err(Error::Template(format!("bad template syntax: {msg}"))),
                "{t}"
            );
            assert_eq!(paths(t).map_err(|e| e.code()), Err("invalid_template"));
        }
    }

    fn not_a_path() -> Result<String> {
        Err(syntax("a placeholder is not a dotted path"))
    }

    #[test]
    fn placeholder_names() {
        let v = json!({
            "a-b": "dash", "_a": "under", "A": {"b9": "upper"}, "a": {"1": "digit"},
            "a_1": {"b-2": "mixed"}
        });
        for bad in [
            "${1a}",
            "${a..b}",
            "${.a}",
            "${a.}",
            "${.}",
            "${-a}",
            "${a/b}",
            "${a@b}",
            "${a||b}",
            "${a || b}",
        ] {
            assert_eq!(render(bad, &v), not_a_path(), "{bad}");
        }
        // A dash is valid in each part. The first char must be a letter or `_`.
        for (good, out) in [
            ("${a-b}", "dash"),
            ("${_a}", "under"),
            ("${A.b9}", "upper"),
            ("${a.1}", "digit"),
            ("${a_1.b-2}", "mixed"),
        ] {
            assert_eq!(render(good, &v).unwrap(), out, "{good}");
        }
        assert_eq!(
            render("${a-b}", &vars()),
            Err(Error::Template("missing value: a-b".to_owned()))
        );
        // A function name is a letter or `_`, then letters, digits or `_`.
        for bad in ["${1f(x)}", "${a-b(x)}", "${a.b(x)}", "${(x)}", "${f(x)y}"] {
            assert_eq!(
                render(bad, &v),
                Err(syntax("a function call is not closed")),
                "{bad}"
            );
        }
        for name in ["_f", "f_1", "F9"] {
            assert_eq!(
                render(&format!("${{{name}(x)}}"), &v),
                Err(Error::Template(format!(
                    "unknown template function: {name}"
                )))
            );
        }
    }

    #[test]
    fn alternatives_split_only_at_the_top_level() {
        let v = vars();
        // `||` in a function argument is text.
        assert_eq!(render("${base64(a||b)}", &v).unwrap(), "YXx8Yg==");
        // One `|` is text.
        assert_eq!(render("a|b ${apiKey}|c", &v).unwrap(), "a|b k-1|c");
        // After a `||`, the next `|` is text.
        assert_eq!(render("${nope} ||| ok", &v).unwrap(), "| ok");
        assert_eq!(paths("${a}|||${b}").unwrap(), vec!["a", "b"]);
        // A `}` outside a placeholder is text. The depth does not go below 0.
        assert_eq!(render("a}b", &v).unwrap(), "a}b");
        assert_eq!(render("}${apiKey}}", &v).unwrap(), "}k-1}");
        assert_eq!(render("}} ${nope}} || ${apiKey}", &v).unwrap(), "k-1");
        // Only a template with alternatives is trimmed.
        assert_eq!(
            render("  Bearer ${apiKey}  ", &v).unwrap(),
            "  Bearer k-1  "
        );
        assert_eq!(render("  ${nope}  ||  x y  ", &v).unwrap(), "x y");
        assert_eq!(render(" a || b ", &v).unwrap(), "a");
    }

    #[test]
    fn set_path_keeps_siblings_and_replaces_scalars() {
        let mut v = json!({"a": {"x": 1}});
        set_path(&mut v, "a.b.c", json!("v"));
        assert_eq!(v, json!({"a": {"x": 1, "b": {"c": "v"}}}));
        let mut v = json!({"a": 5, "k": true});
        set_path(&mut v, "a.b", json!("v"));
        assert_eq!(v, json!({"a": {"b": "v"}, "k": true}));
        let mut v = Value::Null;
        set_path(&mut v, "a", json!("v"));
        assert_eq!(v, json!({"a": "v"}));
        // The probe goes in at a nested path. A scalar on the way becomes an
        // object, and the other values stay.
        let v = json!({"connectionConfig": {"d": "scalar", "domain": "example.com"}});
        let p = "connectionConfig.d.e";
        assert!(!value_sets_host(
            "https://${connectionConfig.d.e}.${connectionConfig.domain}/x",
            &v,
            p
        ));
        assert!(value_sets_host("https://${connectionConfig.d.e}/x", &v, p));
    }

    #[test]
    fn the_host_probe_goes_where_the_template_reads() {
        let one = "https://${connectionConfig.d.e}/x";
        let two = "https://${connectionConfig.d.e}/x || https://fixed.example.com/x";
        // A key with dots, also beside an object with the same path.
        for v in [
            json!({"connectionConfig": {"d.e": "a.example.com"}}),
            json!({"connectionConfig": {"d.e": "a.example.com", "d": {"e": "b"}}}),
        ] {
            for t in [one, two] {
                assert!(value_sets_host(t, &v, "connectionConfig.d.e"), "{t}");
            }
        }
        // An object, one or more levels down.
        for (t, v) in [
            (
                two,
                json!({"connectionConfig": {"d": {"e": "a.example.com"}}}),
            ),
            (
                "https://${connectionConfig.d.e.f}/x || https://fixed.example.com/x",
                json!({"connectionConfig": {"d": {"e.f": "a.example.com", "n": 1}}}),
            ),
        ] {
            assert!(value_sets_host(t, &v, "connectionConfig.d"), "{t}");
        }
        // The key with dots hides the object, so the object sets no host.
        let v = json!({"connectionConfig": {"d.e": "a.example.com", "d": {"e": "b"}}});
        assert!(!value_sets_host(one, &v, "connectionConfig.d"));
        // Values that the template does not read.
        let v = json!({"connectionConfig": {"d": {"name": "acme"}, "d.n": "acme"}});
        assert!(!value_sets_host(two, &v, "connectionConfig.d"));
        assert!(!value_sets_host(two, &v, "connectionConfig.d.n"));
    }

    #[test]
    fn url_positions() {
        let v = vars();
        assert_eq!(
            render_url("https://${connectionConfig.subdomain}.zendesk.com/api", &v).unwrap(),
            "https://acme.zendesk.com/api"
        );
        assert_eq!(
            render_url(
                "https://api.example.com/${connectionConfig.path}?q=${connectionConfig.path}",
                &v
            )
            .unwrap(),
            "https://api.example.com/a%20b%2Fc?q=a%20b%2Fc"
        );
        assert_eq!(
            render_url("${connectionConfig.url}", &v).unwrap(),
            "https://x.example.com/v1"
        );
        assert_eq!(
            render_url("${connectionConfig.url}/users", &v).unwrap(),
            "https://x.example.com/v1/users"
        );
    }

    #[test]
    fn host_injection_is_rejected() {
        for bad in [
            "evil.com/x",
            "a@b",
            "a:80",
            "a?b",
            "a#b",
            "..",
            "a b",
            "-a",
            "a\\b",
        ] {
            let v = json!({"connectionConfig": {"subdomain": bad}});
            assert!(
                matches!(
                    render_url("https://${connectionConfig.subdomain}.zendesk.com", &v),
                    Err(Error::Template(_))
                ),
                "{bad}"
            );
        }
        let ok = json!({"connectionConfig": {"subdomain": "my-team_1.eu"}});
        assert!(render_url("https://${connectionConfig.subdomain}.zendesk.com", &ok).is_ok());
    }

    #[test]
    fn url_fallback() {
        let v = vars();
        assert_eq!(
            render_url(
                "https://${connectionConfig.hostname}/auth || https://login.example.com/auth",
                &v
            )
            .unwrap(),
            "https://login.example.com/auth"
        );
    }

    #[test]
    fn paths_and_lookup() {
        assert_eq!(
            paths("${a.b} x ${base64(${c}:${d.e})} || ${f}").unwrap(),
            vec!["a.b", "c", "d.e", "f"]
        );
        let v = vars();
        assert_eq!(
            lookup(&v, "connectionConfig.subdomain"),
            Some(&json!("acme"))
        );
        assert_eq!(lookup(&v, "connectionConfig.nope"), None);
        assert!(has_placeholders("${x}"));
        assert!(!has_placeholders("x"));
    }

    proptest::proptest! {
        /// A template with no `${` gives the same text, or the same error,
        /// for all values. The proxy does not make the values for it.
        #[test]
        fn a_template_without_placeholders_does_not_read_the_values(
            template in "[a-z:/. |${}()-]{0,24}",
        ) {
            proptest::prop_assume!(!has_placeholders(&template));
            let v = vars();
            let text = |r: Result<String>| r.map_err(|e| e.to_string());
            proptest::prop_assert_eq!(
                text(render(&template, &Value::Null)),
                text(render(&template, &v))
            );
            proptest::prop_assert_eq!(
                text(render_url(&template, &Value::Null)),
                text(render_url(&template, &v))
            );
        }

        /// The text gives the host of the HTTP client, or it gives all of
        /// the URL. It never gives another host.
        #[test]
        fn a_clear_host_is_the_host_of_the_client(
            parts in proptest::collection::vec(
                proptest::sample::select(vec![
                    "http", "https", "HTTPS", ":", "://", "/", "\\", "@", "?", "#", "a.test",
                    "B.Test", "%62.test", "[::1]", ":80", "\t", "\n", " ", ".", "x",
                ]),
                0..8,
            ),
            scheme in proptest::sample::select(vec!["", "http:", "http://", "https://"]),
        ) {
            let url = format!("{scheme}{}", parts.concat());
            let hosts = url_hosts(&url);
            let parsed = url::Url::parse(&url).ok();
            if let Some(host) = parsed.as_ref().and_then(url::Url::host_str)
                && hosts != [url.as_str()]
            {
                proptest::prop_assert_eq!(hosts.len(), 1);
                let read = url::Url::parse(&format!("http://{}/", hosts[0])).unwrap();
                proptest::prop_assert_eq!(read.host_str(), Some(host), "{:?}", url);
            }
        }
    }
}
