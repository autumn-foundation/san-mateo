//! HTML pages: the hosted connect page and the OAuth result page.
//!
//! Each page escapes all text. A Content-Security-Policy with a nonce allows
//! only the inline script and style of the page.

use std::collections::BTreeMap;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::{query_get, query_pairs};
use crate::crypto::constant_time_eq;
use crate::error::Error;
use crate::provider::{AuthMode, FieldSchema, Provider};
use crate::service::{AWS_FIELDS, SanMateo, assumes_role};

/// Escapes text for HTML content and attribute values.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Makes JSON safe inside a `<script>` element.
fn script_json(v: &serde_json::Value) -> String {
    v.to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;color:#222}\
section{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}\
label{display:block;margin:.5rem 0}input,select{width:100%;padding:.4rem;box-sizing:border-box;font:inherit}\
.row{display:flex;flex-wrap:wrap;align-items:center;gap:.25rem}.row input,.row select{flex:1 1 8rem;width:auto;min-width:0}\
.hint{margin:-.25rem 0 .75rem;font-size:.875rem;color:#555}\
button,a.button{display:inline-block;margin-top:.5rem;padding:.5rem 1rem;border-radius:6px;border:0;background:#222;color:#fff;text-decoration:none;cursor:pointer}\
.error{color:#a00}.error::first-letter{text-transform:uppercase}.ok{color:#070}\
[aria-invalid]{outline:2px solid #a00}";

fn page(san: &SanMateo, status: StatusCode, title: &str, body: &str, script: &str) -> Response {
    let nonce = san.random_token(16);
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{}</title><style nonce=\"{nonce}\">{STYLE}</style></head><body><main>{body}</main><script nonce=\"{nonce}\">{script}</script></body></html>",
        escape(title)
    );
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self' {server}; form-action 'self' {server}; base-uri 'none'; frame-ancestors 'none'",
        server = san.config().server_url
    );
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
            (header::CONTENT_SECURITY_POLICY, csp),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (header::REFERRER_POLICY, "no-referrer".to_owned()),
        ],
        html,
    )
        .into_response()
}

/// Where a person sees an error page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorPlace {
    /// Before the provider: the form of the connect page is one step back.
    Start,
    /// On the connect page itself, or after the provider. The person can
    /// only start again from the app.
    Result,
}

/// The next step for an error that has no step of its own.
const TRY_AGAIN: &str =
    "Go back to the app and try again. If it fails again, contact the support of the app.";

/// The next step for a connect session that is not valid.
const NEW_LINK: &str =
    "This link expired or is not complete. Go back to the app to get a new link.";

/// The next step for each error code of a JSON form. The person is still on
/// the form, so a step can ask for a change of the fields.
const FORM_STEPS: [(&str, &str); 4] = [
    (
        "connection_test_failed",
        "Check what you typed, then connect again.",
    ),
    ("invalid_body", "Correct the value, then connect again."),
    ("missing_field", "Fill in each field, then connect again."),
    ("invalid_connect_session", NEW_LINK),
];

/// The next step for a person who sees the error page.
const fn next_step(e: &Error, place: ErrorPlace) -> &'static str {
    match (e, place) {
        (Error::InvalidConnectSession, _) => NEW_LINK,
        (Error::InvalidOAuthState, _) => {
            "This page works one time, for a short time, in the browser that started the \
             connection. If the app does not show the connection, go back to the app and \
             start the connection again."
        }
        (Error::Provider { code, .. }, _) if matches!(code.as_bytes(), b"authorization_denied") => {
            "To connect, go back to the app, start again and allow the access. If you did \
             allow it, contact the support of the app."
        }
        (Error::Invalid(_), ErrorPlace::Start) => {
            "Use the Back button of the browser, correct the value, then connect again."
        }
        _ => TRY_AGAIN,
    }
}

/// The error text for a person. A provider error has no code in the text:
/// the page shows the code on its own line.
fn person_message(e: &Error) -> String {
    match e {
        Error::Provider {
            code: "authorization_denied",
            message,
            ..
        } => format!("the provider did not give access: {message}"),
        Error::Provider { message, .. } => format!("the provider gave an error: {message}"),
        other => other.public_message(),
    }
}

/// The HTML error page. It names the next step for the person, and tells
/// the opener with `AUTHORIZATION_FAILED`.
pub(crate) fn error_page(san: &SanMateo, e: &Error, place: ErrorPlace) -> Response {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let body = format!(
        "<h1>The connection did not complete</h1><p class=\"error\">{}</p><p>{}</p><p>Error code: <code>{}</code></p>",
        escape(&person_message(e)),
        escape(next_step(e, place)),
        escape(e.code())
    );
    let msg = json!({"type": "san-mateo:auth", "eventType": "AUTHORIZATION_FAILED", "error": {"type": e.code()}});
    let script = format!(
        "if (window.opener) {{ window.opener.postMessage({}, '*'); }}",
        script_json(&msg)
    );
    page(san, status, "Connection failed", &body, &script)
}

/// The name of the cookie that binds one flow to its browser. Each flow has
/// its own name, so two flows in one browser do not replace each other.
fn flow_cookie_name(binding: &str) -> String {
    format!("sm_oauth_{}", binding.get(..16).unwrap_or(binding))
}

/// The `Set-Cookie` attributes of a flow cookie: only the callback path
/// gets it, scripts cannot read it, and a cross-site top-level GET (the
/// provider redirect) sends it.
fn flow_cookie_attributes(san: &SanMateo) -> String {
    let server = &san.config().server_url;
    let base = url::Url::parse(server)
        .map(|u| u.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let secure = if server.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!("Path={base}/oauth/callback; HttpOnly; SameSite=Lax{secure}")
}

/// The `Set-Cookie` value that binds a flow to the browser that starts it
/// (`GET /oauth/connect/{key}`). RFC 9700, section 4.7.1.
pub(crate) fn flow_cookie(san: &SanMateo, binding: &str) -> String {
    format!(
        "{}={binding}; Max-Age={}; {}",
        flow_cookie_name(binding),
        san.config().oauth_session_ttl.as_secs(),
        flow_cookie_attributes(san)
    )
}

/// True when the `Cookie` header holds the flow cookie for `binding`.
fn has_flow_cookie(headers: &HeaderMap, binding: &str) -> bool {
    let name = flow_cookie_name(binding);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(n, v)| n == name && constant_time_eq(v.as_bytes(), binding.as_bytes()))
}

/// The query parameter of a callback that already went back to `server_url`.
/// It stops a redirect loop.
const RETURNED_PARAM: &str = "sm_returned";

/// Sends a callback with no flow cookie to the callback route of
/// `server_url`, with the same query.
///
/// The flow cookie is host-only on `server_url`. The callback URL of an
/// environment can have another host or path, and there the browser does not
/// send the cookie. The redirect opens no flow: the callback on `server_url`
/// still requires the cookie. `None` when the callback already came back, or
/// when each callback URL is the one of `server_url`.
fn return_to_server(
    san: &SanMateo,
    place: &[&str],
    raw_query: &str,
    query: &BTreeMap<String, String>,
) -> Option<Response> {
    if query.contains_key(RETURNED_PARAM) || !san.has_other_callback_url() {
        return None;
    }
    // The callback keeps its integration key and its issuer tag: the service
    // checks them.
    let own = place.iter().fold(String::new(), |path, part| {
        path + "/" + &crate::template::encode_component(part)
    });
    let to = format!(
        "{}{own}?{raw_query}&{RETURNED_PARAM}=1",
        san.server_callback_url()
    );
    // The query holds the authorization code: no cache keeps it, and no
    // `Referer` header sends it.
    let headers = [
        (header::LOCATION, to),
        (header::CACHE_CONTROL, "no-store".to_owned()),
        (header::REFERRER_POLICY, "no-referrer".to_owned()),
    ];
    Some((StatusCode::FOUND, headers).into_response())
}

/// `GET /oauth/callback`: ends the OAuth flow and shows the result.
///
/// The browser must hold the flow cookie that `GET /oauth/connect/{key}`
/// set. A callback on another host or path than `server_url` goes there
/// first, see [`return_to_server`]. A callback from another browser does not
/// use the state, so the browser that started the flow can still finish it.
pub(crate) async fn oauth_callback(
    State(san): State<SanMateo>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> Response {
    callback(&san, &[], q, &headers).await
}

/// `GET /oauth/callback/{key}`: the callback of one integration, see
/// [`OWN_CALLBACK`](crate::service::OWN_CALLBACK). It ends only a flow of
/// that integration.
pub(crate) async fn oauth_callback_of(
    State(san): State<SanMateo>,
    Path(key): Path<String>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> Response {
    callback(&san, &[&key], q, &headers).await
}

/// `GET /oauth/callback/{key}/{issuer_tag}`: the callback of one issuer of an
/// `MCP_OAUTH2` integration (ADR 0064).
pub(crate) async fn oauth_callback_of_issuer(
    State(san): State<SanMateo>,
    Path((key, tag)): Path<(String, String)>,
    RawQuery(q): RawQuery,
    headers: HeaderMap,
) -> Response {
    callback(&san, &[&key, &tag], q, &headers).await
}

/// `place` is the callback path after `/oauth/callback`: nothing, the
/// integration key, or the key and the issuer tag.
async fn callback(
    san: &SanMateo,
    place: &[&str],
    q: Option<String>,
    headers: &HeaderMap,
) -> Response {
    let query: BTreeMap<String, String> = query_pairs(q.as_deref()).into_iter().collect();
    let Some(binding) = san.oauth_browser_binding(&query) else {
        return error_page(san, &Error::InvalidOAuthState, ErrorPlace::Result);
    };
    if !has_flow_cookie(headers, &binding) {
        if let Some(redirect) =
            return_to_server(san, place, q.as_deref().unwrap_or_default(), &query)
        {
            return redirect;
        }
        tracing::warn!(
            "an OAuth callback came without its flow cookie: another browser started the flow, \
             or the connect page is not on the host of the server URL"
        );
        return error_page(san, &Error::InvalidOAuthState, ErrorPlace::Result);
    }
    let clear = format!(
        "{}=; Max-Age=0; {}",
        flow_cookie_name(&binding),
        flow_cookie_attributes(san)
    );
    let mut res = callback_page(san, place, &query).await;
    if let Ok(v) = header::HeaderValue::from_str(&clear) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

async fn callback_page(
    san: &SanMateo,
    place: &[&str],
    query: &BTreeMap<String, String>,
) -> Response {
    let ended = match place {
        [key, tag, ..] => san.oauth_callback_of_issuer(key, tag, query).await,
        [key] => san.oauth_callback_of(key, query).await,
        [] => san.oauth_callback(query).await,
    };
    match ended {
        Ok(c) => {
            let msg = json!({
                "type": "san-mateo:auth",
                "eventType": "AUTHORIZATION_SUCEEDED",
                "connectionId": c.connection_id,
                "providerConfigKey": c.provider_config_key,
            });
            let script = format!(
                "if (window.opener) {{ window.opener.postMessage({}, '*'); window.close(); }}",
                script_json(&msg)
            );
            // The connection is saved. A failed read of its name must not make
            // the page tell of a failure.
            let name = san
                .get_integration(&c.environment, &c.provider_config_key)
                .await
                .map_or(c.provider, |i| i.display_name);
            let body = format!(
                "<h1>Connected</h1><p class=\"ok\">The connection to {} is ready. You can close this window.</p>",
                escape(&name)
            );
            page(san, StatusCode::OK, "Connected", &body, &script)
        }
        Err(e) => error_page(san, &e, ErrorPlace::Result),
    }
}

/// One field of a form.
struct Field<'a> {
    /// The name of the control.
    name: String,
    /// The label when the catalog has no title.
    label: &'a str,
    /// The field rules of the catalog.
    schema: &'a FieldSchema,
    /// Hides the text with no secret mark in the catalog.
    masked: bool,
}

impl Field<'_> {
    /// Writes the label, the control and the help text. `key` is the
    /// integration key. `result_id` is the id of the element that shows the
    /// form result: a screen reader reads the help and the result with the
    /// field.
    fn html(&self, key: &str, result_id: Option<&str>) -> String {
        let text = |t: &Option<String>| {
            let t = t.as_deref().map(str::trim).filter(|t| !t.is_empty());
            t.map(str::to_owned)
        };
        let label = text(&self.schema.title).unwrap_or_else(|| self.label.to_owned());
        let help = text(&self.schema.description).filter(|h| *h != label);
        let help_id = format!("hint-{key}-{}", self.name);
        let ids: Vec<&str> = help
            .is_some()
            .then_some(help_id.as_str())
            .into_iter()
            .chain(result_id)
            .collect();
        let described = if ids.is_empty() {
            String::new()
        } else {
            format!(" aria-describedby=\"{}\"", escape(&ids.join(" ")))
        };
        let fixed = |t: &Option<String>| {
            text(t)
                .map(|t| format!("<span>{}</span>", escape(&t)))
                .unwrap_or_default()
        };
        let (before, after) = (fixed(&self.schema.prefix), fixed(&self.schema.suffix));
        let mut control = self.control(&described);
        if !before.is_empty() || !after.is_empty() {
            control = format!("<span class=\"row\">{before}{control}{after}</span>");
        }
        let help = help
            .map(|h| {
                let id = escape(&help_id);
                format!("<p class=\"hint\" id=\"{id}\">{}</p>", escape(&h))
            })
            .unwrap_or_default();
        format!("<label>{}{control}</label>{help}", escape(&label))
    }

    /// Writes the control: a list for a closed set of values, else an input.
    fn control(&self, described: &str) -> String {
        let schema = self.schema;
        let name = escape(&self.name);
        let can_be_empty = schema.can_be_empty();
        let required = if can_be_empty { "" } else { " required" };
        if schema.allowed.is_empty() {
            let secret = self.masked || schema.secret.unwrap_or(false);
            let kind = if secret { "password" } else { "text" };
            let placeholder = schema
                .example
                .as_deref()
                .map(|e| format!(" placeholder=\"{}\"", escape(e)))
                .unwrap_or_default();
            return format!(
                "<input name=\"{name}\" type=\"{kind}\"{placeholder}{required}{described}>"
            );
        }
        let default = schema.default_value.as_ref();
        let has_default = default.is_some_and(|d| schema.allowed.contains(d));
        let empty = match (has_default, can_be_empty) {
            (true, _) => "",
            (false, true) => "<option value=\"\">No value</option>",
            (false, false) => "<option value=\"\">Choose a value</option>",
        };
        let options: Vec<String> = schema
            .allowed
            .iter()
            .map(|value| {
                let selected = if default == Some(value) {
                    " selected"
                } else {
                    ""
                };
                format!("<option{selected}>{}</option>", escape(value))
            })
            .collect();
        let options = options.concat();
        format!("<select name=\"{name}\"{required}{described}>{empty}{options}</select>")
    }
}

/// Writes the fields of a form: the credentials `names` with their labels,
/// then the connection config. See [`Field::html`] for `key` and
/// `result_id`.
fn field_inputs(
    provider: &Provider,
    names: &[(&str, &str)],
    key: &str,
    result_id: Option<&str>,
) -> String {
    let no_rules = FieldSchema::default();
    let credentials = names
        .iter()
        .map(|(name, label)| Field {
            name: (*name).to_owned(),
            label,
            schema: provider
                .credentials
                .get(*name)
                .or_else(|| provider.assertion_option.get(*name))
                .unwrap_or(&no_rules),
            masked: ["password", "secret", "apiKey", "privateKey"]
                .iter()
                .any(|n| name.contains(n)),
        })
        .filter(|f| f.schema.on_form());
    let config = config_fields(provider).map(|(name, schema)| Field {
        name: format!("params[{name}]"),
        label: name,
        schema,
        masked: false,
    });
    credentials
        .chain(config)
        .map(|f| f.html(key, result_id))
        .collect()
}

/// The connection config fields that the person fills.
fn config_fields(provider: &Provider) -> impl Iterator<Item = (&String, &FieldSchema)> {
    provider
        .connection_config
        .iter()
        .filter(|(_, s)| !s.automated.unwrap_or(false) && s.on_form())
}

fn integration_section(san: &SanMateo, token: &str, key: &str, provider: &Provider) -> String {
    let server = san.config().server_url.trim_end_matches('/');
    let title = format!("<h2>{}</h2>", escape(&provider.display_name));
    let token_q = format!(
        "connect_session_token={}",
        crate::oauth2::encode_component(token)
    );
    let (path, fields): (&str, Vec<(&str, &str)>) = match provider.auth_mode {
        // A redirect flow with no input: a link to the start.
        AuthMode::App | AuthMode::OAuth1 => {
            return format!(
                "<section>{title}<a class=\"button\" href=\"{server}/oauth/connect/{}?{token_q}\">Connect</a></section>",
                escape(key)
            );
        }
        AuthMode::TwoStep | AuthMode::Jwt => (
            if provider.auth_mode == AuthMode::Jwt {
                "auth/jwt"
            } else {
                "auth/two-step"
            },
            provider
                .person_fields()
                .map(|(k, _)| (k.as_str(), k.as_str()))
                .collect(),
        ),
        AuthMode::OAuth2 | AuthMode::McpOAuth2 | AuthMode::AtprotoOAuth2 => {
            if config_fields(provider).next().is_none() {
                return format!(
                    "<section>{title}<a class=\"button\" href=\"{server}/oauth/connect/{}?{token_q}\">Connect</a></section>",
                    escape(key)
                );
            }
            // The script opens the URL as a link. A form submit that ends in
            // a redirect to the provider breaks the CSP `form-action`.
            return format!(
                "<section>{title}<form class=\"sm-oauth\" method=\"get\" action=\"{server}/oauth/connect/{key}\" data-action=\"{server}/oauth/connect/{key}?{token_q}\"><input type=\"hidden\" name=\"connect_session_token\" value=\"{}\">{}<button type=\"submit\">Connect</button></form></section>",
                escape(token),
                field_inputs(provider, &[], key, None),
                key = escape(key),
            );
        }
        AuthMode::ApiKey => ("api-auth/api-key", vec![("apiKey", "API key")]),
        AuthMode::Basic => (
            "api-auth/basic",
            vec![("username", "User name"), ("password", "Password")],
        ),
        AuthMode::OAuth2ClientCredentials => (
            "oauth2/auth",
            vec![
                ("client_id", "Client id"),
                ("client_secret", "Client secret"),
            ],
        ),
        AuthMode::AwsSigV4 => (
            "auth/aws-sigv4",
            AWS_FIELDS
                .into_iter()
                .filter(|(name, _)| provider.credentials.contains_key(*name))
                .collect(),
        ),
        AuthMode::None => ("auth/unauthenticated", vec![]),
        AuthMode::Other(_) => return String::new(),
    };
    // `method="post"`: with no script, a submit never puts a secret in a URL.
    // `role="status"`: a screen reader reads the result when the script
    // writes it.
    let result_id = format!("result-{key}");
    format!(
        "<section>{title}<form class=\"sm-json\" method=\"post\" action=\"{action}\" data-action=\"{action}\">{}<button type=\"submit\">Connect</button><p class=\"result\" id=\"{}\" role=\"status\"></p></form></section>",
        field_inputs(provider, &fields, key, Some(&result_id)),
        escape(&result_id),
        action = format_args!("{server}/{path}/{}?{token_q}", escape(key)),
    )
}

/// Keeps the AWS fields that the integration uses: the role, or the access
/// keys. Each one is then necessary.
fn aws_fields(provider: &mut Provider, role: bool) {
    let mut fields = BTreeMap::new();
    for (name, _) in AWS_FIELDS {
        if (name == "role_arn") == role {
            let mut schema = provider.credentials.remove(name).unwrap_or_default();
            schema.optional = None;
            schema.secret = Some(name == "secret_access_key");
            fields.insert(name.to_owned(), schema);
        }
    }
    provider.credentials = fields;
}

/// Opens each `.sm-oauth` form as a link. Posts each `.sm-json` form as JSON
/// and shows the result with the next step.
///
/// A person can correct a refused form, so the opener gets no failure event
/// for it: an app that closes the popup on `AUTHORIZATION_FAILED` would stop
/// the person. A connect session that is not valid is final, so the opener
/// gets the event. A success closes the popup, as on the OAuth result page.
const FORM_SCRIPT: &str = "document.querySelectorAll('form.sm-oauth').forEach(function (f) {\
  f.addEventListener('submit', function (e) {\
    e.preventDefault();\
    var q = new URLSearchParams();\
    new FormData(f).forEach(function (v, k) { if (k !== 'connect_session_token') { q.append(k, v); } });\
    var s = q.toString();\
    window.location.assign(f.dataset.action + (s ? '&' + s : ''));\
  });\
});\
function tell(m) { if (window.opener) { m.type = 'san-mateo:auth'; window.opener.postMessage(m, '*'); } }\
document.querySelectorAll('form.sm-json').forEach(function (f) {\
  f.addEventListener('submit', async function (e) {\
    e.preventDefault();\
    var body = {}; var cfg = {};\
    new FormData(f).forEach(function (v, k) { var m = /^params\\[(.+)\\]$/.exec(k); if (m) { cfg[m[1]] = v; } else { body[k] = v; } });\
    body.connection_config = cfg;\
    var out = f.querySelector('.result');\
    var fail = function (text, step) { out.className = 'result error'; out.textContent = text + '. ' + step; };\
    f.querySelectorAll('input,select').forEach(function (i) { i.removeAttribute('aria-invalid'); });\
    try {\
      var r = await fetch(f.dataset.action, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });\
      var j = await r.json();\
      if (r.ok) {\
        out.className = 'result ok'; out.textContent = 'Connected. You can close this window.';\
        f.querySelector('button').disabled = true;\
        tell({ eventType: 'AUTHORIZATION_SUCEEDED', connectionId: j.connectionId, providerConfigKey: j.providerConfigKey });\
        if (window.opener) { window.close(); }\
        return;\
      }\
      var err = j.error || {}; var code = err.code; var text = err.message || 'The connection failed';\
      fail(text.replace('provider error (' + code + '): ', ''), STEPS[code] || TRY_AGAIN);\
      f.querySelectorAll('input,select').forEach(function (i) {\
        var m = /^params\\[(.+)\\]$/.exec(i.name);\
        if (m ? text.includes('connection config ' + m[1] + ' ') : code === 'connection_test_failed') { i.setAttribute('aria-invalid', 'true'); }\
      });\
      if (code === 'invalid_connect_session') { tell({ eventType: 'AUTHORIZATION_FAILED', error: { type: code } }); }\
    } catch (err) { fail('The connection failed', 'Check your network connection, then connect again.'); }\
  });\
});";

/// The script of the connect page: the next steps, then [`FORM_SCRIPT`].
fn form_script() -> String {
    let steps: BTreeMap<&str, &str> = FORM_STEPS.into_iter().collect();
    format!(
        "var STEPS = {}; var TRY_AGAIN = {};{FORM_SCRIPT}",
        script_json(&json!(steps)),
        script_json(&json!(TRY_AGAIN)),
    )
}

/// `GET /connect?session_token=...`: the hosted connect page.
pub(crate) async fn connect_page(State(san): State<SanMateo>, RawQuery(q): RawQuery) -> Response {
    let pairs = query_pairs(q.as_deref());
    let token = query_get(&pairs, "session_token")
        .or_else(|| query_get(&pairs, "connect_session_token"))
        .unwrap_or_default()
        .to_owned();
    let session = match san.connect_session(&token).await {
        Ok(s) => s,
        Err(e) => return error_page(&san, &e, ErrorPlace::Result),
    };
    let integrations = match san.list_integrations(&session.environment).await {
        Ok(list) => list,
        Err(e) => return error_page(&san, &e, ErrorPlace::Result),
    };
    let allowed = |key: &str| match &session.reconnect {
        Some(k) => k.provider_config_key == key,
        None => {
            session.allowed_integrations.is_empty()
                || session.allowed_integrations.iter().any(|a| a == key)
        }
    };
    let mut sections = String::new();
    for i in integrations.iter().filter(|i| allowed(&i.unique_key)) {
        if let Some(p) = san.catalog().get(&i.provider) {
            let mut shown = (*p).clone();
            shown.display_name.clone_from(&i.display_name);
            // A session default wins over the value of the person, so the
            // form does not ask for one.
            if let Some(d) = session.integrations_config_defaults.get(&i.unique_key) {
                shown
                    .connection_config
                    .retain(|name, _| !d.connection_config.contains_key(name));
            }
            if shown.auth_mode == AuthMode::AwsSigV4 {
                aws_fields(&mut shown, assumes_role(i.client_id.as_deref()));
            }
            sections.push_str(&integration_section(&san, &token, &i.unique_key, &shown));
        }
    }
    match san.shown_external_id(&session).await {
        Ok(Some(id)) => sections.insert_str(
            0,
            &format!(
                "<p>AWS: the trust policy of your role must require this external ID: <code>{}</code></p>",
                escape(&id)
            ),
        ),
        Ok(None) => {}
        Err(e) => return error_page(&san, &e, ErrorPlace::Result),
    }
    if sections.is_empty() {
        sections.push_str("<p>No integration is available for this session.</p>");
    }
    let body = format!("<h1>Connect an account</h1>{sections}");
    page(
        &san,
        StatusCode::OK,
        "Connect an account",
        &body,
        &form_script(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup() {
        assert_eq!(
            escape("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
        let safe = script_json(&json!({"a": "</script>&"}));
        assert!(
            !safe.contains('<') && !safe.contains('>') && !safe.contains('&'),
            "{safe}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&safe).unwrap()["a"],
            "</script>&"
        );
    }
}
