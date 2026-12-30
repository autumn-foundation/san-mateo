//! The JSON-RPC envelope of the two MCP servers (`/mcp` and `/grant/mcp`):
//! version selection, header checks and result fields.
//!
//! Two protocol eras share one endpoint:
//!
//! - The handshake versions ([`super::mcp::PROTOCOL_VERSIONS`]) use
//!   `initialize`, `ping` and the `MCP-Protocol-Version` header.
//! - [`MODERN_VERSION`] has no handshake. Each request carries its version
//!   and the client capabilities in `params._meta`, and the headers
//!   `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` mirror the body.
//!   Each result has `resultType` and the server identity in `_meta`.
//!
//! A request is modern when its header or its `_meta` names
//! [`MODERN_VERSION`], or when its method is `server/discover`.

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use serde_json::{Value, json};

use super::mcp::{PROTOCOL_VERSIONS, RpcError, rpc_error};
use super::object;

/// The protocol version with no handshake.
pub const MODERN_VERSION: &str = "2026-07-28";

/// The `_meta` key of the protocol version of a request.
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// The `_meta` key of the client capabilities of a request.
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

/// The `_meta` key of the server identity in a result.
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// The freshness hint of `server/discover` and `tools/list`.
pub const CATALOG_TTL_MS: u64 = 300_000;

/// The error code for headers that do not match the body.
pub const HEADER_MISMATCH: i64 = -32020;

/// The error code for a protocol version that the server does not speak.
pub const UNSUPPORTED_VERSION: i64 = -32022;

/// The error code for an unknown method.
pub const METHOD_NOT_FOUND: i64 = -32601;

/// Each version that the servers speak, the newest first.
#[must_use]
pub fn supported_versions() -> Vec<&'static str> {
    let mut all = vec![MODERN_VERSION];
    all.extend_from_slice(PROTOCOL_VERSIONS);
    all
}

/// One JSON-RPC request.
pub struct Envelope {
    /// The request id.
    pub id: Value,
    /// The method.
    pub method: String,
    /// The params, or `null`.
    pub params: Value,
    /// `true` for a [`MODERN_VERSION`] request.
    pub modern: bool,
}

impl Envelope {
    /// Whether a modern request declares URL elicitation.
    #[must_use]
    pub fn url_elicitation(&self) -> bool {
        self.modern
            && self
                .params
                .get("_meta")
                .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
                .and_then(|c| c.get("elicitation"))
                .and_then(Value::as_object)
                .is_some_and(|e| e.contains_key("url"))
    }
}

/// What [`parse`] found.
pub enum Parsed {
    /// A request to answer.
    Request(Envelope),
    /// The reply is ready: a notification (202) or a protocol error.
    Done(Response),
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Decodes the `=?base64?...?=` form of a header value.
fn decode_header_value(value: &str) -> Option<String> {
    value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
        .map_or_else(
            || Some(value.to_owned()),
            |encoded| {
                base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            },
        )
}

fn error_reply(status: StatusCode, id: &Value, e: &RpcError) -> Response {
    let mut error = json!({"code": e.code, "message": e.message});
    if let Some(data) = &e.data {
        error["data"] = data.clone();
    }
    (
        status,
        axum::Json(json!({"jsonrpc": "2.0", "id": id, "error": error})),
    )
        .into_response()
}

fn mismatch(id: &Value, message: &str) -> Parsed {
    Parsed::Done(error_reply(
        StatusCode::BAD_REQUEST,
        id,
        &rpc_error(HEADER_MISMATCH, format!("Header mismatch: {message}")),
    ))
}

/// Reads one JSON-RPC message and checks its version and headers.
#[must_use]
pub fn parse(headers: &HeaderMap, body: &Bytes) -> Parsed {
    let header_version = header(headers, "mcp-protocol-version");
    let modern_header = header_version == Some(MODERN_VERSION);
    let bad = if modern_header {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let Ok(msg) = super::body_json::<Value>(body) else {
        return Parsed::Done(error_reply(
            bad,
            &Value::Null,
            &rpc_error(-32700, "parse error"),
        ));
    };
    let id = msg
        .get("id")
        .cloned()
        .filter(|i| i.is_string() || i.is_number());
    let reply_id = id.clone().unwrap_or(Value::Null);
    let Some(method) = msg
        .as_object()
        .and_then(|m| m.get("method"))
        .and_then(Value::as_str)
    else {
        // A reply, a batch or no method. San Mateo sends no requests.
        return Parsed::Done(error_reply(
            bad,
            &reply_id,
            &rpc_error(-32600, "invalid request"),
        ));
    };
    if let Some(v) = header_version
        && !supported_versions().contains(&v)
    {
        let mut e = rpc_error(UNSUPPORTED_VERSION, "Unsupported protocol version");
        e.data = Some(json!({"supported": supported_versions(), "requested": v}));
        return Parsed::Done(error_reply(StatusCode::BAD_REQUEST, &reply_id, &e));
    }
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let meta_version = params
        .get("_meta")
        .and_then(|m| m.get(META_PROTOCOL_VERSION))
        .and_then(Value::as_str);
    let modern =
        modern_header || meta_version == Some(MODERN_VERSION) || method == "server/discover";
    if modern {
        let Some(hv) = header_version else {
            return mismatch(&reply_id, "the MCP-Protocol-Version header is missing");
        };
        if meta_version != Some(hv) {
            return mismatch(
                &reply_id,
                "MCP-Protocol-Version does not match _meta protocolVersion",
            );
        }
        if header(headers, "mcp-method") != Some(method) {
            return mismatch(&reply_id, "Mcp-Method does not match the method");
        }
        if matches!(method, "tools/call" | "prompts/get" | "resources/read") {
            let body_name = params
                .get("name")
                .or_else(|| params.get("uri"))
                .and_then(Value::as_str);
            let header_name = header(headers, "mcp-name").and_then(decode_header_value);
            if header_name.is_none() || header_name.as_deref() != body_name {
                return mismatch(&reply_id, "Mcp-Name does not match the body");
            }
        }
    }
    let Some(id) = id else {
        return Parsed::Done(StatusCode::ACCEPTED.into_response());
    };
    Parsed::Request(Envelope {
        id,
        method: method.to_owned(),
        params,
        modern,
    })
}

/// The `server/discover` result.
#[must_use]
pub fn discover(instructions: &str) -> Value {
    json!({
        "supportedVersions": supported_versions(),
        "capabilities": {"tools": {"listChanged": false}},
        "instructions": instructions,
    })
}

/// The identity of `server` in the `_meta` of a modern result.
fn server_info(server: &str) -> Value {
    json!({"name": server, "version": env!("CARGO_PKG_VERSION")})
}

/// Writes the `tools/list` reply. `tools` is the JSON text of the array of
/// tools. The text goes into the reply as it is, so a list that does not
/// change needs no JSON tree. The reply has the fields of [`finish`], in the
/// order of their names.
#[must_use]
pub fn finish_tools(env: &Envelope, server: &str, tools: &str) -> Response {
    let (before, after) = if env.modern {
        (
            format!(
                r#""_meta":{},"cacheScope":"private","resultType":"complete","#,
                json!({META_SERVER_INFO: server_info(server)})
            ),
            format!(r#","ttlMs":{CATALOG_TTL_MS}"#),
        )
    } else {
        (String::new(), String::new())
    };
    let body = format!(
        r#"{{"id":{},"jsonrpc":"2.0","result":{{{before}"tools":{tools}{after}}}}}"#,
        env.id
    );
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// Writes the reply. A modern result gets `resultType`, the server
/// identity, and cache hints on `server/discover`. A modern unknown method
/// gets 404. [`finish_tools`] writes the reply of `tools/list`.
#[must_use]
pub fn finish(env: &Envelope, server: &str, result: Result<Value, RpcError>) -> Response {
    match result {
        Err(e) => {
            let status = if env.modern && e.code == METHOD_NOT_FOUND {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            };
            error_reply(status, &env.id, &e)
        }
        Ok(mut r) => {
            if env.modern && r.is_object() {
                if r.get("resultType").is_none() {
                    r["resultType"] = json!("complete");
                }
                if env.method == "server/discover" {
                    r["ttlMs"] = json!(CATALOG_TTL_MS);
                    r["cacheScope"] = json!("private");
                }
                if !r.get("_meta").is_some_and(Value::is_object) {
                    r["_meta"] = json!({});
                }
                r["_meta"][META_SERVER_INFO] = server_info(server);
            }
            (
                StatusCode::OK,
                // The result can be large, so it moves into the reply.
                axum::Json(object([
                    ("jsonrpc", "2.0".into()),
                    ("id", env.id.clone()),
                    ("result", r),
                ])),
            )
                .into_response()
        }
    }
}

/// The error for a method that the version does not have.
#[must_use]
pub fn unknown_method(method: &str) -> RpcError {
    rpc_error(METHOD_NOT_FOUND, format!("unknown method {method}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_values_decode() {
        assert_eq!(decode_header_value("plain").as_deref(), Some("plain"));
        assert_eq!(
            decode_header_value("=?base64?5LiW55WM?=").as_deref(),
            Some("世界")
        );
        assert_eq!(decode_header_value("=?base64?!!?="), None);
    }

    #[test]
    fn the_modern_version_is_first() {
        assert_eq!(supported_versions()[0], MODERN_VERSION);
        assert!(supported_versions().contains(&"2025-06-18"));
    }
}
