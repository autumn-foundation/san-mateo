//! The grant MCP server: `POST /grant/mcp` (MCP Streamable HTTP, JSON
//! replies, no SSE, no session).
//!
//! An agent connects with its grant token as `Authorization: Bearer`. Each
//! tool sends one request to a grant route of the REST router with the same
//! token: `GET /grant`, `/grant/proxy/{key}/{path}` and
//! `POST /grants/narrow`. Thus a tool can do only what the grant allows.
//!
//! When the end user has no connection for an integration of the grant,
//! the `proxy` tool asks the user to connect one. A client that declares
//! URL elicitation (MCP `2026-07-28`, `_meta` client capabilities) gets an
//! `InputRequiredResult` with a URL elicitation to the connect page of the
//! environment. It retries the call after the user connects. Another client
//! gets a tool error with the link. The server keeps no state between the
//! two calls, so the result has no `requestState`.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use super::mcp::{
    MAX_TOOL_REPLY, PROTOCOL_VERSIONS, RpcError, bad_params, opt_str, origin_allowed, rpc_error,
    rpc_reply, seg, str_arg, tool_result,
};
use super::{ApiResult, body_json, grants::grant_token, router};
use crate::caller::ERROR_HEADER;
use crate::error::Error;
use crate::service::SanMateo;

/// The protocol version that has `_meta` client capabilities and
/// `InputRequiredResult`.
pub const MODERN_VERSION: &str = "2026-07-28";

/// The `_meta` key of the protocol version of a modern request.
const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

/// The `_meta` key of the client capabilities of a modern request.
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

fn tools() -> Value {
    json!({ "tools": [
        {
            "name": "grant_get",
            "description": "Shows the grant: its integrations, the access of each (read or write), which ones the end user has connected, the expiry and the calls left.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "proxy",
            "description": "Calls the provider API of one integration of the grant, as the end user of the grant. A read grant allows GET, HEAD and OPTIONS only. When the end user has no connection, the tool asks the user to connect one.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "integration": {"type": "string", "description": "The integration key."},
                    "method": {"type": "string", "description": "The HTTP method. Default GET."},
                    "endpoint": {"type": "string", "description": "The provider path, for example /v3/contacts. It starts with one /."},
                    "query": {"type": "object", "additionalProperties": {"type": "string"}},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "body": {"description": "The request body. A string goes as it is. Other JSON goes as JSON."},
                    "retries": {"type": "integer", "minimum": 0, "maximum": 10},
                },
                "required": ["integration", "endpoint"],
            },
        },
        {
            "name": "grant_narrow",
            "description": "Makes a child grant with fewer rights for a sub-agent. The reply has the child token. The child cannot get more than this grant.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "display_name": {"type": "string"},
                    "integrations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"key": {"type": "string"}, "write": {"type": "boolean"}},
                            "required": ["key", "write"],
                        },
                    },
                    "expires_in_ms": {"type": "integer", "minimum": 1},
                    "max_uses": {"type": "integer", "minimum": 0},
                },
            },
        },
    ]})
}

/// One REST request that a tool makes, with the grant token of the caller.
struct Call {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Option<Value>,
}

/// A REST reply: status, San Mateo error code (if any), JSON or text body.
struct Reply {
    status: u16,
    refusal: Option<String>,
    body: Value,
}

async fn run(san: &SanMateo, token: &str, call: Call) -> Result<Reply, RpcError> {
    let mut builder = Request::builder()
        .method(call.method.as_str())
        .uri(call.uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    for (k, v) in &call.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let body = match call.body {
        None => Body::empty(),
        Some(Value::String(s)) => Body::from(s),
        Some(v) => {
            if !call
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
            }
            Body::from(v.to_string())
        }
    };
    let req = builder
        .body(body)
        .map_err(|_| bad_params("the arguments do not make a valid request"))?;
    let reply = router(san.clone())
        .oneshot(req)
        .await
        .map_err(|_| rpc_error(-32603, "the tool call failed"))?;
    let status = reply.status().as_u16();
    let refusal = reply
        .headers()
        .get(ERROR_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(reply.into_body(), MAX_TOOL_REPLY)
        .await
        .map_err(|_| rpc_error(-32603, "the tool reply is too large"))?;
    let body = serde_json::from_slice::<Value>(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    Ok(Reply {
        status,
        refusal,
        body,
    })
}

fn string_map(args: &Map<String, Value>, name: &str) -> Result<Vec<(String, String)>, RpcError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|v| (k.clone(), v.to_owned()))
                    .ok_or_else(|| bad_params(format!("each value of {name} must be a string")))
            })
            .collect(),
        Some(_) => Err(bad_params(format!("{name} must be an object"))),
    }
}

fn proxy_call(args: &Map<String, Value>) -> Result<(String, Call), RpcError> {
    let key = str_arg(args, "integration")?.to_owned();
    let endpoint = str_arg(args, "endpoint")?;
    if !endpoint.starts_with('/') || endpoint.starts_with("//") || endpoint.contains('#') {
        return Err(bad_params(
            "endpoint must be a path that starts with one / and has no fragment",
        ));
    }
    let method = opt_str(args, "method")
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(bad_params("method must be an HTTP method"));
    }
    let mut uri = format!("/grant/proxy/{}{endpoint}", seg(&key));
    let query = string_map(args, "query")?;
    if !query.is_empty() {
        uri.push(if endpoint.contains('?') { '&' } else { '?' });
        uri.push_str(
            &url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query.iter())
                .finish(),
        );
    }
    let mut headers = Vec::new();
    for (k, v) in string_map(args, "headers")? {
        let k = k.to_ascii_lowercase();
        if k == "content-type" {
            headers.push((k, v));
        } else {
            headers.push((format!("san-mateo-proxy-{k}"), v));
        }
    }
    if let Some(r) = args.get("retries") {
        let r = r
            .as_u64()
            .filter(|r| *r <= 10)
            .ok_or_else(|| bad_params("retries must be a whole number from 0 to 10"))?;
        headers.push(("retries".to_owned(), r.to_string()));
    }
    Ok((
        key,
        Call {
            method,
            uri,
            headers,
            body: args.get("body").filter(|b| !b.is_null()).cloned(),
        },
    ))
}

/// Whether a modern request declares URL elicitation.
fn declares_url_elicitation(params: &Value) -> bool {
    params
        .get("_meta")
        .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
        .and_then(|c| c.get("elicitation"))
        .and_then(Value::as_object)
        .is_some_and(|e| e.contains_key("url"))
}

fn is_modern(headers: &HeaderMap, params: &Value) -> bool {
    headers
        .get("mcp-protocol-version")
        .is_some_and(|v| v.as_bytes() == MODERN_VERSION.as_bytes())
        || params
            .get("_meta")
            .and_then(|m| m.get(META_PROTOCOL_VERSION))
            .and_then(Value::as_str)
            == Some(MODERN_VERSION)
}

/// The connect link for `key` when the grant lists it, the end user has no
/// connection, and the environment has a connect page.
async fn connect_link(san: &SanMateo, token: &str, key: &str) -> Result<Option<String>, RpcError> {
    let view = run(
        san,
        token,
        Call {
            method: "GET".to_owned(),
            uri: "/grant".to_owned(),
            headers: Vec::new(),
            body: None,
        },
    )
    .await?;
    Ok(view.body["data"]["integrations"]
        .as_array()
        .and_then(|list| list.iter().find(|i| i["key"] == key))
        .filter(|i| i["connected"] == false)
        .and_then(|i| i["connect_url"].as_str())
        .map(str::to_owned))
}

async fn proxy_tool(
    san: &SanMateo,
    token: &str,
    args: &Map<String, Value>,
    params: &Value,
) -> Result<Value, RpcError> {
    let (key, call) = proxy_call(args)?;
    let reply = run(san, token, call).await?;
    if reply.refusal.as_deref() == Some("unknown_provider_config")
        && let Some(url) = connect_link(san, token, &key).await?
    {
        let message = format!("Connect your account for {key}, then retry.");
        if declares_url_elicitation(params) {
            let id = format!("connect-{key}");
            return Ok(json!({
                "resultType": "input_required",
                "inputRequests": {
                    format!("connect_{key}"): {
                        "method": "elicitation/create",
                        "params": {
                            "mode": "url",
                            "elicitationId": id,
                            "message": message,
                            "url": url,
                        },
                    },
                },
            }));
        }
        return Ok(tool_result(
            reply.status,
            &Value::String(format!(
                "The end user has no connection for {key}. {message} Open: {url}"
            )),
        ));
    }
    if reply.refusal.is_some() {
        return Ok(tool_result(reply.status, &reply.body));
    }
    Ok(tool_result(
        reply.status,
        &json!({"status": reply.status, "body": reply.body}),
    ))
}

async fn call_tool(san: &SanMateo, token: &str, params: &Value) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| bad_params("params.name is required"))?;
    let args = match params.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(bad_params("params.arguments must be an object")),
    };
    let call = match name {
        "proxy" => return proxy_tool(san, token, &args, params).await,
        "grant_get" => Call {
            method: "GET".to_owned(),
            uri: "/grant".to_owned(),
            headers: Vec::new(),
            body: None,
        },
        "grant_narrow" => Call {
            method: "POST".to_owned(),
            uri: "/grants/narrow".to_owned(),
            headers: Vec::new(),
            body: Some(Value::Object(args)),
        },
        other => return Err(bad_params(format!("unknown tool {other}"))),
    };
    let reply = run(san, token, call).await?;
    Ok(tool_result(reply.status, &reply.body))
}

fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = asked
        .filter(|v| PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": "san-mateo-grant", "version": env!("CARGO_PKG_VERSION")},
        "instructions": INSTRUCTIONS,
    })
}

const INSTRUCTIONS: &str = "Call the provider APIs of one end user through a San Mateo grant. The grant sets which integrations you can call and which of them you can write to.";

fn discover() -> Value {
    json!({
        "supportedVersions": [MODERN_VERSION],
        "capabilities": {"tools": {"listChanged": false}},
        "instructions": INSTRUCTIONS,
    })
}

/// `POST /grant/mcp`.
pub(super) async fn post_grant_mcp(
    State(san): State<SanMateo>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    if !origin_allowed(&headers, &san.config().server_url) {
        return Err(super::ApiError(Error::Forbidden(
            "the Origin is not allowed".to_owned(),
        )));
    }
    if let Some(v) = headers.get("mcp-protocol-version")
        && !v
            .to_str()
            .is_ok_and(|v| v == MODERN_VERSION || PROTOCOL_VERSIONS.contains(&v))
    {
        return Err(super::invalid("the MCP-Protocol-Version is not supported"));
    }
    let token = grant_token(&headers)?;
    // Check the token before any method, so that a wrong token gets 401.
    san.grant_view(token).await?;
    let Ok(msg) = body_json::<Value>(&body) else {
        return Ok(rpc_reply(
            &Value::Null,
            Err(rpc_error(-32700, "parse error")),
        ));
    };
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return Ok(rpc_reply(
            &Value::Null,
            Err(rpc_error(-32600, "invalid request")),
        ));
    };
    let Some(id) = msg
        .get("id")
        .cloned()
        .filter(|i| i.is_string() || i.is_number())
    else {
        return Ok(StatusCode::ACCEPTED.into_response());
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => Ok(initialize(&params)),
        "server/discover" => Ok(discover()),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools()),
        "tools/call" => call_tool(&san, token, &params).await,
        other => Err(rpc_error(-32601, format!("unknown method {other}"))),
    };
    let result = result.map(|mut r| {
        if is_modern(&headers, &params) && r.get("resultType").is_none() {
            r["resultType"] = json!("complete");
        }
        r
    });
    Ok(rpc_reply(&id, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn the_tool_list_matches_the_names() {
        let listed: Vec<String> = tools()["tools"]
            .as_array()
            .map(|t| {
                t.iter()
                    .filter_map(|t| t["name"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(listed, ["grant_get", "proxy", "grant_narrow"]);
    }

    #[test]
    fn a_proxy_call_stays_on_the_grant_route() {
        let Ok((key, call)) = proxy_call(&args(&json!({
            "integration": "a/b",
            "endpoint": "/x?y=1",
            "query": {"z": "2 3"},
            "headers": {"X-Trace": "t", "Content-Type": "text/plain"},
            "retries": 2,
        }))) else {
            panic!("the call is valid");
        };
        assert_eq!(key, "a/b");
        assert_eq!(call.uri, "/grant/proxy/a%2Fb/x?y=1&z=2+3");
        assert_eq!(call.method, "GET");
        assert!(
            call.headers
                .contains(&("san-mateo-proxy-x-trace".into(), "t".into()))
        );
        assert!(
            call.headers
                .contains(&("content-type".into(), "text/plain".into()))
        );
        assert!(call.headers.contains(&("retries".into(), "2".into())));
        for bad in [
            json!({"integration": "a", "endpoint": "x"}),
            json!({"integration": "a", "endpoint": "//evil.example.com"}),
            json!({"integration": "a", "endpoint": "/x#f"}),
            json!({"integration": "a", "endpoint": "/x", "method": "GE T"}),
            json!({"integration": "a", "endpoint": "/x", "retries": 11}),
            json!({"integration": "a", "endpoint": "/x", "query": {"a": 1}}),
            json!({"endpoint": "/x"}),
        ] {
            assert!(proxy_call(&args(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn modern_requests_and_url_capability() {
        let meta = json!({"_meta": {
            META_PROTOCOL_VERSION: MODERN_VERSION,
            META_CLIENT_CAPABILITIES: {"elicitation": {"url": {}}},
        }});
        assert!(is_modern(&HeaderMap::new(), &meta));
        assert!(declares_url_elicitation(&meta));
        assert!(!is_modern(&HeaderMap::new(), &json!({})));
        assert!(!declares_url_elicitation(&json!({"_meta": {
            META_CLIENT_CAPABILITIES: {"elicitation": {}},
        }})));
    }
}
