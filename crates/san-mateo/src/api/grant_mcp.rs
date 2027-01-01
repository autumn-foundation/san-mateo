//! The grant MCP server: `POST /grant/mcp` (MCP Streamable HTTP, JSON
//! replies, no SSE, no session).
//!
//! An agent connects with its grant token as `Authorization: Bearer`. Each
//! tool sends one request to a grant route of the REST router with the same
//! token: `GET /grant`, `/grant/proxy/{key}/{path}`, `POST /grant/check`,
//! `POST /grants/narrow`, `POST /grant/release`, `GET /grant/tree`,
//! `GET /grant/runway` and `GET /grant/approvals/{id}`. Thus a tool can do
//! only what the grant allows.
//!
//! When the end user has no connection for an integration of the grant,
//! the `proxy` tool asks the user to connect one. A client that declares
//! URL elicitation (MCP `2026-07-28`, `_meta` client capabilities) gets an
//! `InputRequiredResult` with a URL elicitation to the connect page of the
//! environment. It retries the call after the user connects. Another client
//! gets a tool error with the link. The server keeps no state between the
//! two calls, so the result has no `requestState`.
//!
//! When a grant of the chain holds a call for a person (ADR 0050), the
//! `proxy` tool asks for the approval in the same way, with the approval
//! page of the environment. The retry is the same call: the proxy finds the
//! approval by the call itself.

use std::sync::LazyLock;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Request, header};
use axum::response::Response;
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use super::grants::{GrantHolder, SenderChecked};
use super::mcp::{
    MAX_TOOL_REPLY, PROTOCOL_VERSIONS, RpcError, bad_params, opt_str, origin_allowed, rpc_error,
    seg, str_arg, tool_result,
};
use super::mcp_protocol::{self, Envelope};
use super::tool_router::ToolRouter;
use super::{ApiResult, object};
use crate::caller::ERROR_HEADER;
use crate::error::Error;
use crate::purpose::{
    CallPurpose, GOAL_DESCRIPTION, INTENT_DESCRIPTION, MAX_GOAL_CHARS, MAX_INTENT_CHARS,
};
use crate::service::SanMateo;

/// The `grant_approval` tool (ADR 0050).
fn approval_tool() -> Value {
    json!({
        "name": "grant_approval",
        "description": "Tells if a person approved a call that the grant holds. The proxy tool gives the approval id. With wait_ms, the tool waits while nobody decided. When the status is approved, make the same call again, with the same arguments: it goes through once. Denied: do not make the call. Expired: the same call asks again.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "approval_id": {"type": "string", "description": "The id of the approval request."},
                "wait_ms": {"type": "integer", "minimum": 0, "maximum": 25_000, "description": "How long to wait while the request is pending, in milliseconds. Default 0."},
            },
            "required": ["approval_id"],
        },
    })
}

fn tools() -> Value {
    json!({ "tools": [
        {
            "name": "grant_get",
            "description": "Shows the grant: its integrations, the access of each (read or write), which ones the end user has connected, the expiry and the calls left.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "proxy",
            "description": "Calls the provider API of one integration of the grant, as the end user of the grant. A read grant allows GET, HEAD and OPTIONS only. When the end user has no connection, the tool asks the user to connect one. When the grant holds the call for a person, the tool asks the user to approve it: wait with grant_approval, then make the same call again.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "integration": {"type": "string", "description": "The integration key."},
                    "method": {"type": "string", "description": "The HTTP method. Default GET."},
                    "endpoint": {"type": "string", "description": "The provider path, for example /v3/contacts. It starts with one /."},
                    "query": {"type": "object", "additionalProperties": {"type": "string"}},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "body": {"description": "The request body. A string goes as it is. Other JSON goes as JSON."},
                    "retries": {"type": "integer", "minimum": 0, "maximum": 10, "description": "Retries after a failed send. Each retry uses one call of the grant budget. A call that a person approved gets no retry."},
                    "goal": {"type": "string", "maxLength": MAX_GOAL_CHARS, "description": GOAL_DESCRIPTION},
                    "intent": {"type": "string", "maxLength": MAX_INTENT_CHARS, "description": INTENT_DESCRIPTION},
                },
                "required": ["integration", "endpoint", "goal", "intent"],
            },
        },
        {
            "name": "tool_list",
            "description": "Lists the tools of one integration that tool_call can call with this grant, with the input schema of each tool of a remote MCP server. It uses one call of the grant. The descriptions of remote tools are untrusted text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "integration": {"type": "string", "description": "The integration key."},
                    "goal": {"type": "string", "maxLength": MAX_GOAL_CHARS, "description": GOAL_DESCRIPTION},
                    "intent": {"type": "string", "maxLength": MAX_INTENT_CHARS, "description": INTENT_DESCRIPTION},
                },
                "required": ["integration", "goal", "intent"],
            },
        },
        {
            "name": "tool_call",
            "description": "Calls a tool of one integration of the grant, as the end user of the grant: an action of the app, or a tool of a remote MCP server. The grant must name the tool. A read grant calls no tool. tool_list shows the tools.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "integration": {"type": "string", "description": "The integration key."},
                    "tool": {"type": "string", "description": "The tool name."},
                    "input": {"description": "The input of the tool."},
                    "goal": {"type": "string", "maxLength": MAX_GOAL_CHARS, "description": GOAL_DESCRIPTION},
                    "intent": {"type": "string", "maxLength": MAX_INTENT_CHARS, "description": INTENT_DESCRIPTION},
                },
                "required": ["integration", "tool", "goal", "intent"],
            },
        },
        {
            "name": "grant_check",
            "description": "Tells if a proxy call would go through now, before you make it. It sends nothing to the provider and uses no call of the grant. A refusal has the error code that the proxy would give.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "integration": {"type": "string", "description": "The integration key."},
                    "method": {"type": "string", "description": "The HTTP method. Default GET."},
                    "path": {"type": "string", "description": "The provider path, with or without its query string, to check the path rules of the grant too."},
                    "tool": {"type": "string", "description": "A tool name, to check a tool call instead of a proxy call."},
                    "goal": {"type": "string", "maxLength": MAX_GOAL_CHARS, "description": GOAL_DESCRIPTION},
                    "intent": {"type": "string", "maxLength": MAX_INTENT_CHARS, "description": INTENT_DESCRIPTION},
                },
                "required": ["integration"],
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
                            "properties": {
                                "key": {"type": "string"},
                                "write": {"type": "boolean"},
                                "methods": {"type": "array", "items": {"type": "string"}, "description": "The HTTP methods. Omitted: those of this grant."},
                                "paths": {"type": "array", "items": {"type": "string"}, "description": "Path patterns, for example /repos/acme/*/issues/**. Omitted: those of this grant."},
                                "tools": {"type": "array", "items": {"type": "string"}, "description": "The tools. Omitted: those of this grant."},
                                "rate": {
                                    "type": "object",
                                    "properties": {"calls": {"type": "integer", "minimum": 1}, "window_ms": {"type": "integer", "minimum": 1000}},
                                    "required": ["calls", "window_ms"],
                                },
                            },
                            "required": ["key", "write"],
                        },
                    },
                    "expires_in_ms": {"type": "integer", "minimum": 1},
                    "max_uses": {"type": "integer", "minimum": 0},
                    "require_purpose": {"type": "boolean", "description": "Refuse each call of the child with no goal or no intent."},
                },
            },
        },
        {
            "name": "grant_release",
            "description": "Ends this grant when your work is done, or with grant_id a grant that you narrowed for a sub-agent. The grants below it end too. It cannot end a grant above or beside yours. Use it so that a token you no longer need cannot be used.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant_id": {"type": "string", "description": "The id of the grant to end: this grant or one below it. Leave it out to end this grant. A null is an error."},
                },
            },
        },
        {
            "name": "grant_tree",
            "description": "Shows this grant and each grant that you or your sub-agents narrowed from it: the standing, the calls left, and the calls that the children share. A child is oversubscribed when its siblings were promised more calls than its parent has. It cannot show a grant above or beside yours.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant_id": {"type": "string", "description": "The id of the top of the tree: this grant or one below it. Default: this grant."},
                },
            },
        },
        {
            "name": "grant_runway",
            "description": "Tells when this grant stops: at the first expiry of its chain, or earlier when the calls of a grant above or of this grant run out at the call rate of a recent window. Your siblings use the calls of your parent too. Use it to pace your work, or to ask for more before the grant stops.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "grant_id": {"type": "string", "description": "The id of the grant: this grant or one below it. Default: this grant."},
                    "window_ms": {"type": "integer", "minimum": 60_000, "maximum": 604_800_000, "description": "The window of the call rate, in milliseconds. Default: one hour."},
                },
            },
        },
        approval_tool(),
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

/// Sends the inner request of a tool. Call it only after the
/// [`GrantHolder`] check of the outer request with the same token.
async fn run(tools: &ToolRouter, token: &str, call: Call) -> Result<Reply, RpcError> {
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
    let mut req = builder
        .body(body)
        .map_err(|_| bad_params("the arguments do not make a valid request"))?;
    // The outer request passed the DPoP check (ADR 0046). The inner
    // request has no proof of its own, so it carries the mark.
    req.extensions_mut().insert(SenderChecked(token.to_owned()));
    let reply = tools
        .get()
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
    // The REST route checks the texts. Here they only become headers.
    let purpose = CallPurpose {
        goal: opt_str(args, "goal").map(str::to_owned),
        intent: opt_str(args, "intent").map(str::to_owned),
    };
    headers.extend(purpose.headers());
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

/// The connect link for `key` when the grant lists it, the end user has no
/// connection, and the environment has a connect page.
async fn connect_link(
    tools: &ToolRouter,
    token: &str,
    key: &str,
) -> Result<Option<String>, RpcError> {
    let view = run(
        tools,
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
    tools: &ToolRouter,
    token: &str,
    args: &Map<String, Value>,
    env: &Envelope,
) -> Result<Value, RpcError> {
    let (key, call) = proxy_call(args)?;
    let reply = run(tools, token, call).await?;
    if reply.refusal.as_deref() == Some("unknown_provider_config")
        && let Some(url) = connect_link(tools, token, &key).await?
    {
        let message = format!("Connect your account for {key}, then retry.");
        if env.url_elicitation() {
            return Ok(json!({
                "resultType": "input_required",
                "inputRequests": {
                    format!("connect_{key}"): {
                        "method": "elicitation/create",
                        "params": {
                            "mode": "url",
                            "message": message,
                            "url": url,
                        },
                    },
                },
            }));
        }
        return Ok(tool_result(
            reply.status,
            Value::String(format!(
                "The end user has no connection for {key}. {message} Open: {url}"
            )),
        ));
    }
    if reply.refusal.as_deref() == Some("approval_pending") {
        return Ok(approval_reply(&key, &reply, env));
    }
    if reply.refusal.is_some() {
        return Ok(tool_result(reply.status, reply.body));
    }
    Ok(tool_result(
        reply.status,
        object([("status", reply.status.into()), ("body", reply.body)]),
    ))
}

/// The reply of a held call. A client with URL elicitation gets an
/// `InputRequiredResult` with the approval page, when the environment has
/// one. It retries the same call after the person decides. Another client
/// gets a tool error with the approval id and the link.
fn approval_reply(key: &str, reply: &Reply, env: &Envelope) -> Value {
    let ticket = &reply.body["error"]["approval"];
    let id = ticket["id"].as_str().unwrap_or_default();
    let message = format!("Approve this call to {key}, then retry.");
    if let Some(url) = ticket["approval_url"].as_str()
        && env.url_elicitation()
    {
        return json!({
            "resultType": "input_required",
            "inputRequests": {
                format!("approve_{id}"): {
                    "method": "elicitation/create",
                    "params": {
                        "mode": "url",
                        "message": message,
                        "url": url,
                    },
                },
            },
        });
    }
    let link = ticket["approval_url"]
        .as_str()
        .map_or_else(String::new, |u| format!(" Open: {u}"));
    tool_result(
        reply.status,
        Value::String(format!(
            "The grant holds this call until a person approves it. Approval id: {id}. Wait with grant_approval, then make the same call again.{link}"
        )),
    )
}

async fn call_tool(tools: &ToolRouter, token: &str, env: &Envelope) -> Result<Value, RpcError> {
    let params = &env.params;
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
        "proxy" => return proxy_tool(tools, token, &args, env).await,
        "grant_get" => Call {
            method: "GET".to_owned(),
            uri: "/grant".to_owned(),
            headers: Vec::new(),
            body: None,
        },
        "grant_check" => Call {
            method: "POST".to_owned(),
            uri: "/grant/check".to_owned(),
            headers: Vec::new(),
            body: Some(Value::Object(args)),
        },
        "grant_narrow" => Call {
            method: "POST".to_owned(),
            uri: "/grants/narrow".to_owned(),
            headers: Vec::new(),
            body: Some(Value::Object(args)),
        },
        "tool_list" => tool_list(&args)?,
        "tool_call" => tool_call(&args)?,
        "grant_release" => Call {
            method: "POST".to_owned(),
            uri: "/grant/release".to_owned(),
            headers: Vec::new(),
            body: Some(Value::Object(args)),
        },
        "grant_tree" => Call {
            method: "GET".to_owned(),
            uri: tree_uri(&args)?,
            headers: Vec::new(),
            body: None,
        },
        "grant_runway" => Call {
            method: "GET".to_owned(),
            uri: runway_uri(&args)?,
            headers: Vec::new(),
            body: None,
        },
        "grant_approval" => Call {
            method: "GET".to_owned(),
            uri: approval_uri(&args)?,
            headers: Vec::new(),
            body: None,
        },
        other => return Err(bad_params(format!("unknown tool {other}"))),
    };
    let reply = run(tools, token, call).await?;
    Ok(tool_result(reply.status, reply.body))
}

/// The goal and the intent of a tool call as headers. The REST route checks
/// the texts.
fn purpose_headers(args: &Map<String, Value>) -> Vec<(String, String)> {
    let purpose = CallPurpose {
        goal: opt_str(args, "goal").map(str::to_owned),
        intent: opt_str(args, "intent").map(str::to_owned),
    };
    purpose.headers().into_iter().collect()
}

/// The REST call of the `tool_list` tool.
fn tool_list(args: &Map<String, Value>) -> Result<Call, RpcError> {
    only_args(args, &["integration", "goal", "intent"])?;
    Ok(Call {
        method: "GET".to_owned(),
        uri: format!("/grant/tools/{}", seg(str_arg(args, "integration")?)),
        headers: purpose_headers(args),
        body: None,
    })
}

/// The REST call of the `tool_call` tool.
fn tool_call(args: &Map<String, Value>) -> Result<Call, RpcError> {
    only_args(args, &["integration", "tool", "input", "goal", "intent"])?;
    let key = str_arg(args, "integration")?;
    let tool = str_arg(args, "tool")?;
    Ok(Call {
        method: "POST".to_owned(),
        uri: format!("/grant/tools/{}/{}", seg(key), seg(tool)),
        headers: purpose_headers(args),
        body: Some(json!({ "input": args.get("input").cloned().unwrap_or(Value::Null) })),
    })
}

/// The URI of the `grant_tree` tool. Only an id goes into the query.
fn tree_uri(args: &Map<String, Value>) -> Result<String, RpcError> {
    only_args(args, &["grant_id"])?;
    Ok(with_query("/grant/tree", &[grant_id_arg(args)?]))
}

/// The URI of the `grant_runway` tool. Only an id and a whole number go
/// into the query.
fn runway_uri(args: &Map<String, Value>) -> Result<String, RpcError> {
    only_args(args, &["grant_id", "window_ms"])?;
    let window = match args.get("window_ms") {
        None | Some(Value::Null) => None,
        Some(w) => Some(
            w.as_u64()
                .map(|w| format!("window_ms={w}"))
                .ok_or_else(|| bad_params("window_ms must be a whole number"))?,
        ),
    };
    Ok(with_query("/grant/runway", &[grant_id_arg(args)?, window]))
}

/// The URI of the `grant_approval` tool. Only a parsed id and a whole
/// number go into the path and the query.
fn approval_uri(args: &Map<String, Value>) -> Result<String, RpcError> {
    only_args(args, &["approval_id", "wait_ms"])?;
    let id = args
        .get("approval_id")
        .and_then(Value::as_str)
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .ok_or_else(|| bad_params("approval_id must be an approval id"))?;
    let wait = match args.get("wait_ms") {
        None | Some(Value::Null) => None,
        Some(w) => Some(
            w.as_u64()
                .map(|w| format!("wait_ms={w}"))
                .ok_or_else(|| bad_params("wait_ms must be a whole number"))?,
        ),
    };
    Ok(with_query(&format!("/grant/approvals/{id}"), &[wait]))
}

/// Refuses an argument that is not in `known`.
fn only_args(args: &Map<String, Value>, known: &[&str]) -> Result<(), RpcError> {
    args.keys()
        .find(|k| !known.contains(&k.as_str()))
        .map_or(Ok(()), |name| {
            Err(bad_params(format!("unknown argument {name}")))
        })
}

/// The `grant_id=` query part of a tool, from a parsed id only.
fn grant_id_arg(args: &Map<String, Value>) -> Result<Option<String>, RpcError> {
    match args.get("grant_id") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => uuid::Uuid::parse_str(id)
            .map(|id| Some(format!("grant_id={id}")))
            .map_err(|_| bad_params("grant_id must be a grant id")),
        Some(_) => Err(bad_params("grant_id must be a string")),
    }
}

/// `path` with the query parts that are present.
fn with_query(path: &str, parts: &[Option<String>]) -> String {
    let q: Vec<&str> = parts.iter().flatten().map(String::as_str).collect();
    if q.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", q.join("&"))
    }
}

fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = asked
        .filter(|v| PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": {"tools": {"listChanged": false}},
        "serverInfo": {"name": SERVER, "version": env!("CARGO_PKG_VERSION")},
        "instructions": INSTRUCTIONS,
    })
}

/// The name of the server.
const SERVER: &str = "san-mateo-grant";

/// The JSON array of [`tools`] as text. The tools are constants, so the text
/// is made one time.
static LISTED: LazyLock<String> = LazyLock::new(|| tools()["tools"].to_string());

const INSTRUCTIONS: &str = "Call the provider APIs of one end user through a San Mateo grant. The grant sets which integrations you can call and which of them you can write to.";

/// `POST /grant/mcp`.
pub(super) async fn post_grant_mcp(
    State(san): State<SanMateo>,
    Extension(rest): Extension<ToolRouter>,
    holder: GrantHolder,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    if !origin_allowed(&headers, &san.config().server_url) {
        return Err(super::ApiError(Error::Forbidden(
            "the Origin is not allowed".to_owned(),
        )));
    }
    let token = holder.0.as_str();
    // Check the token before any method, so that a wrong token gets 401.
    san.grant_view(token).await?;
    let env = match mcp_protocol::parse(&headers, &body) {
        mcp_protocol::Parsed::Done(reply) => return Ok(reply),
        mcp_protocol::Parsed::Request(env) => env,
    };
    let result = match (env.method.as_str(), env.modern) {
        ("initialize", false) => Ok(initialize(&env.params)),
        ("ping", false) => Ok(json!({})),
        ("server/discover", _) => Ok(mcp_protocol::discover(INSTRUCTIONS)),
        ("tools/list", _) => return Ok(mcp_protocol::finish_tools(&env, SERVER, &LISTED)),
        ("tools/call", _) => call_tool(&rest, token, &env).await,
        (other, _) => Err(mcp_protocol::unknown_method(other)),
    };
    Ok(mcp_protocol::finish(&env, SERVER, result))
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
        assert_eq!(
            listed,
            [
                "grant_get",
                "proxy",
                "tool_list",
                "tool_call",
                "grant_check",
                "grant_narrow",
                "grant_release",
                "grant_tree",
                "grant_runway",
                "grant_approval"
            ]
        );
    }

    /// The description in `openapi.yaml` of `/grant/mcp` names each tool of the list.
    #[test]
    fn the_openapi_document_names_each_tool() {
        let doc = crate::api::OPENAPI_YAML;
        let start = doc.find("\n  /grant/mcp:").unwrap_or(doc.len());
        let rest = &doc[start..];
        let end = rest[1..].find("\n  /").map_or(rest.len(), |i| i + 1);
        let section = &rest[..end];
        assert!(!section.is_empty(), "the document has no /grant/mcp path");
        for tool in tools()["tools"].as_array().into_iter().flatten() {
            let name = tool["name"].as_str().unwrap_or_default();
            assert!(
                section.contains(name),
                "the /grant/mcp description does not name the tool {name}"
            );
        }
    }

    #[test]
    fn the_tree_tool_puts_only_an_id_in_the_query() {
        let id = "6f9c1d2e-0000-4000-8000-000000000001";
        assert_eq!(
            tree_uri(&args(&json!({}))).ok().as_deref(),
            Some("/grant/tree")
        );
        assert_eq!(
            tree_uri(&args(&json!({"grant_id": null}))).ok().as_deref(),
            Some("/grant/tree")
        );
        assert_eq!(
            tree_uri(&args(&json!({"grant_id": id}))).ok(),
            Some(format!("/grant/tree?grant_id={id}"))
        );
        for bad in [
            json!({"grant_id": "x&grant_id=y"}),
            json!({"grant_id": 7}),
            json!({"grant_id": id, "depth": 1}),
        ] {
            assert!(tree_uri(&args(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_runway_tool_puts_only_an_id_and_a_number_in_the_query() {
        let id = "6f9c1d2e-0000-4000-8000-000000000001";
        assert_eq!(
            runway_uri(&args(&json!({}))).ok().as_deref(),
            Some("/grant/runway")
        );
        assert_eq!(
            runway_uri(&args(&json!({"grant_id": null, "window_ms": null})))
                .ok()
                .as_deref(),
            Some("/grant/runway")
        );
        assert_eq!(
            runway_uri(&args(&json!({"grant_id": id, "window_ms": 60_000}))).ok(),
            Some(format!("/grant/runway?grant_id={id}&window_ms=60000"))
        );
        assert_eq!(
            runway_uri(&args(&json!({"window_ms": 60_000})))
                .ok()
                .as_deref(),
            Some("/grant/runway?window_ms=60000")
        );
        for bad in [
            json!({"grant_id": "x&grant_id=y"}),
            json!({"grant_id": 7}),
            json!({"window_ms": "60000"}),
            json!({"window_ms": -1}),
            json!({"window_ms": 1.5}),
            json!({"grant_id": id, "depth": 1}),
        ] {
            assert!(runway_uri(&args(&bad)).is_err(), "{bad}");
        }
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
}
