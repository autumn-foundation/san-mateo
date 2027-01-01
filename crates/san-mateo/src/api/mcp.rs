//! The management MCP server: `POST /mcp` (MCP Streamable HTTP, JSON
//! replies, no SSE).
//!
//! The tools have the names of the Nango Management MCP tools that work with
//! an environment API key. Each tool sends one request to the REST router
//! with the principal of the caller. Thus a tool needs the same scope as its
//! REST route, and `tools/list` shows only the tools that the key can call.

use std::sync::LazyLock;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, Request, header};
use axum::response::Response;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use super::tool_router::ToolRouter;
use super::{ApiResult, Caller, Env, list_reply, mcp_protocol, object, route_scope};
use crate::error::Error;
use crate::service::{Principal, SanMateo};

/// The MCP protocol versions that San Mateo accepts. The first is the
/// newest.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// The largest REST reply that a tool returns.
pub(super) const MAX_TOOL_REPLY: usize = 4 * 1024 * 1024;

/// The scope of `functions_list`, which has no REST route.
const FUNCTIONS_LIST_SCOPE: &str = "environment:integrations:list";

/// A path segment: encode `/`, `?`, `#`, `%` and spaces too.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'`')
    .add(b'{')
    .add(b'}');

pub(super) fn seg(s: &str) -> String {
    utf8_percent_encode(s, SEGMENT).to_string()
}

/// One MCP tool.
pub struct Tool {
    /// The tool name.
    pub name: &'static str,
    /// What the tool does.
    pub description: &'static str,
    /// The method and router path of the REST route that the tool calls.
    /// `None` for a tool with no route.
    pub route: Option<(&'static str, &'static str)>,
    /// The JSON schema of the arguments.
    pub schema: fn() -> Value,
}

fn obj(props: &Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required})
}

/// The tools of the server.
pub const TOOLS: &[Tool] = &[
    Tool {
        name: "providers_get",
        description: "Gets one provider of the catalog.",
        route: Some(("GET", "/providers/{name}")),
        schema: || obj(&json!({"provider": {"type": "string"}}), &["provider"]),
    },
    Tool {
        name: "connect_session_create",
        description: "Makes a connect session. The reply has the token and the connect link.",
        route: Some(("POST", "/connect/sessions")),
        schema: || {
            obj(
                &json!({
                    "end_user": {"type": "object"},
                    "organization": {"type": "object"},
                    "allowed_integrations": {"type": "array", "items": {"type": "string"}},
                    "integrations_config_defaults": {"type": "object"},
                    "tags": {"type": "object"},
                }),
                &[],
            )
        },
    },
    Tool {
        name: "integrations_list",
        description: "Lists the integrations of the environment.",
        route: Some(("GET", "/integrations")),
        schema: || obj(&json!({}), &[]),
    },
    Tool {
        name: "integrations_get",
        description: "Gets one integration. Secrets are never in the reply.",
        route: Some(("GET", "/integrations/{key}")),
        schema: || {
            obj(
                &json!({"integration_id": {"type": "string"}}),
                &["integration_id"],
            )
        },
    },
    Tool {
        name: "integrations_create",
        description: "Makes an integration.",
        route: Some(("POST", "/integrations")),
        schema: || {
            obj(
                &json!({
                    "unique_key": {"type": "string"},
                    "provider": {"type": "string"},
                    "display_name": {"type": "string"},
                    "credentials": {"type": "object"},
                    "custom": {"type": "object"},
                }),
                &["unique_key", "provider"],
            )
        },
    },
    Tool {
        name: "integrations_update",
        description: "Changes an integration.",
        route: Some(("PATCH", "/integrations/{key}")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "display_name": {"type": "string"},
                    "credentials": {"type": "object"},
                    "custom": {"type": "object"},
                }),
                &["integration_id"],
            )
        },
    },
    Tool {
        name: "integrations_delete",
        description: "Deletes an integration.",
        route: Some(("DELETE", "/integrations/{key}")),
        schema: || {
            obj(
                &json!({"integration_id": {"type": "string"}}),
                &["integration_id"],
            )
        },
    },
    Tool {
        name: "integrations_delete_impact",
        description: "Tells what a delete of an integration ends: its connections, its syncs and actions, and the live grants that lose it. It deletes nothing.",
        route: Some(("GET", "/integrations/{key}/delete-impact")),
        schema: || {
            obj(
                &json!({"integration_id": {"type": "string"}}),
                &["integration_id"],
            )
        },
    },
    Tool {
        name: "connections_list",
        description: "Lists connections. Filters: integration, connection id, end user.",
        route: Some(("GET", "/connections")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "end_user_id": {"type": "string"},
                }),
                &[],
            )
        },
    },
    Tool {
        name: "connections_health",
        description: "Lists the connections that need a reconnect, a refresh or a review, worst first. Filters: integration, idle days (0 turns the idle check off).",
        route: Some(("GET", "/health/connections")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "idle_days": {"type": "integer", "minimum": 0},
                }),
                &[],
            )
        },
    },
    Tool {
        name: "connections_check",
        description: "Asks the provider if it still accepts the credentials of a connection. The verdict is accepted, rejected, forbidden, unknown or unsupported.",
        route: Some(("POST", "/connections/{id}/check")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                }),
                &["integration_id", "connection_id"],
            )
        },
    },
    Tool {
        name: "connections_get",
        description: "Gets a connection with its credentials. Refresh tokens are not in the reply.",
        route: Some(("GET", "/connections/{id}")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "force_refresh": {"type": "boolean"},
                }),
                &["integration_id", "connection_id"],
            )
        },
    },
    Tool {
        name: "actions_trigger",
        description: "Runs an action (deprecated: use tools_call). Returns { data }.",
        route: Some(("POST", "/action/trigger")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "action_name": {"type": "string"},
                    "input": {},
                }),
                &["integration_id", "connection_id", "action_name"],
            )
        },
    },
    Tool {
        name: "tools_call",
        description: "Calls a tool (an action) of an integration for a connection.",
        route: Some(("POST", "/connections/{id}/tools/{name}/calls")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "tool_name": {"type": "string"},
                    "input": {},
                }),
                &["connection_id", "tool_name"],
            )
        },
    },
    Tool {
        name: "syncs_set_state",
        description: "Sets syncs to started or paused. Optional: one connection, named syncs.",
        route: Some(("POST", "/sync/start")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "state": {"type": "string", "enum": ["started", "paused"]},
                    "syncs": {"type": "array", "items": {"type": "string"}},
                    "connection_id": {"type": "string"},
                }),
                &["integration_id", "state"],
            )
        },
    },
    Tool {
        name: "syncs_trigger",
        description: "Runs syncs now. Optional: one connection, named syncs, a full reset.",
        route: Some(("POST", "/sync/trigger")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "syncs": {"type": "array", "items": {"type": "string"}},
                    "connection_id": {"type": "string"},
                    "reset": {"type": "boolean"},
                }),
                &["integration_id"],
            )
        },
    },
    Tool {
        name: "syncs_rehearse",
        description: "Runs a sync for one connection and tells which records it would add, update and delete. It saves nothing and sends only read calls to the provider.",
        route: Some(("POST", "/sync/rehearse")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "sync_name": {"type": "string"},
                    "reset": {"type": "boolean"},
                    "max_calls": {"type": "integer", "minimum": 1, "maximum": 1000},
                }),
                &["integration_id", "connection_id", "sync_name"],
            )
        },
    },
    Tool {
        name: "functions_list",
        description: "Lists the syncs and actions (tools) of the server, by integration.",
        route: None,
        schema: || obj(&json!({"integration_id": {"type": "string"}}), &[]),
    },
    Tool {
        name: "proxy_request",
        description: "Sends a request to the provider API with the auth of a connection.",
        route: Some(("ANY", "/proxy/{*path}")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                    "endpoint": {"type": "string"},
                    "query": {"type": "object", "additionalProperties": {"type": "string"}},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {},
                    "base_url_override": {"type": "string"},
                    "retries": {"type": "integer", "minimum": 0, "maximum": 5},
                }),
                &["integration_id", "connection_id", "endpoint"],
            )
        },
    },
    Tool {
        name: "proxy_explain",
        description: "Shows what proxy_request would send: the upstream URL, the headers and their origin, the host check, the refresh and the retries. It sends nothing. Credential values are REDACTED.",
        route: Some(("ANY", "/explain/proxy/{*path}")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "connection_id": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                    "endpoint": {"type": "string"},
                    "query": {"type": "object", "additionalProperties": {"type": "string"}},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "data": {},
                    "base_url_override": {"type": "string"},
                    "retries": {"type": "integer", "minimum": 0, "maximum": 5},
                }),
                &["integration_id", "connection_id", "endpoint"],
            )
        },
    },
    Tool {
        name: "webhook_explain",
        description: "Shows what San Mateo would do with an inbound provider webhook: the signature facts, the URL check, the connections, the event type and the handlers. It forwards nothing. Give the raw body and the headers of the provider.",
        route: Some(("POST", "/explain/webhook/{key}")),
        schema: || {
            obj(
                &json!({
                    "integration_id": {"type": "string"},
                    "body": {"type": "string"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "query": {"type": "object", "additionalProperties": {"type": "string"}},
                }),
                &["integration_id", "body"],
            )
        },
    },
];

/// Returns the scope that a tool needs: the scope of its REST route.
#[must_use]
pub fn tool_scope(tool: &Tool) -> &'static str {
    tool.route.map_or(FUNCTIONS_LIST_SCOPE, |(m, p)| {
        let method = Method::from_bytes(m.as_bytes()).unwrap_or(Method::GET);
        route_scope(&method, p).unwrap_or(crate::scopes::FULL_ACCESS)
    })
}

/// A JSON-RPC error.
pub(super) struct RpcError {
    pub(super) code: i64,
    pub(super) message: String,
    pub(super) data: Option<Value>,
}

pub(super) fn rpc_error(code: i64, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
        data: None,
    }
}

pub(super) fn bad_params(message: impl Into<String>) -> RpcError {
    rpc_error(-32602, message)
}

pub(super) fn str_arg<'a>(args: &'a Map<String, Value>, name: &str) -> Result<&'a str, RpcError> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad_params(format!("the argument {name} is required")))
}

pub(super) fn opt_str<'a>(args: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// One REST request that a tool makes.
struct Call {
    method: &'static str,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Option<Value>,
}

impl Call {
    fn new(method: &'static str, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
        }
    }
}

/// Copies the listed arguments that are present into a JSON object.
fn pick(args: &Map<String, Value>, names: &[&str]) -> Value {
    Value::Object(
        names
            .iter()
            .filter_map(|n| args.get(*n).map(|v| ((*n).to_owned(), v.clone())))
            .collect(),
    )
}

fn sync_body(args: &Map<String, Value>) -> Result<Value, RpcError> {
    let mut body = json!({"provider_config_key": str_arg(args, "integration_id")?});
    if let Some(s) = args.get("syncs") {
        body["syncs"] = s.clone();
    }
    if let Some(c) = opt_str(args, "connection_id") {
        body["connection_id"] = json!(c);
    }
    Ok(body)
}

/// Returns the REST request of a tool call.
fn plan(name: &str, args: &Map<String, Value>) -> Result<Call, RpcError> {
    Ok(match name {
        "providers_get" => Call::new(
            "GET",
            format!("/providers/{}", seg(str_arg(args, "provider")?)),
        ),
        "connect_session_create" => Call {
            body: Some(pick(
                args,
                &[
                    "end_user",
                    "organization",
                    "allowed_integrations",
                    "integrations_config_defaults",
                    "tags",
                ],
            )),
            ..Call::new("POST", "/connect/sessions")
        },
        "integrations_list" => Call::new("GET", "/integrations"),
        "integrations_get" => Call::new(
            "GET",
            format!("/integrations/{}", seg(str_arg(args, "integration_id")?)),
        ),
        "integrations_create" => Call {
            body: Some(pick(
                args,
                &[
                    "unique_key",
                    "provider",
                    "display_name",
                    "credentials",
                    "custom",
                ],
            )),
            ..Call::new("POST", "/integrations")
        },
        "integrations_update" => Call {
            body: Some(pick(args, &["display_name", "credentials", "custom"])),
            ..Call::new(
                "PATCH",
                format!("/integrations/{}", seg(str_arg(args, "integration_id")?)),
            )
        },
        "integrations_delete" => Call::new(
            "DELETE",
            format!("/integrations/{}", seg(str_arg(args, "integration_id")?)),
        ),
        "integrations_delete_impact" => Call::new(
            "GET",
            format!(
                "/integrations/{}/delete-impact",
                seg(str_arg(args, "integration_id")?)
            ),
        ),
        "connections_list" => Call {
            query: [
                ("integration_id", "provider_config_key"),
                ("connection_id", "connection_id"),
                ("end_user_id", "end_user_id"),
            ]
            .iter()
            .filter_map(|(a, q)| opt_str(args, a).map(|v| ((*q).to_owned(), v.to_owned())))
            .collect(),
            ..Call::new("GET", "/connections")
        },
        "connections_health" => {
            let mut query: Vec<(String, String)> = opt_str(args, "integration_id")
                .map(|v| ("provider_config_key".to_owned(), v.to_owned()))
                .into_iter()
                .collect();
            if let Some(d) = args.get("idle_days").and_then(Value::as_u64) {
                query.push(("idle_days".to_owned(), d.to_string()));
            }
            Call {
                query,
                ..Call::new("GET", "/health/connections")
            }
        }
        "connections_get" => {
            let mut query = vec![(
                "provider_config_key".to_owned(),
                str_arg(args, "integration_id")?.to_owned(),
            )];
            if args.get("force_refresh").and_then(Value::as_bool) == Some(true) {
                query.push(("force_refresh".to_owned(), "true".to_owned()));
            }
            Call {
                query,
                ..Call::new(
                    "GET",
                    format!("/connections/{}", seg(str_arg(args, "connection_id")?)),
                )
            }
        }
        _ => return plan_run(name, args),
    })
}

fn connection_headers(args: &Map<String, Value>) -> Result<Vec<(String, String)>, RpcError> {
    Ok(vec![
        (
            "connection-id".to_owned(),
            str_arg(args, "connection_id")?.to_owned(),
        ),
        (
            "provider-config-key".to_owned(),
            str_arg(args, "integration_id")?.to_owned(),
        ),
    ])
}

/// The plans of the tools that run functions, syncs, checks and the proxy.
fn plan_run(name: &str, args: &Map<String, Value>) -> Result<Call, RpcError> {
    Ok(match name {
        "actions_trigger" => Call {
            headers: connection_headers(args)?,
            body: Some(json!({
                "action_name": str_arg(args, "action_name")?,
                "input": args.get("input").cloned().unwrap_or(Value::Null),
            })),
            ..Call::new("POST", "/action/trigger")
        },
        "tools_call" => Call {
            headers: opt_str(args, "integration_id")
                .map(|k| vec![("provider-config-key".to_owned(), k.to_owned())])
                .unwrap_or_default(),
            body: Some(json!({"input": args.get("input").cloned().unwrap_or(Value::Null)})),
            ..Call::new(
                "POST",
                format!(
                    "/connections/{}/tools/{}/calls",
                    seg(str_arg(args, "connection_id")?),
                    seg(str_arg(args, "tool_name")?)
                ),
            )
        },
        "syncs_set_state" => {
            let path = match str_arg(args, "state")? {
                "started" => "/sync/start",
                "paused" => "/sync/pause",
                _ => return Err(bad_params("state must be started or paused")),
            };
            Call {
                body: Some(sync_body(args)?),
                ..Call::new("POST", path)
            }
        }
        "syncs_trigger" => {
            let mut body = sync_body(args)?;
            if args.get("reset").and_then(Value::as_bool) == Some(true) {
                body["opts"] = json!({"reset": true});
            }
            Call {
                body: Some(body),
                ..Call::new("POST", "/sync/trigger")
            }
        }
        "syncs_rehearse" => {
            let mut body = json!({
                "provider_config_key": str_arg(args, "integration_id")?,
                "connection_id": str_arg(args, "connection_id")?,
                "sync_name": str_arg(args, "sync_name")?,
            });
            for name in ["reset", "max_calls"] {
                if let Some(v) = args.get(name) {
                    body[name] = v.clone();
                }
            }
            Call {
                body: Some(body),
                ..Call::new("POST", "/sync/rehearse")
            }
        }
        "connections_check" => Call {
            query: vec![(
                "provider_config_key".to_owned(),
                str_arg(args, "integration_id")?.to_owned(),
            )],
            ..Call::new(
                "POST",
                format!(
                    "/connections/{}/check",
                    seg(str_arg(args, "connection_id")?)
                ),
            )
        },
        "proxy_request" => proxy_call(args, connection_headers(args)?, "/proxy")?,
        "proxy_explain" => proxy_call(args, connection_headers(args)?, "/explain/proxy")?,
        "webhook_explain" => webhook_call(args)?,
        _ => return Err(bad_params(format!("unknown tool {name}"))),
    })
}

/// The call of the `webhook_explain` tool. The body goes as is: a
/// signature is over the raw bytes.
fn webhook_call(args: &Map<String, Value>) -> Result<Call, RpcError> {
    let strings = |name: &str| -> Vec<(String, String)> {
        match args.get(name) {
            Some(Value::Object(m)) => m
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                .collect(),
            _ => Vec::new(),
        }
    };
    Ok(Call {
        query: strings("query"),
        headers: strings("headers"),
        body: Some(Value::String(str_arg(args, "body")?.to_owned())),
        ..Call::new(
            "POST",
            format!("/explain/webhook/{}", seg(str_arg(args, "integration_id")?)),
        )
    })
}

fn proxy_call(
    args: &Map<String, Value>,
    mut headers: Vec<(String, String)>,
    prefix: &str,
) -> Result<Call, RpcError> {
    let method = match opt_str(args, "method")
        .unwrap_or("GET")
        .to_ascii_uppercase()
        .as_str()
    {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        other => return Err(bad_params(format!("the method {other} is not allowed"))),
    };
    let endpoint = str_arg(args, "endpoint")?;
    let (path, query) = endpoint.split_once('?').unwrap_or((endpoint, ""));
    // Each segment is encoded, so the endpoint stays under the prefix.
    let segments: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s == "." || s == ".." {
                Err(bad_params("the endpoint must not have dot segments"))
            } else {
                Ok(seg(s))
            }
        })
        .collect::<Result<_, _>>()?;
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    if let Some(Value::Object(q)) = args.get("query") {
        for (k, v) in q {
            let v = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
            pairs.push((k.clone(), v));
        }
    }
    if let Some(Value::Object(h)) = args.get("headers") {
        for (k, v) in h {
            if let Some(v) = v.as_str() {
                headers.push((
                    format!("san-mateo-proxy-{}", k.to_ascii_lowercase()),
                    v.to_owned(),
                ));
            }
        }
    }
    if let Some(b) = opt_str(args, "base_url_override") {
        headers.push(("base-url-override".to_owned(), b.to_owned()));
    }
    if let Some(r) = args.get("retries").and_then(Value::as_u64) {
        headers.push(("retries".to_owned(), r.min(5).to_string()));
    }
    Ok(Call {
        method,
        path: format!("{prefix}/{}", segments.join("/")),
        query: pairs,
        headers,
        body: args.get("data").cloned(),
    })
}

/// Sends a tool call to the REST router as the caller.
async fn run(
    tools: &ToolRouter,
    principal: &Principal,
    call: Call,
) -> Result<(u16, Bytes), RpcError> {
    let mut uri = call.path;
    if !call.query.is_empty() {
        uri.push('?');
        uri.push_str(
            &url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(call.query.iter())
                .finish(),
        );
    }
    let mut builder = Request::builder().method(call.method).uri(uri);
    for (k, v) in &call.headers {
        builder = builder.header(k, v);
    }
    let body = match call.body {
        Some(Value::String(s)) => Body::from(s),
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = builder
        .body(body)
        .map_err(|_| bad_params("the arguments do not make a valid request"))?;
    // The inner request runs as the caller, with the same scopes.
    req.extensions_mut().insert(principal.clone());
    let reply = tools
        .get()
        .oneshot(req)
        .await
        .map_err(|_| rpc_error(-32603, "the tool call failed"))?;
    let status = reply.status().as_u16();
    let bytes = axum::body::to_bytes(reply.into_body(), MAX_TOOL_REPLY)
        .await
        .map_err(|_| rpc_error(-32603, "the tool reply is too large"))?;
    Ok((status, bytes))
}

fn functions_list(san: &SanMateo, args: &Map<String, Value>) -> Value {
    let only = opt_str(args, "integration_id");
    let keep = |i: &str| only.is_none_or(|o| o == i);
    let mut out: Vec<Value> = san
        .registry()
        .syncs()
        .iter()
        .map(|s| s.spec())
        .filter(|s| keep(&s.integration))
        .map(|s| json!({"type": "sync", "name": s.name, "integration_id": s.integration, "models": s.models, "auto_start": s.auto_start}))
        .collect();
    out.extend(
        san.registry()
            .actions()
            .iter()
            .map(|a| a.spec())
            .filter(|a| keep(&a.integration))
            .map(|a| json!({"type": "action", "name": a.name, "integration_id": a.integration})),
    );
    list_reply("functions", out)
}

async fn call_tool(
    san: &SanMateo,
    tools: &ToolRouter,
    principal: &Principal,
    params: &Value,
) -> Result<Value, RpcError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| bad_params("params.name is required"))?;
    let tool = TOOLS
        .iter()
        .find(|t| t.name == name)
        .ok_or_else(|| bad_params(format!("unknown tool {name}")))?;
    let args = match params.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(bad_params("params.arguments must be an object")),
    };
    // The REST route checks the scope again. This check keeps a tool with
    // no route inside the scopes too.
    if principal.scopes.require(tool_scope(tool)).is_err() {
        return Ok(tool_result(
            403,
            json!({"error": {"code": "forbidden", "message": format!("the key has no {} scope", tool_scope(tool))}}),
        ));
    }
    if tool.route.is_none() {
        return Ok(tool_result(200, functions_list(san, &args)));
    }
    let (status, body) = run(tools, principal, plan(name, &args)?).await?;
    let value = serde_json::from_slice::<Value>(&body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
    Ok(tool_result(status, value))
}

/// An MCP tool result. A REST error is a tool error (`isError`), not a
/// protocol error, so that the model can read it. The value moves into the
/// result: it can be a large provider reply.
pub(super) fn tool_result(status: u16, value: Value) -> Value {
    let (text, structured) = match value {
        Value::String(s) => (s, None),
        v => (v.to_string(), v.is_object().then_some(v)),
    };
    let text = object([("type", "text".into()), ("text", text.into())]);
    let mut r = object([
        ("content", Value::Array(vec![text])),
        ("isError", (!(200..300).contains(&status)).into()),
    ]);
    if let Some(v) = structured {
        r["structuredContent"] = v;
    }
    r
}

/// The name of the server.
const SERVER: &str = "san-mateo";

const INSTRUCTIONS: &str = "Manage the San Mateo integrations, connections, syncs and tools of one environment. Each tool needs the scope of its REST route.";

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

/// The scope and the JSON text of each tool in `tools/list`. The tools are
/// constants, so the text is made one time.
static LISTED: LazyLock<Vec<(&'static str, String)>> = LazyLock::new(|| {
    TOOLS
        .iter()
        .map(|t| {
            let tool =
                json!({"name": t.name, "description": t.description, "inputSchema": (t.schema)()});
            (tool_scope(t), tool.to_string())
        })
        .collect()
});

/// The JSON array of the tools that the principal can call.
fn list_tools(principal: &Principal) -> String {
    let tools: Vec<&str> = LISTED
        .iter()
        .filter(|(scope, _)| principal.scopes.require(scope).is_ok())
        .map(|(_, text)| text.as_str())
        .collect();
    format!("[{}]", tools.join(","))
}

/// Checks the `Origin` header, as the MCP spec tells. A browser request from
/// a page on another origin is refused (DNS rebinding).
pub(super) fn origin_allowed(headers: &HeaderMap, server_url: &str) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let ours = url::Url::parse(server_url)
        .map(|u| u.origin().ascii_serialization())
        .ok();
    origin
        .to_str()
        .ok()
        .zip(ours)
        .is_some_and(|(o, ours)| o == ours)
}

/// `POST /mcp`.
pub(super) async fn post_mcp(
    Env(_env): Env,
    Caller(principal): Caller,
    State(san): State<SanMateo>,
    Extension(tools): Extension<ToolRouter>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    if !origin_allowed(&headers, &san.config().server_url) {
        return Err(super::ApiError(Error::Forbidden(
            "the Origin is not allowed".to_owned(),
        )));
    }
    let env = match mcp_protocol::parse(&headers, &body) {
        mcp_protocol::Parsed::Done(reply) => return Ok(reply),
        mcp_protocol::Parsed::Request(env) => env,
    };
    let result = match (env.method.as_str(), env.modern) {
        ("initialize", false) => Ok(initialize(&env.params)),
        ("ping", false) => Ok(json!({})),
        ("server/discover", _) => Ok(mcp_protocol::discover(INSTRUCTIONS)),
        ("tools/list", _) => {
            let tools = list_tools(&principal);
            return Ok(mcp_protocol::finish_tools(&env, SERVER, &tools));
        }
        ("tools/call", _) => call_tool(&san, &tools, &principal, &env.params).await,
        (other, _) => Err(mcp_protocol::unknown_method(other)),
    };
    Ok(mcp_protocol::finish(&env, SERVER, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_tool_has_a_route_scope_and_a_plan() {
        for t in TOOLS {
            let scope = tool_scope(t);
            assert_ne!(scope, crate::scopes::FULL_ACCESS, "{}", t.name);
            assert!(crate::scopes::Scope::parse(scope).is_ok(), "{scope}");
            assert_eq!((t.schema)()["type"], "object");
        }
        assert_eq!(
            tool_scope(TOOLS.iter().find(|t| t.name == "tools_call").unwrap()),
            "environment:tools:call"
        );
        assert!(matches!(plan("nope", &Map::new()), Err(e) if e.code == -32602));
    }

    fn args(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }

    #[test]
    fn path_values_are_one_segment() {
        let c = plan(
            "integrations_get",
            &args(json!({"integration_id": "a/../../connections"})),
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(c.path, "/integrations/a%2F..%2F..%2Fconnections");
        let c = plan(
            "proxy_request",
            &args(json!({"integration_id": "i", "connection_id": "c", "endpoint": "/v1/a b?x=1", "query": {"y": "2"}, "headers": {"X-T": "t"}, "retries": 9})),
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(c.path, "/proxy/v1/a%20b");
        assert_eq!(
            c.query,
            vec![("x".into(), "1".into()), ("y".into(), "2".into())]
        );
        assert!(
            c.headers
                .contains(&("san-mateo-proxy-x-t".into(), "t".into()))
        );
        assert!(c.headers.contains(&("retries".into(), "5".into())));
        for bad in ["/../integrations", "/a/./b"] {
            assert!(
                plan(
                    "proxy_request",
                    &args(json!({"integration_id": "i", "connection_id": "c", "endpoint": bad}))
                )
                .is_err()
            );
        }
        assert!(
            plan(
                "proxy_request",
                &args(json!({"integration_id": "i", "connection_id": "c", "endpoint": "/x", "method": "TRACE"}))
            )
            .is_err()
        );
        assert!(
            plan(
                "syncs_set_state",
                &args(json!({"integration_id": "i", "state": "x"}))
            )
            .is_err()
        );
    }

    #[test]
    fn origins_and_versions() {
        let mut h = HeaderMap::new();
        assert!(origin_allowed(&h, "https://sm.example.com"));
        h.insert(
            header::ORIGIN,
            "https://sm.example.com"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
        );
        assert!(origin_allowed(&h, "https://sm.example.com/"));
        h.insert(
            header::ORIGIN,
            "https://evil.example"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
        );
        assert!(!origin_allowed(&h, "https://sm.example.com"));
        assert_eq!(
            initialize(&json!({"protocolVersion": "2025-03-26"}))["protocolVersion"],
            "2025-03-26"
        );
        assert_eq!(
            initialize(&json!({"protocolVersion": "1999-01-01"}))["protocolVersion"],
            PROTOCOL_VERSIONS[0]
        );
        let r = tool_result(404, json!({"error": {}}));
        assert_eq!(r["isError"], true);
        assert!(r["structuredContent"].is_object());
        assert!(
            tool_result(200, json!("x"))
                .get("structuredContent")
                .is_none()
        );
    }
}
