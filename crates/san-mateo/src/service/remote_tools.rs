//! The tools of a connection: the actions of the app, and the tools of a
//! remote MCP server (ADR 0067).
//!
//! A connection with the auth mode `MCP_OAUTH2` is a sign-in to an MCP
//! server (ADR 0064). This module is a small MCP client: it lists the tools
//! of the server and calls one. It sends each message with
//! [`SanMateo::proxy`], so the token, its refresh and the host checks are
//! those of a proxy call.
//!
//! San Mateo keeps no session between two calls. It starts with the
//! handshake of the versions up to 2025-11-25. A server that refuses the
//! handshake gets the request with no handshake, as MCP 2026-07-28 needs.

use base64::Engine as _;
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{SanMateo, invalid};
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::provider::AuthMode;
use crate::proxy::{ProxyRequest, ProxyResponse};
use crate::store::ConnectionRow;

/// The version that the handshake offers.
const HANDSHAKE_VERSION: &str = "2025-06-18";
/// The versions with a handshake that a server can choose.
const HANDSHAKE_VERSIONS: [&str; 4] = ["2025-11-25", HANDSHAKE_VERSION, "2025-03-26", "2024-11-05"];
/// The version with no handshake.
const STATELESS_VERSION: &str = "2026-07-28";
/// The most pages of a tool list.
const MAX_TOOL_PAGES: usize = 20;
/// The most characters of an error message of a server.
const MAX_MESSAGE_CHARS: usize = 300;

/// Where a tool runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolSource {
    /// An action of the app ([`crate::ActionFunction`]).
    Action,
    /// A tool of the remote MCP server of the connection.
    Mcp,
}

/// A tool that a connection can call.
///
/// For [`ToolSource::Mcp`], each text and schema comes from the MCP server.
/// It is untrusted: a server can write instructions for a model in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionTool {
    /// The name.
    pub name: String,
    /// Where the tool runs.
    pub source: ToolSource,
    /// The name to show. An action has none.
    pub title: Option<String>,
    /// What the tool does. An action has none.
    pub description: Option<String>,
    /// The JSON schema of the input. An action has none.
    pub input_schema: Option<Value>,
    /// The JSON schema of the output.
    pub output_schema: Option<Value>,
    /// The hints of the server, for example `readOnlyHint`. San Mateo does
    /// not trust them: each tool counts as a call that can change something.
    pub annotations: Option<Value>,
}

impl ConnectionTool {
    const fn action(name: String) -> Self {
        Self {
            name,
            source: ToolSource::Action,
            title: None,
            description: None,
            input_schema: None,
            output_schema: None,
            annotations: None,
        }
    }

    /// Reads one item of a `tools/list` result. `None` for an item with no
    /// name.
    fn of_server(item: &mut Value) -> Option<Self> {
        let text = |v: Value| match v {
            Value::String(s) => Some(s),
            _ => None,
        };
        let mut take = |field: &str| {
            item.get_mut(field)
                .map(Value::take)
                .filter(|v| !v.is_null())
        };
        Some(Self {
            name: take("name").and_then(text)?,
            source: ToolSource::Mcp,
            title: take("title").and_then(text),
            description: take("description").and_then(text),
            input_schema: take("inputSchema"),
            output_schema: take("outputSchema"),
            annotations: take("annotations"),
        })
    }
}

/// The error of a failed MCP request. A `status` below 500 tells the caller
/// that the same call fails again.
fn request_error(status: u16, message: impl Into<String>) -> Error {
    Error::Provider {
        code: "mcp_request_failed",
        status: Some(status),
        message: message.into(),
    }
}

/// How to talk to the server of one connection.
enum Era {
    /// After a handshake: the version, and the session when the server has
    /// one.
    Handshake {
        version: String,
        session: Option<String>,
    },
    /// Each request carries its version.
    Stateless,
}

/// One conversation with an MCP server.
struct McpClient<'a> {
    san: &'a SanMateo,
    env: &'a str,
    key: &'a ConnectionKey,
    era: Era,
    last_id: u64,
}

impl<'a> McpClient<'a> {
    /// Does the handshake, or finds that the server has none.
    async fn open(san: &'a SanMateo, env: &'a str, key: &'a ConnectionKey) -> Result<Self> {
        let hello = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": HANDSHAKE_VERSION,
                "capabilities": {},
                "clientInfo": client_info(),
            },
        });
        let reply = san.proxy(env, key, message(&hello)).await?;
        let mut client = Self {
            san,
            env,
            key,
            era: Era::Stateless,
            last_id: 1,
        };
        let version = match result_of(&reply, 1) {
            Ok(result) => result
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            // These do not tell that the server has no handshake.
            Err(e) if matches!(reply.status, 401 | 403 | 408 | 429 | 500..) => return Err(e),
            Err(_) => return Ok(client),
        };
        if !HANDSHAKE_VERSIONS.contains(&version.as_str()) {
            return Err(request_error(
                reply.status,
                "the MCP server chose a protocol version that San Mateo does not have",
            ));
        }
        let session = header(&reply, "mcp-session-id").map(str::to_owned);
        client.era = Era::Handshake { version, session };
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let request = client.with_era(message(&ready), "notifications/initialized", None);
        san.proxy(env, key, request).await?;
        Ok(client)
    }

    /// Adds the headers of the era.
    fn with_era(&self, request: ProxyRequest, method: &str, name: Option<&str>) -> ProxyRequest {
        match &self.era {
            Era::Handshake { version, session } => {
                let request = request.header("mcp-protocol-version", version);
                match session {
                    Some(id) => request.header("mcp-session-id", id),
                    None => request,
                }
            }
            Era::Stateless => {
                let request = request
                    .header("mcp-protocol-version", STATELESS_VERSION)
                    .header("mcp-method", method);
                match name {
                    Some(name) => request.header("mcp-name", header_text(name)),
                    None => request,
                }
            }
        }
    }

    /// Sends one request, one time only, and returns its result.
    async fn request(
        &mut self,
        method: &str,
        mut params: Map<String, Value>,
        name: Option<&str>,
    ) -> Result<Value> {
        self.last_id += 1;
        let id = self.last_id;
        if matches!(self.era, Era::Stateless) {
            params.insert(
                "_meta".to_owned(),
                json!({
                    "io.modelcontextprotocol/protocolVersion": STATELESS_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": client_info(),
                }),
            );
        }
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let request = self.with_era(message(&body), method, name);
        let reply = self.san.proxy(self.env, self.key, request).await?;
        let result = result_of(&reply, id)?;
        // San Mateo declares no client capability, so a server must not ask.
        if result.get("resultType").and_then(Value::as_str) == Some("input_required") {
            return Err(request_error(
                reply.status,
                "the MCP server asks for more input, which San Mateo cannot give",
            ));
        }
        Ok(result)
    }

    /// Ends the session of the server, in the background. The result of the
    /// call does not depend on it.
    fn close(self) {
        let Era::Handshake {
            session: Some(_), ..
        } = self.era
        else {
            return;
        };
        let request = self.with_era(ProxyRequest::new("DELETE", "/"), "", None);
        let (san, env, key) = (self.san.clone(), self.env.to_owned(), self.key.clone());
        self.san.spawn_tracked(async move {
            if let Err(e) = san.proxy(&env, &key, request).await {
                tracing::debug!(code = e.code(), "an MCP session was not ended");
            }
        });
    }
}

fn client_info() -> Value {
    json!({"name": "san-mateo", "version": env!("CARGO_PKG_VERSION")})
}

/// The proxy request of one JSON-RPC message. It has no retry: a tool can
/// change something.
fn message(body: &Value) -> ProxyRequest {
    ProxyRequest::new("POST", "/")
        .header("accept", "application/json, text/event-stream")
        .json(body)
}

fn header<'r>(reply: &'r ProxyResponse, name: &str) -> Option<&'r str> {
    reply
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// The form of `name` in a header: plain visible ASCII, else the Base64 form
/// of MCP 2026-07-28.
fn header_text(name: &str) -> String {
    if name.bytes().all(|b| b.is_ascii_graphic()) && !name.starts_with("=?") {
        return name.to_owned();
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(name);
    format!("=?base64?{encoded}?=")
}

/// The data of each event of an event stream.
fn stream_data(text: &str) -> Vec<String> {
    let mut events = Vec::new();
    let mut data: Vec<&str> = Vec::new();
    for line in text.lines().chain([""]) {
        if line.is_empty() {
            if !data.is_empty() {
                events.push(data.join("\n"));
                data.clear();
            }
        } else if let Some(value) = line.strip_prefix("data:") {
            data.push(value.strip_prefix(' ').unwrap_or(value));
        }
    }
    events
}

/// The JSON-RPC response with `id`, from a JSON body or an event stream.
fn response_of(reply: &ProxyResponse, id: u64) -> Option<Value> {
    let is_response = |m: &Value| {
        m.get("id").and_then(Value::as_u64) == Some(id)
            && (m.get("result").is_some() || m.get("error").is_some())
    };
    let is_stream = header(reply, "content-type").is_some_and(|t| {
        t.trim_start()
            .to_ascii_lowercase()
            .starts_with("text/event-stream")
    });
    if is_stream {
        let text = String::from_utf8_lossy(&reply.body);
        return stream_data(&text)
            .iter()
            .filter_map(|d| serde_json::from_str::<Value>(d).ok())
            .find(is_response);
    }
    reply.json::<Value>().ok().filter(is_response)
}

/// The result of the request `id`, or the error of the server.
fn result_of(reply: &ProxyResponse, id: u64) -> Result<Value> {
    let ok = (200..300).contains(&reply.status);
    let mut response = response_of(reply, id);
    if ok && let Some(result) = response.as_mut().and_then(|r| r.get_mut("result")) {
        return Ok(result.take());
    }
    let text = response
        .as_ref()
        .and_then(|r| r["error"]["message"].as_str())
        .map(|m| {
            m.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_MESSAGE_CHARS)
                .collect::<String>()
        });
    Err(request_error(
        reply.status,
        match text {
            Some(text) => format!("the MCP server gave an error: {text}"),
            None if ok => "the MCP server gave no JSON-RPC reply".to_owned(),
            None => format!("the MCP server gave HTTP {}", reply.status),
        },
    ))
}

impl SanMateo {
    /// Whether `provider` is a remote MCP server: its proxy takes MCP
    /// messages, which name a tool in the body.
    pub(super) fn is_tool_server(&self, provider: &str) -> bool {
        self.catalog()
            .require(provider)
            .is_ok_and(|p| p.auth_mode == AuthMode::McpOAuth2)
    }

    /// Runs a tool of a connection: the action of the app with this name,
    /// else the tool of the remote MCP server of the connection.
    pub(super) async fn run_tool(
        &self,
        env: &str,
        key: &ConnectionKey,
        tool: &str,
        input: Value,
    ) -> Result<Value> {
        let registered = self
            .registry()
            .get_action(&key.provider_config_key, tool)
            .is_some();
        let remote = !registered
            && match self.connection_row(env, key).await {
                Ok(row) => self.is_tool_server(&row.provider),
                Err(Error::UnknownConnection(_)) => false,
                Err(e) => return Err(e),
            };
        if !remote {
            return self.run_action(env, key, tool, input).await;
        }
        let arguments = match input {
            Value::Null => json!({}),
            Value::Object(_) => input,
            _ => {
                return Err(invalid(
                    "the input of an MCP tool must be an object".to_owned(),
                ));
            }
        };
        let mut client = McpClient::open(self, env, key).await?;
        let params = Map::from_iter([
            ("name".to_owned(), json!(tool)),
            ("arguments".to_owned(), arguments),
        ]);
        let result = client.request("tools/call", params, Some(tool)).await;
        client.close();
        result
    }

    /// Lists the tools of a connection: the actions of the app for its
    /// integration, then the tools of its remote MCP server, if it is one.
    /// These are the names that [`SanMateo::call_tool`] takes and that the
    /// `tools` rule of a grant can name (ADR 0067). An action hides the tool
    /// of the server with the same name, because a call runs the action.
    ///
    /// When `provider_config_key` is `None`, the connection id must match
    /// exactly one connection in the environment.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownConnection`], [`Error::AmbiguousConnection`], and for
    /// an MCP server the errors of [`SanMateo::proxy`] and
    /// [`Error::Provider`] with the code `mcp_request_failed`.
    pub async fn connection_tools(
        &self,
        env: &str,
        connection_id: &str,
        provider_config_key: Option<&str>,
    ) -> Result<Vec<ConnectionTool>> {
        let key = self
            .resolve_connection_key(env, connection_id, provider_config_key)
            .await?;
        let row = self.connection_row(env, &key).await?;
        self.tools_of(&row).await
    }

    /// The tools of the connection `row`.
    pub(super) async fn tools_of(&self, row: &ConnectionRow) -> Result<Vec<ConnectionTool>> {
        let mut tools: Vec<ConnectionTool> = self
            .registry()
            .actions()
            .iter()
            .map(|a| a.spec())
            .filter(|s| s.integration == row.provider_config_key)
            .map(|s| ConnectionTool::action(s.name))
            .collect();
        if !self.is_tool_server(&row.provider) {
            return Ok(tools);
        }
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        let mut client = McpClient::open(self, &row.environment, &key).await?;
        let remote = remote_tools(&mut client).await;
        client.close();
        for tool in remote? {
            if tools.iter().all(|t| t.name != tool.name) {
                tools.push(tool);
            }
        }
        Ok(tools)
    }
}

/// Reads each page of the tool list of a server.
async fn remote_tools(client: &mut McpClient<'_>) -> Result<Vec<ConnectionTool>> {
    let mut tools = Vec::new();
    let mut params = Map::new();
    for _ in 0..MAX_TOOL_PAGES {
        let mut page = client.request("tools/list", params, None).await?;
        if let Some(items) = page.get_mut("tools").and_then(Value::as_array_mut) {
            tools.extend(items.iter_mut().filter_map(ConnectionTool::of_server));
        }
        let Some(cursor) = page.get("nextCursor").filter(|c| c.is_string()) else {
            return Ok(tools);
        };
        params = Map::from_iter([("cursor".to_owned(), cursor.clone())]);
    }
    Err(request_error(
        200,
        format!("the MCP server has more than {MAX_TOOL_PAGES} pages of tools"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_holds_each_tool_name() {
        assert_eq!(header_text("create-issue"), "create-issue");
        assert_eq!(header_text("a b"), "=?base64?YSBi?=");
        // A plain name that looks encoded would decode to another name.
        assert_eq!(header_text("=?x"), "=?base64?PT94?=");
    }

    #[test]
    fn stream_data_joins_lines_and_ends_with_the_text() {
        assert_eq!(
            stream_data("id: 1\ndata:a\ndata:  b\n\n:c\n\ndata: z"),
            ["a\n b", "z"]
        );
        assert!(stream_data("").is_empty());
    }
}
