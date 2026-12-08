//! A harvest-agent tool that calls a provider through a San Mateo grant, for
//! the end user of the run. See ADR 0020.
//!
//! The run names its end user in `AgentTask::principal` (or
//! `AgentOp::acting_for` for a durable agent). [`GrantTool`] asks the app
//! for the grant of that user through a [`GrantSource`], then calls the
//! provider with a [`ProviderCaller`]. The same tool works for an embedded
//! San Mateo ([`GrantCaller`](san_mateo::caller::GrantCaller)) and a hosted
//! one ([`RemoteClient`](san_mateo::caller::RemoteClient)).
//!
//! When the user has no connection to the integration, the grant check
//! refuses the call, and the grant has a connect link. The tool then returns
//! [`AgentError::authorization_required`] with that link. The agent loop
//! parks the call on a durable wait and sends the app an
//! `AuthorizationNotice`. The app shows the link to the user. After the user
//! connects, the app calls [`answer_connected`] (or `postgres::authorize`
//! for one wait), and the same call runs again.
//!
//! The resume runs the grant check again. A false `connected` answer costs
//! one more ask, never a call without a credential.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use autumn_harvest_agent::postgres::PostgresAgents;
//! use autumn_harvest_agent::{AgentHarness, AgentTask, EndUserId, Principal};
//! use san_mateo_harvest::agent::{GrantSource, GrantTool, answer_connected};
//!
//! # async fn demo(
//! #     harness: AgentHarness,
//! #     grants: Arc<dyn GrantSource>,
//! #     pg: &PostgresAgents,
//! # ) -> autumn_harvest::error::HarvestResult<()> {
//! let harness = harness.tool(Arc::new(GrantTool::read(grants)));
//! let task = AgentTask::new("List my open issues.").principal(Principal::end_user("u-42"));
//! // Later, when San Mateo reports a new connection of u-42 to github:
//! answer_connected(pg, &EndUserId::new("u-42"), "github").await?;
//! # let _ = (harness, task);
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::Arc;

use autumn_harvest::error::HarvestResult;
use autumn_harvest_agent::postgres::{self, PostgresAgents};
use autumn_harvest_agent::{
    AgentError, AuthorizationAnswer, AuthorizationRequest, BoxFuture, EndUserId, ErrorKind,
    PendingAuthorization, Tool, ToolContext, ToolEffect,
};
use san_mateo::caller::{ProviderCaller, needs_connection};
use san_mateo::purpose::{GOAL_DESCRIPTION, INTENT_DESCRIPTION, MAX_GOAL_CHARS, MAX_INTENT_CHARS};
use san_mateo::{CallPurpose, ProxyRequest};
use serde::Deserialize;
use serde_json::{Map, Value, json};

/// The methods that a read tool may send. A read-only grant allows the same
/// set.
const READ_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// The name of the read tool.
pub const READ_TOOL: &str = "san_mateo_read";

/// The name of the write tool.
pub const WRITE_TOOL: &str = "san_mateo_call";

/// Gives the grant caller of an end user. The app holds the grant tokens.
pub trait GrantSource: Send + Sync {
    /// The caller of the grant of `end_user`. `None` means that the app
    /// holds no grant for that user, so the tool refuses the call.
    ///
    /// # Errors
    ///
    /// An error of the app, for example a failed read of its token store.
    fn caller<'a>(
        &'a self,
        end_user: &'a EndUserId,
    ) -> BoxFuture<'a, Result<Option<Arc<dyn ProviderCaller>>, AgentError>>;
}

/// A tool that calls a provider for the end user of the run.
pub struct GrantTool {
    name: String,
    description: String,
    integrations: Vec<String>,
    write: bool,
    source: Arc<dyn GrantSource>,
}

impl fmt::Debug for GrantTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantTool")
            .field("name", &self.name)
            .field("integrations", &self.integrations)
            .field("write", &self.write)
            .finish_non_exhaustive()
    }
}

impl GrantTool {
    /// A read tool, [`READ_TOOL`]. It sends `GET`, `HEAD` and `OPTIONS`
    /// only, so its effect is [`ToolEffect::ReadOnly`].
    #[must_use]
    pub fn read(source: Arc<dyn GrantSource>) -> Self {
        Self {
            name: READ_TOOL.to_owned(),
            description: "Read from a third-party API of the user, such as a CRM or a \
                          calendar, through San Mateo. The user may first need to \
                          connect the account."
                .to_owned(),
            integrations: Vec::new(),
            write: false,
            source,
        }
    }

    /// A write tool, [`WRITE_TOOL`]. It sends any method, so its effect is
    /// [`ToolEffect::Write`]. Gate it with the tool policy.
    #[must_use]
    pub fn write(source: Arc<dyn GrantSource>) -> Self {
        Self {
            name: WRITE_TOOL.to_owned(),
            description: "Call a third-party API of the user, such as a CRM or a \
                          calendar, through San Mateo. It can change data. The user \
                          may first need to connect the account."
                .to_owned(),
            write: true,
            ..Self::read(source)
        }
    }

    /// Sets the name that the model calls.
    #[must_use]
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the description for the model.
    #[must_use]
    pub fn described(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Limits the tool to these integration keys. The schema lists them, so
    /// the model sees them. The grant still decides each call.
    #[must_use]
    pub fn integrations<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.integrations = keys.into_iter().map(Into::into).collect();
        self
    }

    async fn run(&self, input: Value, ctx: &ToolContext) -> Result<Value, AgentError> {
        let call: Call = serde_json::from_value(input)
            .map_err(|e| tool_error(format!("the input is not valid: {e}")))?;
        let method = call.method(self.write)?;
        if !self.integrations.is_empty() && !self.integrations.contains(&call.integration) {
            return Err(tool_error(format!(
                "this tool cannot call the integration {}",
                call.integration
            )));
        }
        let Some(principal) = ctx.principal.as_ref() else {
            return Err(tool_error(
                "this run acts for no end user, so it has no grant".to_owned(),
            ));
        };
        let Some(caller) = self.source.caller(&principal.end_user_id).await? else {
            return Err(tool_error(
                "the app holds no grant for the end user of this run".to_owned(),
            ));
        };
        let request = call.request(&method);
        match caller.call(&call.integration, request).await {
            Ok(reply) => Ok(json!({
                "status": reply.status,
                "body": body_value(&reply.body),
            })),
            Err(err) if needs_connection(&err) => {
                Err(connect_or_refuse(caller.as_ref(), &call.integration, &err).await)
            }
            Err(err) => Err(refusal(&err)),
        }
    }
}

impl Tool for GrantTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn input_schema(&self) -> Value {
        let mut integration = json!({
            "type": "string",
            "description": "The San Mateo integration key, for example github.",
        });
        if !self.integrations.is_empty() {
            integration["enum"] = json!(self.integrations);
        }
        let mut properties = Map::new();
        properties.insert("integration".to_owned(), integration);
        let methods: Vec<&str> = if self.write {
            vec!["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
        } else {
            READ_METHODS.to_vec()
        };
        properties.insert(
            "method".to_owned(),
            json!({"type": "string", "enum": methods, "default": "GET"}),
        );
        properties.insert(
            "endpoint".to_owned(),
            json!({
                "type": "string",
                "description": "The path on the provider API. It starts with one /.",
            }),
        );
        properties.insert(
            "query".to_owned(),
            json!({"type": "object", "additionalProperties": {"type": "string"}}),
        );
        if self.write {
            properties.insert(
                "body".to_owned(),
                json!({"description": "A JSON body for the provider."}),
            );
        }
        properties.insert(
            "goal".to_owned(),
            json!({"type": "string", "maxLength": MAX_GOAL_CHARS, "description": GOAL_DESCRIPTION}),
        );
        properties.insert(
            "intent".to_owned(),
            json!({"type": "string", "maxLength": MAX_INTENT_CHARS, "description": INTENT_DESCRIPTION}),
        );
        json!({
            "type": "object",
            "properties": properties,
            "required": ["integration", "endpoint", "goal", "intent"],
            "additionalProperties": false,
        })
    }

    fn execute<'a>(
        &'a self,
        input: Value,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, AgentError>> {
        Box::pin(self.run(input, ctx))
    }

    fn effect(&self) -> ToolEffect {
        if self.write {
            ToolEffect::Write
        } else {
            ToolEffect::ReadOnly
        }
    }
}

/// The arguments of one call.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    integration: String,
    #[serde(default)]
    method: Option<String>,
    endpoint: String,
    #[serde(default)]
    query: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    body: Option<Value>,
    #[serde(default)]
    goal: Option<String>,
    #[serde(default)]
    intent: Option<String>,
}

impl Call {
    fn method(&self, write: bool) -> Result<String, AgentError> {
        let method = self.method.as_deref().unwrap_or("GET").to_ascii_uppercase();
        if !write && !READ_METHODS.contains(&method.as_str()) {
            return Err(tool_error(format!(
                "this tool only reads; {method} needs the write tool"
            )));
        }
        if !write && self.body.is_some() {
            return Err(tool_error(
                "this tool only reads; it sends no body".to_owned(),
            ));
        }
        Ok(method)
    }

    fn request(&self, method: &str) -> ProxyRequest {
        let mut request = ProxyRequest::new(method, self.endpoint.clone());
        for (name, value) in self.query.iter().flatten() {
            request = request.query(name, value.clone());
        }
        if let Some(body) = &self.body {
            request = request.json(body);
        }
        request.purpose = CallPurpose {
            goal: self.goal.clone(),
            intent: self.intent.clone(),
        };
        request
    }
}

/// The ask for a connection, or a refusal when San Mateo has no connect
/// link for `integration`.
async fn connect_or_refuse(
    caller: &dyn ProviderCaller,
    integration: &str,
    err: &san_mateo::Error,
) -> AgentError {
    match caller.connect_link(integration).await {
        Ok(Some(link)) => AgentError::authorization_required(
            AuthorizationRequest::new(integration)
                .connect_url(link)
                .reason(format!(
                    "connect {integration} so that the agent can call it"
                )),
        ),
        Ok(None) => refusal(err),
        Err(link_err) => refusal(&link_err),
    }
}

/// A refusal of San Mateo as a tool error. It holds the code and the
/// message, never a token.
fn refusal(err: &san_mateo::Error) -> AgentError {
    let kind = match err {
        san_mateo::Error::Upstream(_) => ErrorKind::Transport,
        _ => ErrorKind::Tool,
    };
    AgentError::new(
        kind,
        format!("san mateo refused the call ({}): {err}", err.code()),
    )
}

fn tool_error(message: String) -> AgentError {
    AgentError::new(ErrorKind::Tool, message)
}

/// The body of a reply: JSON when it parses, else text.
fn body_value(body: &[u8]) -> Value {
    if body.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(body).into_owned()))
}

/// The waits of `waits` that ask for `integration`.
#[must_use]
pub fn waits_for(waits: Vec<PendingAuthorization>, integration: &str) -> Vec<PendingAuthorization> {
    waits
        .into_iter()
        .filter(|wait| wait.integration() == Some(integration))
        .collect()
}

/// Answer `connected` to each open connect wait of `end_user` for
/// `integration`, over every running agent run. Returns how many waits it
/// answered.
///
/// Call it when San Mateo reports a new connection of the user, for example
/// from the `auth` webhook. An answer to a wait that ended meanwhile stays
/// unread, so a race costs nothing. On SQLite, read the waits with
/// `sqlite::waiting_authorizations`, filter them with [`waits_for`], and
/// answer each with `sqlite::authorize`.
///
/// # Errors
///
/// Returns an error when a read or a send fails. The waits before it have
/// their answer.
pub async fn answer_connected(
    pg: &PostgresAgents,
    end_user: &EndUserId,
    integration: &str,
) -> HarvestResult<usize> {
    let waits = waits_for(
        postgres::waiting_authorizations(pg, end_user).await?,
        integration,
    );
    for wait in &waits {
        postgres::authorize(
            pg,
            wait.execution_id,
            &wait.signal,
            &AuthorizationAnswer::Connected,
        )
        .await?;
    }
    Ok(waits.len())
}
