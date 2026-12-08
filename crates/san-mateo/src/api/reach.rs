//! The reach of an API key: the routes, MCP tools and strong powers that a
//! set of scopes opens.
//!
//! The reach comes from the same data as the access checks: the scope of
//! each route in [`ROUTES`], the route of each MCP tool, and
//! [`ScopeSet::allows`] over `policy::scope_grants`. Thus the reach cannot
//! show a route that the key cannot call, or hide one that it can. ADR 0022.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use super::mcp::{TOOLS, tool_scope};
use super::{
    ApiResult, Env, ROUTES, RouteSpec, api_key_id, body_json, invalid, route_scope,
    same_environment,
};
use crate::scopes::ScopeSet;
use crate::service::SanMateo;

/// A strong power: a reach that an owner must know about before handing
/// out a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    /// The key reads the tokens of connections.
    ConnectionCredentials,
    /// The key reads the client secrets of integrations.
    IntegrationCredentials,
    /// The key calls providers as any connection, through the proxy.
    ProviderCalls,
    /// The key makes, reads and deletes API keys.
    ApiKeys,
}

impl Power {
    /// All powers, in report order.
    pub const ALL: [Self; 4] = [
        Self::ConnectionCredentials,
        Self::IntegrationCredentials,
        Self::ProviderCalls,
        Self::ApiKeys,
    ];

    /// The name in the JSON reply.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConnectionCredentials => "connection_credentials",
            Self::IntegrationCredentials => "integration_credentials",
            Self::ProviderCalls => "provider_calls",
            Self::ApiKeys => "api_keys",
        }
    }

    /// The scope that gives the power.
    #[must_use]
    pub const fn scope(self) -> &'static str {
        match self {
            Self::ConnectionCredentials => "environment:connections:read_credentials",
            Self::IntegrationCredentials => "environment:integrations:read_credentials",
            Self::ProviderCalls => "environment:proxy",
            Self::ApiKeys => crate::scopes::FULL_ACCESS,
        }
    }
}

/// What a set of scopes opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReach {
    /// `true` when the set has `environment:*`.
    pub full_access: bool,
    /// The routes with a secret key that the set opens, in [`ROUTES`] order.
    pub routes: Vec<RouteSpec>,
    /// The tools of the management MCP server that the set can call. Empty
    /// when the set does not open `POST /mcp`.
    pub mcp_tools: Vec<&'static str>,
    /// The strong powers of the set.
    pub powers: Vec<Power>,
}

impl KeyReach {
    /// The JSON form of the reply.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let routes: Vec<Value> = self
            .routes
            .iter()
            .map(|r| json!({"method": r.method, "path": r.path, "scope": r.scope}))
            .collect();
        let powers: Vec<&str> = self.powers.iter().map(|p| p.name()).collect();
        json!({
            "full_access": self.full_access,
            "routes": routes,
            "mcp_tools": self.mcp_tools,
            "powers": powers,
        })
    }
}

fn allows(scopes: &ScopeSet, required: &str) -> bool {
    scopes.require(required).is_ok()
}

/// Returns what `scopes` opens.
#[must_use]
pub fn key_reach(scopes: &ScopeSet) -> KeyReach {
    let routes: Vec<RouteSpec> = ROUTES
        .iter()
        .filter(|r| r.scope.is_some_and(|s| allows(scopes, s)))
        .copied()
        .collect();
    let mcp_open = route_scope(&Method::POST, "/mcp").is_some_and(|s| allows(scopes, s));
    let mcp_tools = if mcp_open {
        TOOLS
            .iter()
            .filter(|t| allows(scopes, tool_scope(t)))
            .map(|t| t.name)
            .collect()
    } else {
        Vec::new()
    };
    KeyReach {
        full_access: allows(scopes, crate::scopes::FULL_ACCESS),
        routes,
        mcp_tools,
        powers: Power::ALL
            .into_iter()
            .filter(|p| allows(scopes, p.scope()))
            .collect(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReachBody {
    scopes: Vec<String>,
}

fn reach_reply(scopes: &[String]) -> ApiResult<axum::Json<Value>> {
    if scopes.is_empty() {
        return Err(invalid("scopes must not be empty"));
    }
    let set = ScopeSet::parse(scopes)?;
    Ok(axum::Json(json!({ "data": key_reach(&set).to_json() })))
}

/// `POST /environments/{env}/api-keys/reach`: the reach of scopes, before a
/// key with them exists.
pub(super) async fn preview_reach(
    Env(env): Env,
    Path(path_env): Path<String>,
    body: Bytes,
) -> ApiResult<axum::Json<Value>> {
    same_environment(&env, &path_env)?;
    let b: ReachBody = body_json(&body)?;
    reach_reply(&b.scopes)
}

/// `GET /environments/{env}/api-keys/{id}/reach`: the reach of a stored key.
pub(super) async fn api_key_reach(
    Env(env): Env,
    State(san): State<SanMateo>,
    Path((path_env, id)): Path<(String, String)>,
) -> ApiResult<axum::Json<Value>> {
    same_environment(&env, &path_env)?;
    let k = san.get_api_key(&env, api_key_id(&id)?).await?;
    reach_reply(&k.scopes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(s: &[&str]) -> KeyReach {
        key_reach(&ScopeSet::parse(s).unwrap())
    }

    #[test]
    fn no_scope_reaches_nothing() {
        let r = key_reach(&ScopeSet::none());
        assert!(!r.full_access);
        assert!(r.routes.is_empty());
        assert!(r.mcp_tools.is_empty());
        assert!(r.powers.is_empty());
    }

    #[test]
    fn each_route_in_the_reach_passes_the_route_check() {
        for s in [
            vec!["environment:connections:list"],
            vec!["environment:connections:*", "environment:mcp"],
            vec!["environment:syncs:*", "environment:records:read"],
            vec!["environment:*"],
        ] {
            let set = ScopeSet::parse(&s).unwrap();
            let r = key_reach(&set);
            for route in ROUTES {
                let open = route.scope.is_some_and(|x| set.require(x).is_ok());
                assert_eq!(r.routes.contains(route), open, "{s:?} {}", route.path);
            }
        }
    }

    #[test]
    fn a_credentials_scope_gives_its_power_and_the_plain_routes() {
        let r = reach(&["environment:connections:read_credentials"]);
        assert_eq!(r.powers, vec![Power::ConnectionCredentials]);
        assert!(
            r.routes
                .iter()
                .any(|x| x.method == "GET" && x.path == "/connections/{id}")
        );
        assert!(!r.full_access);
    }

    #[test]
    fn the_power_names_are_unique() {
        let mut names: Vec<&str> = Power::ALL.iter().map(|p| p.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Power::ALL.len());
    }
}
