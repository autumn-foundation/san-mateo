//! Scopes of environment API keys, in the Nango notation.
//!
//! A scope is `environment:<resource>:<action>`, `environment:<resource>:*`,
//! `environment:<resource>` (for example `environment:proxy`) or
//! `environment:*` (full access). Each scope becomes a code pair, and
//! [`crate::policy::scope_grants`] decides with the codes.

use crate::error::{Error, Result};
use crate::policy::{
    ACT_LIST, ACT_LIST_CREDENTIALS, ACT_READ, ACT_READ_CREDENTIALS, SCOPE_ANY, scope_grants,
};

/// The full-access scope.
pub const FULL_ACCESS: &str = "environment:*";

const RESOURCES: &[(&str, u8)] = &[
    ("integrations", 1),
    ("connections", 2),
    ("connect_sessions", 3),
    ("syncs", 4),
    ("records", 5),
    ("tools", 6),
    ("proxy", 7),
    ("webhook_signing_key", 8),
    ("functions", 9),
    ("deploy", 10),
    ("logs", 11),
    ("variables", 12),
    ("mcp", 13),
    ("agent_sessions", 14),
    ("grants", 15),
    ("mcp_sign_ins", 16),
    ("audit", 17),
    ("grant_approvals", 18),
];

const ACTIONS: &[(&str, u8)] = &[
    ("list", ACT_LIST),
    ("list_credentials", ACT_LIST_CREDENTIALS),
    ("read", ACT_READ),
    ("read_credentials", ACT_READ_CREDENTIALS),
    ("create", 5),
    ("update", 6),
    ("delete", 7),
    ("write", 8),
    ("execute", 9),
    ("call", 10),
    ("rotate", 11),
    ("list_functions", 13),
    ("compile", 14),
    ("dryrun", 15),
    ("variant:create", 16),
    ("variant:delete", 17),
];

/// The action of a scope with only a resource, for example
/// `environment:proxy`.
const ACT_USE: u8 = 12;

/// The (resource, action) pairs that are valid. Other pairs are not Nango
/// scopes.
const VALID: &[(&str, &[&str])] = &[
    (
        "integrations",
        &[
            "list",
            "list_credentials",
            "list_functions",
            "read",
            "read_credentials",
            "create",
            "update",
            "delete",
        ],
    ),
    (
        "connections",
        &[
            "list",
            "list_credentials",
            "read",
            "read_credentials",
            "create",
            "update",
            "delete",
        ],
    ),
    ("connect_sessions", &["write"]),
    ("agent_sessions", &["write"]),
    (
        "syncs",
        &[
            "read",
            "execute",
            "update",
            "variant:create",
            "variant:delete",
        ],
    ),
    (
        "functions",
        &["list", "read", "delete", "compile", "dryrun"],
    ),
    ("records", &["read", "write"]),
    ("logs", &["read"]),
    ("tools", &["call"]),
    ("variables", &["read"]),
    ("webhook_signing_key", &["rotate"]),
    // A San Mateo resource. Nango has no grants.
    ("grants", &["list", "read", "create", "delete"]),
    // A San Mateo resource: the app reads and decides MCP sign-ins.
    ("mcp_sign_ins", &["read", "write"]),
    // A San Mateo resource: the OCSF export of the call log (ADR 0022).
    ("audit", &["read"]),
    // A San Mateo resource: the app reads and decides held grant calls
    // (ADR 0050).
    ("grant_approvals", &["read", "write"]),
];

/// Resources with no action: the scope is the resource only.
const BARE: &[&str] = &["proxy", "deploy", "mcp"];

fn code(table: &[(&str, u8)], name: &str) -> Option<u8> {
    table.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
}

/// One parsed scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    resource: u8,
    action: u8,
}

impl Scope {
    /// Full access: `environment:*`.
    pub const FULL: Self = Self {
        resource: SCOPE_ANY,
        action: SCOPE_ANY,
    };

    /// Parses a scope.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a text that is not a Nango scope.
    pub fn parse(text: &str) -> Result<Self> {
        let bad = || Error::Invalid(format!("unknown scope: {text}"));
        let rest = text.strip_prefix("environment:").ok_or_else(bad)?;
        if rest == "*" {
            return Ok(Self::FULL);
        }
        // Old Nango action scopes give the tools scope.
        if rest == "actions:execute" || rest == "actions:*" {
            return Self::parse("environment:tools:call");
        }
        if BARE.contains(&rest) {
            return Ok(Self {
                resource: code(RESOURCES, rest).ok_or_else(bad)?,
                action: ACT_USE,
            });
        }
        let (resource, action) = rest.split_once(':').ok_or_else(bad)?;
        let (_, actions) = VALID.iter().find(|(r, _)| *r == resource).ok_or_else(bad)?;
        let resource_code = code(RESOURCES, resource).ok_or_else(bad)?;
        if action == "*" {
            return Ok(Self {
                resource: resource_code,
                action: SCOPE_ANY,
            });
        }
        if !actions.contains(&action) {
            return Err(bad());
        }
        Ok(Self {
            resource: resource_code,
            action: code(ACTIONS, action).ok_or_else(bad)?,
        })
    }

    /// Returns `true` when this granted scope covers `required`.
    #[must_use]
    pub const fn grants(self, required: Self) -> bool {
        scope_grants(
            self.resource,
            self.action,
            required.resource,
            required.action,
        )
    }
}

/// The scopes of one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSet {
    scopes: Vec<Scope>,
}

impl ScopeSet {
    /// Full access.
    #[must_use]
    pub fn full() -> Self {
        Self {
            scopes: vec![Scope::FULL],
        }
    }

    /// No scope.
    #[must_use]
    pub const fn none() -> Self {
        Self { scopes: Vec::new() }
    }

    /// Parses a list of scopes.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an unknown scope.
    pub fn parse<S: AsRef<str>>(texts: &[S]) -> Result<Self> {
        Ok(Self {
            scopes: texts
                .iter()
                .map(|t| Scope::parse(t.as_ref()))
                .collect::<Result<_>>()?,
        })
    }

    /// Returns `true` when one scope of the set covers `required`.
    #[must_use]
    pub fn allows(&self, required: Scope) -> bool {
        self.scopes.iter().any(|s| s.grants(required))
    }

    /// Returns `Ok` when the set covers the scope `required`.
    ///
    /// # Errors
    ///
    /// [`Error::Forbidden`] that names the missing scope.
    pub fn require(&self, required: &str) -> Result<()> {
        let scope = Scope::parse(required)?;
        if self.allows(scope) {
            Ok(())
        } else {
            Err(Error::Forbidden(format!(
                "the API key does not have the scope {required}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(s: &[&str]) -> ScopeSet {
        ScopeSet::parse(s).unwrap()
    }

    #[test]
    fn parses_the_nango_scopes() {
        for (resource, actions) in VALID {
            for action in *actions {
                Scope::parse(&format!("environment:{resource}:{action}")).unwrap();
            }
            Scope::parse(&format!("environment:{resource}:*")).unwrap();
        }
        for bare in BARE {
            Scope::parse(&format!("environment:{bare}")).unwrap();
        }
        assert_eq!(Scope::parse("environment:*").unwrap(), Scope::FULL);
        assert_eq!(
            Scope::parse("environment:actions:execute").unwrap(),
            Scope::parse("environment:tools:call").unwrap()
        );
        for bad in [
            "",
            "*",
            "account:*",
            "environment:",
            "environment:connections",
            "environment:connections:fly",
            "environment:proxy:read",
            "environment:nope:read",
            "environment:records:read_credentials",
            "Environment:*",
        ] {
            assert!(Scope::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sets_allow_by_the_policy() {
        let s = set(&[
            "environment:connections:read_credentials",
            "environment:integrations:list",
        ]);
        assert!(s.require("environment:connections:read").is_ok());
        assert!(
            s.require("environment:connections:read_credentials")
                .is_ok()
        );
        assert!(s.require("environment:connections:list").is_err());
        assert!(s.require("environment:integrations:list").is_ok());
        assert!(
            s.require("environment:integrations:list_credentials")
                .is_err()
        );
        assert!(s.require("environment:proxy").is_err());
        assert!(s.require(FULL_ACCESS).is_err());
        let e = s.require("environment:proxy").unwrap_err();
        assert!(matches!(e, Error::Forbidden(_)));
        assert!(e.to_string().contains("environment:proxy"));
        let all = ScopeSet::full();
        assert!(all.require(FULL_ACCESS).is_ok());
        assert!(all.require("environment:records:write").is_ok());
        let conns = set(&["environment:connections:*"]);
        assert!(conns.require("environment:connections:delete").is_ok());
        assert!(conns.require("environment:records:read").is_err());
        assert!(conns.require(FULL_ACCESS).is_err());
        assert!(set(&[]).require("environment:proxy").is_err());
    }
}
