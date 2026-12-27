//! The SQLite schema. `SqliteStore` and other stores on SQLite, such as
//! the Durable Object store of `san-mateo-workers`, apply the same
//! migrations. This module needs no feature.

/// The embedded migrations: (version, SQL), in order.
pub const MIGRATIONS: &[(&str, &str)] = &[
    (
        "20261106200622_san_mateo_init",
        include_str!("../migrations/20261106200622_san_mateo_init/up.sql"),
    ),
    (
        "20261206120000_record_pruned_at",
        include_str!("../migrations/20261206120000_record_pruned_at/up.sql"),
    ),
    (
        "20261206130000_integration_webhooks",
        include_str!("../migrations/20261206130000_integration_webhooks/up.sql"),
    ),
    (
        "20261206140000_api_keys",
        include_str!("../migrations/20261206140000_api_keys/up.sql"),
    ),
    (
        "20261206150000_grants",
        include_str!("../migrations/20261206150000_grants/up.sql"),
    ),
    (
        "20261207014123_mcp_auth",
        include_str!("../migrations/20261207014123_mcp_auth/up.sql"),
    ),
    (
        "20261207141434_mcp_refresh",
        include_str!("../migrations/20261207141434_mcp_refresh/up.sql"),
    ),
    (
        "20261207201012_assertion_uses",
        include_str!("../migrations/20261207201012_assertion_uses/up.sql"),
    ),
    (
        "20261208014003_grant_call_audit_index",
        include_str!("../migrations/20261208014003_grant_call_audit_index/up.sql"),
    ),
    (
        "20261208162600_grant_call_purpose",
        include_str!("../migrations/20261208162600_grant_call_purpose/up.sql"),
    ),
    (
        "20261212120000_connection_routes",
        include_str!("../migrations/20261212120000_connection_routes/up.sql"),
    ),
    (
        "20261213120000_connection_list_index",
        include_str!("../migrations/20261213120000_connection_list_index/up.sql"),
    ),
    (
        "20261214120000_connection_env_list_index",
        include_str!("../migrations/20261214120000_connection_env_list_index/up.sql"),
    ),
    (
        "20261220053551_grant_actor",
        include_str!("../migrations/20261220053551_grant_actor/up.sql"),
    ),
    (
        "20261220053945_grant_windows",
        include_str!("../migrations/20261220053945_grant_windows/up.sql"),
    ),
    (
        "20261220054540_grant_approvals",
        include_str!("../migrations/20261220054540_grant_approvals/up.sql"),
    ),
    (
        "20261220054626_dpop",
        include_str!("../migrations/20261220054626_dpop/up.sql"),
    ),
    (
        "20261224013728_grant_call_seq",
        include_str!("../migrations/20261224013728_grant_call_seq/up.sql"),
    ),
    (
        "20261224080000_grant_end_user_index",
        include_str!("../migrations/20261224080000_grant_end_user_index/up.sql"),
    ),
    (
        "20261226220000_connection_refreshable",
        include_str!("../migrations/20261226220000_connection_refreshable/up.sql"),
    ),
];

/// Returns all migrations as one SQL text. Tests and tools can run it.
#[must_use]
pub fn full_migrations_sql() -> String {
    MIGRATIONS
        .iter()
        .map(|(_, sql)| *sql)
        .collect::<Vec<_>>()
        .join("\n")
}
