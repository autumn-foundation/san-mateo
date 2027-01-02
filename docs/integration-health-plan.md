# Integration health plan

Does a failure come from one connection, or from the provider or the app?
See ADR 0070.

## Goal

From one call, choose between a reconnect link for one user, a fix of the
app at the provider, and a wait.

## Steps

1. SPEC and PROOF: `policy::reply_class` and `policy::fault_scope` in
   `crates/san-mateo/src/policy.rs` and `verus/policy.rs`, with the lemmas
   of ADR 0070. `cargo xtask verus`.
2. RED: `crates/san-mateo/tests/integration_health.rs`. Each fault in each
   scope, the newest reply, the calls that do not count, the order, the
   limits, a call through the grant proxy, a bad window and the scope. The
   new `Store` method in `store/conformance.rs`.
3. GREEN: `list_newest_environment_grant_calls` in the stores, and
   `crates/san-mateo/src/service/integration_health.rs`.
4. GREEN: `GET /health/integrations` in `api::ROUTES`, the router and
   `openapi.yaml`.
5. Docs: README, `changelog.d/`, `docs/plan.md`, ADR 0070.

## Out of scope

- The calls of `/proxy` with a secret key: no log holds them.
- A webhook when a fault starts or ends.
- An MCP tool.
