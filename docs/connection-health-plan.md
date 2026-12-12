# Connection health plan

Which connections need a reconnect, a refresh or a review, worst first.
See ADR 0033.

## Goal

From one call, find the end users to send a reconnect link to before
their connection is exhausted, and the connections that no app uses.

## Steps

1. SPEC and PROOF: `policy::connection_health` and
   `policy::failure_days_left` in `crates/san-mateo/src/policy.rs` and
   `verus/policy.rs`. Lemmas: a failed refresh is never healthy; the days
   left agree with `record_failure`; a failing connection stays out of
   exhausted for its days left. `cargo xtask verus`.
2. RED: unit and property tests in `policy.rs`, and
   `crates/san-mateo/tests/connection_health.rs`: each state, the order,
   the idle switch, a token with no expiry, a new connection, the
   integration filter, an unknown environment, no write and no provider
   call, the JSON of the route, bad `idle_days`, the scope, the MCP tool.
3. GREEN: `crates/san-mateo/src/service/health.rs`
   (`SanMateo::connection_health`), the route `GET /health/connections`
   in `api::ROUTES`, the router and `openapi.yaml` with the same
   `x-scope`, and the MCP tool `connections_health`.
4. Docs: README, `docs/plan.md`, CHANGELOG, ADR 0033.

## Out of scope

- A page for the reply, and a count in the store.
- A reconnect session for each exhausted connection in one call.
- A webhook when a connection changes state.
- A Python binding.
