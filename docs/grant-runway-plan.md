# Grant runway plan

The owner and the holder of a grant see when the grant stops: at its
expiry, or earlier when the calls of its chain run out at the rate of a
recent window. See ADR 0042.

## Goal

Answer "Does this grant last until the work is done?" before a refusal
answers it. Let an agent pace itself, and let an owner see which grant
stops a team of sub-agents.

## Steps

1. SPEC and PROOF: `grant_runway_ms` and `spec_runway` in
   `verus/policy.rs`, with the lemmas: the forecast never overstates,
   it is monotonic in the calls left and in the rate, no limit never
   ends. `cargo xtask verus`.
2. RED: the policy tests (`grant_runway_forecasts_the_end_of_the_calls`
   and two property tests), `crates/san-mateo/tests/grant_runway.rs`
   (owner and holder routes: calls end first, shared calls above a
   sub-agent, idle and unlimited grants, the window, refused calls, a
   chain that does not stand, the reach, a bad query), the MCP test in
   `crates/san-mateo/tests/grant_mcp.rs` and the unit test of
   `runway_uri`.
3. GREEN: `policy::grant_runway_ms` (same body as the spec),
   `SanMateo::grant_runway` and `SanMateo::holder_grant_runway` in
   `service/grant_runway.rs`.
4. GREEN: the routes in `api::ROUTES`, the router and `openapi.yaml`
   (one `GrantRunway` schema). The `grant_runway` tool of the grant MCP
   server.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0042.

## Out of scope

- A new `Store` method or migration.
- A webhook or an alert when the runway is short.
- The runway in the harvest `GrantTool`, the remote caller or the
  Python bindings.
