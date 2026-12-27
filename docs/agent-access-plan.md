# Agent access plan

What the agents of one person can reach, and one call that stops all of
them. See ADR 0060.

## Goal

An app can build the page "agents with access to your accounts" with one
read, and its "stop all agents" button with one call that also ends a
sleeping sign-in.

## Steps

1. SPEC and PROOF: `policy::agent_access` in
   `crates/san-mateo/src/policy.rs` and `verus/policy.rs`, with the lemmas
   of ADR 0060. `cargo xtask verus`.
2. RED: `crates/san-mateo/tests/agent_access.rs`. The join, the grants that
   are not live, the finer rules, the stop, its count, the environments, the
   bad requests and the scopes. A sleeping sign-in in
   `tests/signal_sign_in_end.rs`, the events in
   `tests/signal_transmitter.rs`.
3. GREEN: `crates/san-mateo/src/service/agent_access.rs`. The stop uses the
   revocation of `service/signals.rs`, which now takes its reason.
4. GREEN: `GET /grants/access` and `POST /grants/revoke` in `api::ROUTES`,
   the router and `openapi.yaml`.
5. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0060.

## Out of scope

- A stop for one integration.
- A list of the sleeping sign-ins.
- An MCP tool: the management MCP server has no grant tool.
- A Python binding.
