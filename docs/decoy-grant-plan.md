# Decoy grant plan

A grant token that opens nothing and alerts the owner when somebody uses
it. See ADR 0069.

## Goal

An owner puts a decoy next to a real secret, and learns in seconds that
somebody read that place.

## Steps

1. SPEC and PROOF: `policy::decoy_use` in `crates/san-mateo/src/policy.rs`
   and `verus/policy.rs`, with the lemmas of ADR 0069. `cargo xtask verus`.
2. RED: `crates/san-mateo/tests/grant_decoy.rs`. The reply of each route
   next to the reply of an unknown token, the call log, the alert and its
   window, the silent ends, the audit export. The token exchange is in
   `tests/token_exchange.rs`, the security events in
   `tests/signal_transmitter.rs`, and the empty list in
   `store/conformance.rs`.
3. GREEN: `crates/san-mateo/src/service/decoy.rs`, the event
   `webhook::DecoyEvent`, and `POST /grants/decoy` in `api::ROUTES`, the
   router and `openapi.yaml`.
4. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0069.

## Out of scope

- An automatic stop of the agents of the person.
- Decoy secret keys (`smk_`).
- An MCP tool: the management MCP server has no grant tool.
- A Python binding.
