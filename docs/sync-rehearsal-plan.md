# Sync rehearsal plan

What a run of a sync would change, before it writes. See ADR 0061.

## Goal

The author of a sync runs the real function against the real provider for
one connection. They read the added, updated and deleted records, and
nothing is saved.

## Steps

1. SPEC and PROOF: `policy::rehearsal_call` in
   `crates/san-mateo/src/policy.rs` and `verus/policy.rs`, with the lemmas
   of ADR 0061. `cargo xtask verus`.
2. RED: `crates/san-mateo/tests/sync_rehearsal.rs`. The changes against a
   real run, the state that stays the same, the reset, the refused calls,
   the call limit, a panic, the scopes, the bad bodies and the MCP tool.
3. GREEN: `crates/san-mateo/src/service/sync_rehearsal.rs`.
   `SyncContext` asks it before each call and each write.
4. GREEN: `POST /sync/rehearse` in `api::ROUTES`, the router and
   `openapi.yaml`, and the tool `syncs_rehearse` in `api/mcp.rs`.
5. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0061.

## Out of scope

- A rehearsal of an action or of a webhook handler.
- A list of `POST` paths that only read, such as a search or GraphQL.
- The values of the records in the reply.
- A Python binding.
