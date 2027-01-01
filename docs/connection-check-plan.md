# Connection check plan

Does the provider still accept the credentials of a stored connection? See
ADR 0062.

## Steps

1. SPEC and PROOF: `policy::check_verdict` in
   `crates/san-mateo/src/policy.rs` and `verus/policy.rs`, with the lemmas
   of ADR 0062. `cargo xtask verus`.
2. Tests: `crates/san-mateo/tests/connection_check.rs`. Each verdict, no
   reply, no write, more than one endpoint, no check in the catalog, the
   refresh before and after, the `OAUTH1` signature, the scope and the MCP
   tool.
3. Code: `crates/san-mateo/src/service/connection_check.rs`. The connect
   flow uses the same send.
4. `POST /connections/{id}/check` in `api::ROUTES`, the router and
   `openapi.yaml`, and the tool `connections_check` in `api/mcp.rs`.
5. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0062.

## Out of scope

- A stored verdict, and a check of each connection in one call.
- New `verification` entries in the built-in catalog.
- A Python binding.
