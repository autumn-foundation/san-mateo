# Grant rehearsal plan

What a narrower grant would do with the past calls. See ADR 0057.

## Goal

Before the owner makes a narrower grant, show which past calls it allows,
holds for a person and refuses, and why.

## Steps

1. SPEC: no new kernel. The rehearsal calls `chain_verdict` and
   `charge_window`, so the proofs of their kernels hold for it.
2. RED: the HTTP tests in `crates/san-mateo/tests/grant_rehearsal.rs`: the
   rules, the rate window, the call limit, the purpose, the approval, the
   calls of a child, a tool call, a long log, a bad body, a 404 and a
   grant token. `the_real_child_does_what_the_rehearsal_says` compares the
   reply with the real child grant.
3. GREEN: `SanMateo::grant_rehearsal`, `RehearsalSpec`, `GrantRehearsal`
   and `RefusedCalls` in
   `crates/san-mateo/src/service/grant_rehearsal.rs`.
   `child_integrations` in `grants.rs`, which `POST /grants/narrow` and
   the rehearsal share.
4. GREEN: the route in `api::ROUTES`, the router and `openapi.yaml`.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0057.

## Out of scope

- A rehearsal of a wider grant. The refused calls stay refused.
- An MCP tool, a Python binding, and a route for the holder.
- The call policy hook.
