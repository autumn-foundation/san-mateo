# Grant fit plan

The narrowest grant that keeps each past call. See ADR 0038.

## Goal

From the call log, tell the owner of a grant which access the agent did
not use, and give a body for `POST /grants/narrow` that keeps each past
call.

## Steps

1. SPEC and PROOF: `grant_fit` and the `FIT_*` values in
   `verus/policy.rs`, with `lemma_fit_keeps_each_allowed_call` and
   `lemma_fit_never_widens`. `cargo xtask verus`.
2. RED: `grant_fit_rules` and the proptest
   `grant_fit_keeps_each_allowed_call` in `policy.rs`, and
   `verus_bodies_match` with `grant_fit`. The HTTP tests in
   `crates/san-mateo/tests/grants.rs`: an unused integration and write
   access, the narrow body through `POST /grants/narrow`, a child call
   and a child write, an unused grant, a 404, the scope, and a full call
   log (999 and 1000 entries).
3. GREEN: `grant_fit` in `policy.rs`. `SanMateo::grant_fit`,
   `GrantFit`, `IntegrationFit` and `FitChange` in
   `crates/san-mateo/src/service/grant_fit.rs`.
4. GREEN: the route `GET /grants/{id}/fit` in `api::ROUTES` and the
   router, and in `openapi.yaml` with the same `x-scope`.
5. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0038.

## Out of scope

- An MCP tool and a Python binding.
- A fit for `max_uses`, the expiry or `require_purpose`.
- A page for the call log or a time window.
