# Approval history plan

How a person decided the earlier calls that are like a held call. See
ADR 0056.

## Goal

Tell the person on the approval page if a held call is routine, new, or
like a call that a person denied.

## Steps

1. SPEC and PROOF: `approval_precedent` in `verus/policy.rs`, with
   `lemma_approvals_never_hide_a_denial` and
   `lemma_a_part_of_the_history_never_clears_a_call`.
   `cargo xtask verus`.
2. RED: `precedent_rules` and `verus_bodies_match` in `policy.rs`. The
   HTTP tests in `crates/san-mateo/tests/approval_history.rs`: a new
   call, the three parts, a denial beside approvals, another end user, a
   list at its limit, a path that is not plain, a 404 and a grant token.
3. GREEN: `approval_precedent` in `policy.rs`.
   `SanMateo::grant_approval_history` in
   `crates/san-mateo/src/service/approval_history.rs`.
4. GREEN: the route `GET /grant-approvals/{id}/history` in `api::ROUTES`
   and the router, and in `openapi.yaml` with the same `x-scope`.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0056.

## Out of scope

- An approval that San Mateo gives by itself.
- A `Store` method that filters the decisions by end user.
- An MCP tool and a Python binding.
