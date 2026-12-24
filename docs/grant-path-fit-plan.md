# Grant path fit plan

The path rules that the call log of a grant shows. See ADR 0055.

## Goal

From the call log, give the owner of a grant a short list of path
patterns that allows each past call, in a body for `POST /grants/narrow`.

## Steps

1. SPEC and PROOF: `path_seg_join` in `verus/policy.rs`, with
   `lemma_glob_join_covers_both` and `lemma_glob_join_keeps_each_path`.
   `cargo xtask verus`.
2. RED: the proptest `a_joined_pattern_matches_each_path_of_both` in
   `policy.rs`, and `verus_bodies_match` with `path_seg_join`. The HTTP
   tests in `crates/san-mateo/tests/grant_path_fit.rs`: the narrow body
   through `POST /grants/narrow`, a child call, a refused call, a tool
   call, a grant with a path list, an unused grant, a path that no
   pattern matches, a long list, a 404, and a grant token.
3. GREEN: `path_seg_join` in `policy.rs`. `SanMateo::grant_path_fit`,
   `GrantPathFit`, `FitPath` and `PathsKept` in
   `crates/san-mateo/src/service/grant_path_fit.rs`. The proptest
   `the_fit_keeps_each_past_path_and_never_widens` checks the full fit.
4. GREEN: the route `GET /grants/{id}/fit/paths` in `api::ROUTES` and the
   router, and in `openapi.yaml` with the same `x-scope`.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0055.

## Out of scope

- A path list for each method.
- A fit for the rate window.
- An MCP tool, a Python binding, and a fit that applies itself.
