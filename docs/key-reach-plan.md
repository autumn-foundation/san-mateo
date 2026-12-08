# Plan: the reach of an API key

Goal: an owner sees what a set of scopes opens before a key goes to an
agent. ADR 0025 has the design.

## Steps

1. RED: API tests in `crates/san-mateo/tests/api.rs`:
   - `the_reach_of_a_key_matches_what_it_can_call`: the stored key and
     the dry run agree, and each route in the reach opens with the key.
   - `the_reach_names_the_strong_powers`: full access opens all secret
     key routes, all tools and all powers. With no `environment:mcp`,
     there are no tools.
   - `bad_reach_requests`: 400 for no scopes or an unknown scope, 403 for
     another environment or a narrow key, 404 for an unknown key.
2. GREEN: `crates/san-mateo/src/api/reach.rs` with `key_reach` and the two
   handlers. Two rows in `api::ROUTES` and two paths in `openapi.yaml`
   with `x-scope: "environment:*"`.
3. REFACTOR: unit tests in `reach.rs` compare the reach with the route
   check for each route.
4. Docs: README, `docs/plan.md`, `docs/ac-evidence.md`, `CHANGELOG.md`.

## Out of scope

- A `/mcp` tool for the reach. An owner calls it before the agent has
  the key.
- The reach of a grant.
- No change to `policy.rs`: the feature uses `scope_grants` as it is.
