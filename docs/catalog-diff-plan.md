# Catalog diff plan

An operator sees what a new provider catalog changes for the
integrations in use before a restart takes it, and a deploy can stop
when a credential would go to a new host. See ADR 0054.

## Goal

Make a catalog change a reviewed change of where credentials go. Answer
"Which hosts get my client secret, my tokens or my end users after this
catalog goes live?" before it goes live.

## Steps

1. SPEC and PROOF: `catalog_change` and `catalog_blocks` in
   `verus/policy.rs`, with three lemmas: a new host is never hidden,
   `same` only when nothing changes, the gate blocks exactly the
   dangerous facts. `cargo xtask verus`.
2. RED: the policy tests (`catalog_change_rates_the_worst_fact_first`
   and a property test), `crates/san-mateo/tests/catalog_diff.rs`
   (same catalog, new token, proxy and authorization hosts, template
   hosts, a docs change, a new auth mode, a missing provider, a new
   provider, planned and stored integrations, the text), and
   `catalog_diff_exit_codes` in the server tests.
3. GREEN: `policy::catalog_change` and `policy::catalog_blocks` (same
   bodies as the spec), `SanMateo::catalog_diff` in
   `service/catalog_diff.rs`. It uses the secret URL list of the token
   URL host check.
4. GREEN: `san_mateo_server::catalog_diff`,
   `catalog_diff_exit_code` and the `catalog-diff` argument of the
   binary.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0054.

## Out of scope

- A new `Store` method, a migration, a route or an MCP tool.
- A read of the connection config values to resolve a template host.
- A diff of the catalog in the autumn-web plugin or the Python bindings.
