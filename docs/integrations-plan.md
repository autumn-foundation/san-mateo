# Integrations plan

The plan of a `[san_mateo]` table. See ADR 0030.

## Goal

Show what `apply_integrations` would do, before it does it, and which
connections a scope change leaves behind.

## Steps

1. RED: `crates/san-mateo/tests/integration_plan.rs`. Create on an
   empty environment, no change after apply, each changed field, the
   facts that make apply fail, the scope gaps, the unmanaged keys, an
   unknown environment.
2. GREEN: `crates/san-mateo/src/service/plan.rs`.
   `SanMateo::plan_integrations`, `IntegrationsPlan` and its `Display`.
3. RED and GREEN: `san_mateo_server::plan`, `plan_exit_code` and the
   `san-mateo plan` command. Tests in
   `crates/san-mateo-server/tests/server.rs`, with SQLite for the case
   where a stored integration changes.
4. Docs: README "See the plan before you apply", CHANGELOG, ADR 0030.

## Out of scope

- A REST route for the plan. The plan is for an operator with the
  variables of the server.
- A Python binding.
- Deletion of unmanaged integrations. Apply never deletes (ADR 0017).
