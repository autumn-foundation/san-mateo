# Scope gaps plan

Which connections of a live integration lack one of its scopes. See ADR
0031.

## Goal

After a scope change, find the end users that must connect again, from
the API, with no table and no operator command.

## Steps

1. RED: `crates/san-mateo/tests/scope_gaps.rs`. The gaps of each
   connection kind (full, comma list, short, empty, no `scope`), a
   scope change with `PATCH`, an integration with no scopes, a
   connection that is not `OAUTH2`, an unknown integration or
   environment, the JSON of the route, its scope, and a 404.
2. GREEN: `crates/san-mateo/src/service/scope_gaps.rs`.
   `SanMateo::integration_scope_gaps` and `IntegrationScopeGaps`, over
   the comparison of `service/plan.rs`.
3. GREEN: the route `GET /integrations/{key}/scope-gaps` in
   `api::ROUTES` and the router, and in `openapi.yaml` with the same
   `x-scope`.
4. Docs: README, CHANGELOG, ADR 0031.

## Out of scope

- A reconnect session for each short connection in one call. The app
  calls `POST /connect/sessions/reconnect` for each.
- A page for the reply.
- An MCP tool and a Python binding.
