# Webhook ends access plan

A verified webhook that tells of an uninstall marks its connections for a
reconnect. See ADR 0068.

## Goal

When a user removes the app at the provider, the health report, `GET /grant`
and the `auth` events of San Mateo tell it at once.

## Steps

1. SPEC and PROOF: `access_end_check` in `verus/policy.rs`. An unverified
   webhook, another account or an old event never ends an access.
2. RED: `crates/san-mateo/tests/access_end.rs`: each connection of the
   account, a second delivery, the connect link of a grant, the default, a
   replay after a reconnect, other events, an unverified webhook, a query
   that names another account, the explain, a wrong option value, and the
   rules of the built-in catalog.
3. GREEN: `service/access_end.rs`, the `access_ended` rules in `provider.rs`
   and `inbound.rs`, and one step in `receive_webhook`.
4. Docs: README, `docs/plan.md`, `openapi.yaml`, CHANGELOG, ADR 0068.

## Out of scope

- A Store change, and a new route or MCP tool.
- A webhook check for more providers.
