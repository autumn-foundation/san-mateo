# Camel caller plan

A `san-mateo:` step of a camel route calls a provider through a grant, in
the same process or against a hosted San Mateo. See ADR 0053 and issue #129.

## Goal

An app that moves its tools to `ProviderCaller` moves its camel routes in
the same step. It then needs no connection id, no secret key and no fake
API key provider in a route.

## Steps

1. RED: `crates/san-mateo-camel/tests/caller.rs` runs each case with a
   `GrantCaller`, and with a `RemoteClient` that goes to the real API
   router in the same process: a call goes through, a refusal gives the
   same exchange error, the goal and the intent are in the call log.
   Route start tests: `connectionId`, `environment`, `baseUrlOverride` and
   `operation=webhook` fail. Unit tests of the options and of the error
   map.
2. GREEN: `SanMateoComponent::with_caller`, the `goal` and `intent`
   options, the `SanMateoGoal` and `SanMateoIntent` headers, and the camel
   errors of a grant refusal.
3. Docs: crate docs, README, CHANGELOG, `docs/plan.md`, CLAUDE.md,
   ADR 0053.

## Out of scope

- A wait for an approval (ADR 0050) in the route. The exchange fails with
  `approval_pending`.
- A caller for each exchange. One component has one grant.
- A webhook endpoint on a caller. A caller cannot receive a webhook.
