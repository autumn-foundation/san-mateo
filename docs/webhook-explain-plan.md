# Webhook explain plan

See what San Mateo would do with an inbound provider webhook, with no
forward. See ADR 0035.

## Goal

From one call with the same raw body, headers and query as
`POST /webhook/{env}/{key}`, see the outcome, the refusal code, the facts
of each signature check, the URL check, the routing, the connections, the
sync handlers and the event type. Never show a secret or a signature.

## Steps

1. RED: `crates/san-mateo/tests/webhook_explain.rs`: for twelve requests
   over three provider kinds (HMAC with routing, timed HMAC with a URL
   check, shared secret), with and without `allow_unverified_webhooks`,
   the explain predicts the result of the real receive (outcome, code,
   connections, unverified flag, handler count, event type); no forward
   event and no handler; the facts of each check (valid, stale, wrong
   shared secret on one connection); a body that is not JSON; an unknown
   integration; the route with its query and headers and the scope; the
   `authorization` header stays out of the checks; the MCP tool.
2. GREEN: `service/inbound.rs`: `plan_webhook` makes all decisions and
   `receive_webhook` carries out the plan. `service/webhook_explain.rs`
   (`SanMateo::explain_webhook`) shows the plan. The route in
   `api::ROUTES`, the router and `openapi.yaml` with the same `x-scope`;
   the MCP tool `webhook_explain`.
3. Docs: README, `docs/plan.md`, CHANGELOG, ADR 0035, `CLAUDE.md` layout.

## Out of scope

- A replay of a stored webhook (San Mateo stores no webhook bodies).
- A camel or harvest form, and a Python binding.
- The expected signature value: it would let a caller sign any body.
