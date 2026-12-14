# ADR 0035: Webhook explain

- Status: Accepted
- Date: 2026-12-14

## Context

An inbound provider webhook (ADR 0010) goes through many steps before San
Mateo takes it: the HMAC check of the integration (secret, header,
prefix, signed template, time tolerance), the URL check, the routing (the
`connectionId` query or a routing rule of the provider), the shared-secret
check of each connection, the event type and the sync subscriptions. When
a webhook fails, the provider sees only `401 invalid_webhook_signature`,
and the route does not say which part failed: by design, because the
route has no auth. The developer cannot tell a wrong secret from a wrong
prefix, a stale clock, a missing routing value or a sync that does not
subscribe to the event type.

ADR 0034 added an explain for the proxy. A later QA finding showed that
an explain with its own copy of the rules can give a wrong answer. An
explain must not have its own copy.

## Decision

- `SanMateo::plan_webhook` (private) makes all the decisions about a
  webhook and gives a `WebhookPlan`. It sends nothing and writes nothing.
  `receive_webhook` carries out the plan: the forward events and the
  handlers. Its behavior does not change.
- `SanMateo::explain_webhook(env, key, &InboundRequest)` gives a
  `WebhookExplain` from the same plan: the `outcome` (`accepted`,
  `challenge`, `rejected`), the `refusal` (the code and message that the
  webhook route gives), the `challenge` reply, the HMAC `signature` check,
  `routed_by` (`query`, `payload`, `none`), the `connections` (each with
  its shared-secret `check`, `unverified`, `handlers` and `url_override`),
  the `event_type` and `body_json`. So the explain and the route cannot
  differ. A test runs twelve requests through both and compares them.
- Each check shows only the four facts of `policy::webhook_check` and its
  decision. The explain never shows a secret, the given signature or the
  expected signature: an expected signature would let a caller sign any
  body.
- The route is `POST /explain/webhook/{key}`. The environment comes from
  the API key, as for the other key routes. The scope is
  `environment:connections:list`: the reply names connection ids and
  shows nothing more than `GET /connections` and the open webhook route
  (which already answers 401 or 200 for any signature).
- The `authorization` header holds the API key of the caller. The route
  removes it before the checks, so the key never goes into a signed
  template or an event type.
- The MCP tool `webhook_explain` takes `integration_id`, the raw `body`,
  `headers` and `query`, and calls the route as the caller.
- No new `Store` method, no migration and no `policy.rs` change. The
  decision rule is the proved `policy::webhook_check`.

## Consequences

- A developer or an agent can see why a webhook fails, and which syncs
  get it, before the provider sends the next one.
- An unknown `connectionId` with no provider signature gives
  `invalid_webhook_signature`, as in the route. The explain does not tell
  the open route more.
- The explain is advice for one moment. A timed signature can become
  stale, and the integration, the connections or the catalog can change,
  before the real webhook.
- `receive_webhook` now builds a plan first. The plan holds the same data
  that the old code held in local values.
