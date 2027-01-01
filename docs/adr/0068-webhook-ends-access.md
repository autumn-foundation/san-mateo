# ADR 0068: A provider webhook can end the access of a connection

- Status: Accepted
- Date: 2026-12-31
- Extends: ADR 0010, ADR 0033, ADR 0063

## Context

A user can remove an app at the provider. The provider then sends a webhook:
Slack sends `app_uninstalled`, GitHub and Sentry send `installation` with
the action `deleted`. San Mateo checks this webhook and forwards it. It does
not use it.

So the connection stays `healthy`. A Slack token with no expiry stays
`healthy` for ever: no refresh runs, so no refresh fails. `GET /grant` tells
the agent that the integration is connected, and gives no connect link.

A wrong stop is also a problem. It ends a connection that works. A provider
can send a webhook late or two times, and the user can connect again before
it comes.

## Decision

- The `inbound_webhook` block has `access_ended`: a list of rules. A rule has
  an `event` type, an optional `pointer` with an `equals` value, and an
  optional `time_pointer` with a `time_format`.
- The built-in `slack`, `github-app` and `sentry` providers have a rule.
- `custom.webhook_ends_access` = `"true"` on the integration turns the rules
  on. The default is off. Another value than `"true"` or `"false"` gives 400.
- `policy::access_end_check` decides for each connection of the webhook. The
  access ends only when all of these are true:
  1. The option is on.
  2. San Mateo verified the webhook. `allow_unverified_webhooks` has no
     effect here.
  3. The signed body names the account of the connection, by the `routing`
     rule. The provider does not sign the `connectionId` query parameter. A
     provider with no `routing` rule skips this fact.
  4. With a `time_pointer`, the event is later than the last change of the
     connection (`updated_at`). A body with no time ends nothing.
- The Verus spec proves that each of these facts is necessary, and that a
  reconnect at the time of the event or after it always wins.
- The end of an access is the state that a refresh gives after its last
  failure day: `refresh_exhausted`. So these parts work with no change: the
  health report (`exhausted`, `reconnect`), `GET /grant` (`connected: false`
  and a `connect_url`), the refresh sweep, and the reset at a reconnect or a
  good forced refresh. There is no Store change.
- The product gets one `auth` event with `operation: refresh`,
  `success: false` and the error type `provider_access_ended`. A second
  delivery sends no second `auth` event. The `forward` event goes out as
  before.
- The write is a compare and set. San Mateo decides again for each row that
  it reads, so a reconnect between the check and the write wins.
- `POST /explain/webhook/{key}` shows the decision for each connection in
  `access_end`, also when the option is off.

## Reasons

- The option is off by default because it changes the state of connections
  that work now with no such change.
- GitHub and Sentry have no signed event time. A new install there gets a new
  installation id, so an old event finds no connection after a reconnect.
  Slack keeps the team id, so its rule needs the time.

## Results

- Good: the product and the agent know of the uninstall when it occurs, not
  at the next failed call.
- Bad: with a webhook that the provider lost, nothing changes. The next
  failed refresh is still the fallback.
- Bad: a metadata change of the connection after the uninstall and before
  the webhook makes the event stale. San Mateo then ends nothing.
- Bad: the clock of the provider can be behind. An uninstall less than that
  time after the connect is stale.
- Bad: a refresh that started before the uninstall and ends after it
  can clear the state. The next refresh fails.
- Bad: GitHub does not sign the `x-github-event` header. This is the same
  trust as for the sync handlers (ADR 0010).
- Not included:
  - Slack `tokens_revoked`. It names persons, and other tokens of the
    workspace stay good.
  - GitHub `suspend`. The access comes back with `unsuspend`.
  - Linear. Its docs do not give the type and the action of its event.
  - A stop of a connection that a token of the user reaches (`github`). The
    end of one installation does not end that token.

## Alternatives

- Delete the connection. Rejected: the records and the metadata go too, and
  a wrong decision cannot be undone.
- Refresh the token to check the event. Rejected: a token with no refresh
  token cannot be checked in this way.
- A new column for the reason. Rejected for now: the `auth` event has the
  reason, and the next step is the same.
