# ADR 0062: The check of a stored connection

- Status: Accepted
- Date: 2026-12-29

## Context

The health report (ADR 0033) reads the refresh state. An API key, a
password or an OAuth token with no expiry has no refresh. When the end user
revokes one, the report still says `healthy`, and the first sign is a
failed call of the product. In the Nango catalog, `API_KEY` and `BASIC` are
about 43% of the providers.

The catalog has the answer: `proxy.verification` is a call that tells if the
provider accepts the credentials. San Mateo sent it only when a person
connects.

## Decision

- `POST /connections/{id}/check?provider_config_key=...`,
  `SanMateo::check_connection` and the MCP tool `connections_check` send
  that call with the stored credentials. The connect flow and the check use
  the same code.
- `policy::check_verdict` gives the verdict: `accepted` (a 2xx), `rejected`
  (each call got 401), `forbidden` (each got 401 or 403, with one 403),
  `unknown` (another status or no reply) or `unsupported` (no call). The
  Verus spec proves, for each list of replies, that `rejected` comes exactly
  when there is a reply and each one is 401. So an outage or a rate limit
  never asks an end user to reconnect.
- 403 is not `rejected`. Some providers refuse a dead key with 403, and
  some a key that lacks one permission. A person must look.
- A token that expired is refreshed first. A token that gets 401 is
  refreshed one time and checked again, as for a proxy call. A refresh that
  fails gives its error.
- The check is not a read of the connection: `last_fetched_at` stays, so a
  check on a schedule does not hide an idle connection. It stores no
  verdict. No `Store` change and no migration.
- The reply shows each endpoint as the catalog has it. A placeholder stays,
  because its value can be the key.
- The scope is `environment:proxy`: a key with it can already send this
  call. `environment:connections:list` is not sufficient, because a check
  uses the credentials.
- An `OAUTH1` check is signed, as a proxy call. A provider with AWS
  signatures (ADR 0065) or `ATPROTO_OAUTH2` (ADR 0066) gives `unsupported`:
  the check does not sign for them, and an unsigned call gets 401 for good
  credentials.
- A provider whose proxy templates read the integration client gives
  `unsupported`. The import rules guard only the hosts that get the client
  secret in a token call, and the check host is not one of them.

## Consequences

- An app can check its connections each night and send a reconnect link
  before a customer finds the failure.
- A provider with no `verification` in the catalog gives `unsupported`. In
  the built-in catalog, only API key and basic providers have one. An app
  can add one to a provider in its own catalog file.
- A check uses the rate limit of the provider. There is no route that
  checks each connection in one call.

## Alternatives

- Send the check from `GET /health/connections`. Rejected: that report
  calls no provider, and one slow provider would block it.
- Store the verdict and show it in the health report. Deferred: it needs a
  migration in each store, and nobody asked for it yet.
- Let the caller name the endpoint. Rejected: that is `/proxy`.
