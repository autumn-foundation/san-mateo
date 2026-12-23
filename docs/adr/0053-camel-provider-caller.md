# ADR 0053: A camel step calls through a grant

- Status: Accepted
- Date: 2026-12-23
- Amends: ADR 0024

## Context

The `san-mateo:` camel component takes a `SanMateo` and calls its proxy
with a connection id. ADR 0017 gave agents one trait, `ProviderCaller`,
for an embedded and a hosted San Mateo. The component could not use it.
An app that moved its tools to grants kept one caller on the old path: its
camel routes. In remote mode, such an app had to keep a fake API key
provider only for these routes (issue #129).

## Decision

`SanMateoComponent::with_caller` takes an `Arc<dyn ProviderCaller>` in
place of a `SanMateo`. A proxy step then calls `ProviderCaller::call` with
the integration of the endpoint. All other parts of a step stay the same:
the method, the path, the bodies, the headers, the retries and the rule for
a second send of a non-idempotent call.

- **The grant picks the tenant.** A grant gives the environment and the
  connection of its end user. So `connectionId` and `environment` fail the
  route at start, and so does a default environment on the component. With
  `allowHeaderOverrides=true`, a `SanMateoConnectionId` header fails the
  exchange. A value that San Mateo does not use must not look like a value
  that it uses.
- **No base URL override.** A caller refuses it for each call, so
  `baseUrlOverride` fails the route at start.
- **No webhook.** A caller cannot receive a webhook. `operation=webhook`
  fails the route at start. An app that needs both operations registers the
  component with a `SanMateo` in a second camel context.
- **Goal and intent.** The options `goal` and `intent` fill
  `ProxyRequest.purpose` (ADR 0023). The headers `SanMateoGoal` and
  `SanMateoIntent` fill a text that the URI does not set. They replace a
  text that the URI sets only with `allowHeaderOverrides=true`, the rule of
  the other headers. A route needs no `allowHeaderOverrides` for a goal of
  each message, because that option also opens the method and the path. The
  limits of ADR 0023 apply before the call, so both callers give the same
  error for a bad text. With a `SanMateo`, `goal` and `intent` fail the
  route at start: only a grant call logs them.
- **Errors.** A grant refusal and an approval that is pending give
  `CamelError::Unauthorized`. A DPoP refusal and an unknown grant give
  `CamelError::Unauthenticated`. Before, all of them gave
  `CamelError::Config`. The code `unknown_provider_config` stays `Config`,
  also from a grant. The rule that harvest-camel retries what
  `Error::is_retryable` allows does not change.

## Consequences

- A route is the same for an embedded and a hosted San Mateo. Only the
  caller of the component changes.
- One component has one grant, so it acts for one end user. An app with
  many end users needs a component for each one.
- A retry of the `retries` option uses one more call of the grant budget.
- A held call (ADR 0050) fails the exchange with `approval_pending`. The
  route does not wait.
- `EndpointOptions` has the new field `purpose`. Its `environment` is empty
  for a component with a caller. The struct is `non_exhaustive`, so this is
  not a breaking change.
