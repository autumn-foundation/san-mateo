### Added

- **An uninstall at the provider marks the connection.** Set
  `custom.webhook_ends_access` to `"true"` on an integration. A verified
  webhook that tells of an uninstall (Slack `app_uninstalled`, GitHub App
  and Sentry `installation` with `deleted`) then stops the refresh of its
  connections: the health report asks for a reconnect, `GET /grant` gives
  the agent a connect link, and the product gets an `auth` event with the
  error type `provider_access_ended`. A late or repeated webhook does not
  stop a connection that the user connected again: Verus proves
  `policy::access_end_check`. Other providers use the `access_ended` rules
  of the `inbound_webhook` block. `POST /explain/webhook/{key}` shows the
  decision in `access_end`. `InboundWebhook`, `InboundReport` and
  `TargetExplain` have a new field. ADR 0068. (#271)
