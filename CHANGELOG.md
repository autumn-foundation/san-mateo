# Changelog

All notable changes to the San Mateo crates are in this file. The crates
use [Semantic Versioning](https://semver.org/). Before 1.0, a minor
version change can break the API. New entries go in `changelog.d/`.

## Unreleased

### Added

- **Check a stored connection.** `POST /connections/{id}/check` (scope
  `environment:proxy`, MCP tool `connections_check`,
  `SanMateo::check_connection`) asks the provider if it still accepts the
  credentials, with the `proxy.verification` call of the catalog. It finds
  a revoked API key, which `GET /health/connections` cannot see. The
  verdict is `accepted`, `rejected`, `forbidden`, `unknown` or
  `unsupported`. New `policy::check_verdict`: the Verus spec proves that an
  outage or a rate limit never gives `rejected`. ADR 0062.
- **Webhooks from Notion, Linear, Sentry, Zendesk, Stripe, Telegram,
  Discord and Microsoft Graph.** The built-in providers check the webhook
  signature, answer the URL check, and find the connection and the event
  type. The `inbound_webhook` block takes Ed25519 signatures, a header with the send
  time and many signatures, a send time in the body, in milliseconds or in
  RFC 3339, a secret for each connection, a secret in the body, a URL check
  in the query and an empty 204 reply. The new sync `GraphSubscription`
  makes a Microsoft Graph subscription for each connection and renews it.
  See "Provider webhooks" in the README. ADR 0063.
- **Sign-in with an AT Protocol account.** New auth mode `ATPROTO_OAUTH2` and
  built-in providers `bluesky` and `atproto`. The end user gives a handle, a
  DID or a server URL. San Mateo finds the server of the account, signs the
  end user in with PAR, PKCE and DPoP, keeps the session and refreshes it. It
  publishes its client document at `/oauth/client/{env}/{key}`, so there is
  no client to register. The proxy sends each call to the server of the
  account with a DPoP proof. The enums `AuthMode` and `Credentials` have the
  new variant `AtprotoOAuth2`: a `match` on them needs a new arm. New module
  `atproto`, `SanMateo::oauth_start_flow` (the URL and the browser binding of
  a flow), `DpopKey::from_p256` and `DpopKey::proof_with` (ES256 and nonces),
  and `policy::atproto_session_check` (proved with Verus). ADR 0066.
- **Sign-in to remote MCP servers.** New auth mode `MCP_OAUTH2` and built-in
  provider `mcp-generic`. San Mateo discovers the authorization server of an
  MCP server, signs the end user in with PKCE and `resource`, keeps the token
  and refreshes it. The client is the one of the integration (pinned with
  `custom.mcp_issuer`), else a client document that San Mateo publishes at
  `/oauth/client/{env}/{key}/{issuer_tag}`, else a dynamic registration when
  `custom.mcp_dynamic_registration` is `"true"` (default off). Each
  authorization server has its own callback,
  `/oauth/callback/{key}/{issuer_tag}`. In this mode `/proxy/` sends to the
  exact server URL. The enums `AuthMode` and `Credentials` have the new
  variant `McpOAuth2`: a `match` on them needs a new arm. New module
  `discovery`, `oauth2::client_request`, `policy::iss_accepted` and
  `policy::oauth_client_choice` (proved with Verus). ADR 0064.
- **Signed token requests.** San Mateo signs the token that some
  `TWO_STEP` providers of the Nango catalog need: `${token}` (Google
  service accounts, Salesforce JWT, ServiceNow JWT) and the `assertion`
  block of type `jwt` (Apple Business Manager, Microsoft with a
  certificate, NetSuite client credentials, Workday Adaptive Planning,
  Epic, eClinicalWorks, ModMed). Before, no person could connect them. New
  algorithms: `RS384`, `PS256`, `ES256` and `ES384`, next to `RS256` and
  `HS256`. `JWT` providers use them too, so Apple App Store connects. An
  `alg` that San Mateo does not know is an error now, not HS256. San Mateo
  also reads `assertion_option`, `integration_config` (the developer sets
  these values on the integration), `additional_steps`,
  `token_request_method` and, for `TWO_STEP`, `token_response_metadata`.
  `tokens::JwtAlg` has new variants. SAML assertions (SAP SuccessFactors)
  are not signed: the form asks for one. ADR 0012. (#225)
- **AWS, Google Cloud and Azure.** New auth mode `AWS_SIGV4`: San Mateo
  assumes an IAM role of the end user, or takes access keys, and signs each
  proxy call (`POST /auth/aws-sigv4/{key}`, `SanMateo::connect_aws_sigv4`,
  `aws::Signer`). A role must require the external ID that the connect page
  shows. New providers: `aws-sigv4`, `aws-s3`, `aws-bedrock`,
  `aws-iam-sigv4`, `google-cloud`, `google-cloud-storage`,
  `google-service-account`, `google-cloud-service-account`, `azure`,
  `azure-user`, `azure-certificate`, `azure-blob-storage` and
  `azure-blob-storage-cc`. The Nango header template `awsSigV4(...)` works
  too. A grant with a path list refuses a copy source header, such as
  `x-amz-copy-source`. AWS runs a `GET` for each `Action`, so a grant and a
  sync rehearsal refuse a `GET` with an `Action` that is not a read, such as
  `DeleteUser`: send it as a `POST`. `AuthMode`, `Credentials` and `Provider` have a new
  variant or field. ADR 0065.
- **24 providers in the built-in catalog.** OAuth: `gmail`,
  `google-drive`, `google-docs`, `google-sheets`, `outlook`, `sharepoint`,
  `canva`, `cloudflare`, `figma`, `pagerduty-oauth`, `sentry`, `supabase`
  and `zoom`. API key: `brave-search`, `exa`, `firecrawl`, `fly-machines`,
  `gemini`, `mistral`, `openrouter`, `sprites`, `telegram` and `typesafe`.
  Basic: `jira-scoped`, for a Jira API token with scopes, which does not
  work with `jira-basic`. The entries come from the provider docs. The
  tests use a fake transport, not a live account.
- **Zendesk refresh tokens.** The `zendesk` token request sends
  `expires_in` and `refresh_token_expires_in`. Without them, a Zendesk
  OAuth client from before 2026-04-30 gets no refresh token. A connection
  from before this change has no refresh token: the user must connect
  again before Zendesk ends the old tokens (at the latest 2027-04-01). An
  integration with no scopes now asks for `read`.
- **Pagination ends at `results="false"`.** Link pagination stops at a next
  link with `results="false"`, which Sentry sends on the last page.
- **Integration delete impact.** `GET /integrations/{key}/delete-impact`
  (scope `environment:integrations:delete`, MCP tool
  `integrations_delete_impact`, `SanMateo::integration_delete_impact`)
  tells what `DELETE /integrations/{key}` ends, with no write: the
  connections and their end users, the registered syncs and actions,
  and each live grant that loses the integration (`dead` when it keeps
  no other integration, else `narrowed`). The verdict is `none`,
  `ends_connections` or `breaks_grants`. New `policy::integration_loss`
  and `policy::delete_impact`, proved with Verus. ADR 0051.
- **End an encryption key rotation.** `san-mateo keys`
  (`SanMateo::encryption_keys`) shows how many stored values each
  encryption key still seals, and which key you can remove.
  `san-mateo reseal` (`SanMateo::reseal`) seals the values of the old keys
  again with the active key, while the servers run. `policy::key_state`
  decides when a key is unused, and the Verus spec proves that its removal
  loses nothing. ADR 0052.
- **Error shape for a wrong path or method.** A wrong method on a known
  path gives 405 with the error code `method_not_allowed` in the API error
  shape; the `Allow` header stays. New `api::unknown_route`: the fallback
  that gives 404 with the code `unknown_route` and a hint (the slash at the
  end, `openapi.yaml`). The `san-mateo` server and the Python server use
  it. `api::router` has no fallback, so a merge with an app fallback still
  works; add `.fallback(san_mateo::api::unknown_route)` when San Mateo is
  the whole app or a nested part of it.
- **Revocation signals (SSF receiver).** An environment can list SSF
  transmitters (`signal_issuers`, `[[san_mateo.signal_issuer]]`). The
  identity provider pushes Security Event Tokens to `POST /ssf/{env}/push`
  (RFC 8935). A CAEP `session-revoked`, a CAEP `credential-change` that
  revokes or deletes a credential, and a RISC `account-disabled`,
  `account-purged`, `credential-compromise` or `sessions-revoked` event
  revoke each live grant of the end user that the subject names.
  `policy::set_check` decides each SET, and the Verus spec proves it.
  ADR 0044.
- **Revocation signals (SSF transmitter).** With `signal_transmitter`
  (`[san_mateo.signal_transmitter]`), an environment signs an RS256 SET
  when a grant is revoked, released, revoked by a security event or uses
  its last call (CAEP `session-revoked`, also for each live grant below
  it), and when a connection is deleted (CAEP `credential-change`). It
  pushes each SET to its streams, with retries. The key set is at
  `GET /ssf/{env}/jwks.json`, the metadata at
  `GET /.well-known/ssf-configuration/ssf/{env}`. New `sig::rs256_public`.
- **Learn the path rules of a grant from its calls.** `GET
  /grants/{id}/fit/paths` (scope `environment:grants:read`) and
  `SanMateo::grant_path_fit` read the call log of a grant and give at most
  16 path patterns for each integration, for example
  `/repos/acme/web/issues/*`. `narrow` is a body for `POST
  /grants/narrow`: it allows each past call, and no path that the grant
  refuses. `verus/policy.rs` proves that a joined pattern loses no path.
  `IntegrationFit` has the new fields `paths` and `used_paths`. ADR 0055.
- **The history of an approval request.** `GET
  /grant-approvals/{id}/history` (scope
  `environment:grant_approvals:read`) and
  `SanMateo::grant_approval_history` show how a person decided the
  earlier calls of the same end user that are like the held call: the same
  call, the same path, and the same path with each id as `*`. `precedent`
  is `new`, `approved`, `denied` or `unknown`. `verus/policy.rs` proves
  that no number of approvals hides a denial. ADR 0056.
- **Rehearse a narrower grant.** `POST /grants/{id}/rehearse` (scope
  `environment:grants:read`) and `SanMateo::grant_rehearsal` run the past
  calls of a grant through a child grant that nobody made yet. The reply
  counts the calls that the child allows, holds for an approval and
  refuses, and lists the refused calls with the reason. The rules, the
  rate window and `max_uses` give the verdicts of the grant proxy, because
  the rehearsal calls the same function. ADR 0057.
- **See and stop the agents of one person.** `GET
  /grants/access?end_user_id=...` (scope `environment:grants:list`) and
  `SanMateo::agent_access` show each live grant of an end user, and `read`
  or `write` for each integration. `POST /grants/revoke` (scope
  `environment:grants:delete`) and `SanMateo::revoke_agent_access` revoke
  each grant of the end user and end each sign-in to `/grant/mcp`, also one
  whose access token is expired. New `policy::agent_access`: `verus/policy.rs`
  proves that the access never hides what a grant can do. ADR 0060.
- **Rehearse a sync.** `POST /sync/rehearse` (scope
  `environment:syncs:execute`, MCP tool `syncs_rehearse`) and
  `SanMateo::rehearse_sync` run a sync function for one connection and tell
  which records a run would add, update and delete, and which fields
  differ. A rehearsal saves nothing, sends no `sync` webhook, and sends
  only read calls to the provider. New `SyncContext::is_rehearsal`. New
  `policy::rehearsal_call`: `verus/policy.rs` proves that no call that can
  change something goes out. ADR 0061.
- **A GitHub App in the `[san_mateo]` table.** `integration.app_link` is
  the public link of the app. `apply_integrations` puts it in
  `custom.app_link` and keeps the other custom keys. A file with no
  `app_link` keeps the stored link. The plan shows a new link
  (`IntegrationPlan::app_link_changes`), and the Python
  `Settings.integrations` has the key. Code that builds
  `IntegrationSettings` or `IntegrationPlan` with a struct literal needs
  the new field. (#130)
- **A JSON schema of the `[san_mateo]` table.** The new feature `schemars`
  of `san-mateo` derives `JsonSchema` on `Settings` and each table below
  it. It is off by default. (#130)

### Fixed

- **An empty refresh token is no refresh token for the proxy too.** An
  import can store an `OAUTH2`, `MCP_OAUTH2` or `ATPROTO_OAUTH2` connection
  whose `refresh_token` is the empty text. After a 401 of the provider, the proxy sent that empty token
  to the token URL, stored a refresh failure and sent a failed `refresh`
  webhook. `refresh_on_401` of the proxy explain was `true`. Now the proxy
  uses the rule of the refresh sweep (ADR 0059): it starts no refresh and
  gives the 401 back.
- **A catalog pattern with a look-ahead checks its values.** Each
  connection with a value for such a field got 500 `server_error`. In the
  Nango catalog these are the hostnames of `salesforce`,
  `salesforce-sandbox` and `salesforce-cc`. Now the patterns run on
  `fancy-regex`, and a value that costs too many match steps is refused.
  The catalog load logs a warning with the provider, the field and the
  pattern for a pattern that is not valid. That Nango pattern permits each
  domain, so a hostname from an end user also needs `*.salesforce.com` in
  the allowed hosts (ADR 0004). The host check now skips a URL that does
  not read the value. Before, the allowed hosts had no effect for a
  provider whose base URL comes from the token reply. (#245)
- **An empty optional field does not stop a connection.** A token request,
  a signed JWT or an authorization URL with a value from an optional
  catalog field (`optional: true`) failed with `missing value` when the
  person left the field empty. Now San Mateo leaves out that header,
  parameter or claim, as the proxy does. A missing value of another kind
  stays an error. New `Provider::render_params`. (#246)
- **An empty optional field does not stop a connection.** A browser form
  sends each empty field. When such a field sets the host of a provider
  URL, for example "Login host" of Salesforce, the connect flow refused
  the empty value with 400 `invalid_body`. Now an empty or null value in
  the connection config of a connect call is the same as a value not sent:
  the catalog default or the normal host applies, and the connection does
  not store the empty value. An import with an empty or null host value
  also works. The host rule for all other values does not change. (#244)
- **Overlapping calls do not pass the rate window of a grant.** A call
  that other calls overtook, for example while it waited for the policy
  engine, set the window back to one use. Then the grant sent more calls
  than its `rate`. Now such a call counts in the window that it finds
  (`policy::rate_window_charge`, proved with Verus), and the charge reads
  the time after the policy engine replies. `rate` is not in a release
  yet. (#196)
- **The health report asks for a reconnect when no refresh can help.**
  `GET /health/connections` gave `expired` and the step `refresh` for an
  expired token with no refresh token, but no read and no sweep can renew
  it. Now such a connection has the new state `lapsed` and the step
  `reconnect`, and it comes before `failing`. `counts` has the new field
  `lapsed`. A row from before the `refreshable` column shows as `expired`
  until the refresh sweep corrects it. `HealthState::Lapsed` and
  `HealthCounts::lapsed` are new, so a `match` or a struct literal needs
  them. `policy::connection_health` has the new argument `refreshable`,
  and `HEALTH_EXHAUSTED` is now 5. (#216)
- **U+0000 in stored text.** Postgres cannot hold the character U+0000 in a
  text, so a value with it gave 500 `store_error` there and worked on
  SQLite. Now each store refuses it: a write gives 400 `invalid_body` with
  the name of the field, and a lookup with it finds nothing. A record id
  with U+0000 still fails its batch, and the sync error now names the
  record. Record data and credentials can have the character, because San
  Mateo seals them. A SQLite row from before this rule stays readable, and
  a refresh puts U+FFFD in its place. New `store::check_text`,
  `store::check_records` and `check_text` on each row: a custom `Store`
  must call them to pass the conformance suite. ADR 0007. (#222)
- **The connect form asks only for what the provider needs.** The form
  marked each credential field as required and ignored the field rules of
  the catalog. A person with one API key could not submit the form of a
  `BASIC` provider that takes the key as the user name (Stripe,
  Greenhouse, Freshdesk and others), and a provider with an empty user name
  (Affinity, Azure DevOps, Lemlist) could not connect at all. Now the form
  leaves out a `hidden` field that has a default or is optional, uses the
  catalog title, does not require a field that can be empty, and masks a
  `secret` field. It also leaves out a connection config field that
  `integrations_config_defaults` of the session sets. The connect calls
  fill an empty credential field with its `default_value`. The form also
  shows the catalog `description` as help text, a closed set of values
  (`enum`) as a list, and the `prefix` and `suffix` around the input. An
  RSA private key that lost its line breaks in a one-line input, or has
  them as `\n` text, signs again. `FieldSchema`
  has the new field `hidden`: add it to a struct literal that names each
  field. (#225)
- **A header value that is not ASCII goes through the proxy with `http`
  1.6.** `http` 1.6.0 refuses such text in `HeaderValue::from_str`. After
  a `cargo update`, `ReqwestTransport` refused a call with such a header
  (`bad header value`), and the proxy routes dropped such a header of the
  provider, for example a `Content-Disposition` with `résumé.pdf`. Now both
  accept it with each `http` 1.x release.
- **A grant call whose client hangs up is in the call log.** The entry came
  after the reply of the provider, in the task of the request, and the
  server drops that task when the client goes away. Thus the write of an
  agent with a short time-out reached the provider, but `GET
  /grants/{id}/calls` and `GET /audit/ocsf` did not show it. Now a task
  that `SanMateo::flush` waits for writes the entry when the call ends or
  its caller drops it. A hang-up still stops the call to the provider, and
  no retry goes out. The entry then has the verdict and a null `status`: the
  provider possibly did the call. A tool runs to its end. (#190)
- **A callback URL on another host or path connects again.** In an
  environment whose OAuth callback URL (`SAN_MATEO_<ENV>_CALLBACK_URL`,
  `callback_url`) is not below the server URL, each `OAUTH2`, `OAUTH1` and
  `APP` connect gave `invalid_oauth_state`: the browser holds the flow
  cookie for the server URL only. Now such a callback goes to
  `<server URL>/oauth/callback` with one redirect, and the flow ends there.
  A browser that did not start the flow still gets `invalid_oauth_state`,
  and the server logs a warning. (#99)
- **Equal held calls at the same time share one approval request.** Two
  equal calls through an approval-gated grant that overlapped each made a
  request, and an approval of the older one let no call through. Now the
  store finds the live request or adds one in one step
  (`Store::park_grant_approval`). Approval-gated grants are not in a
  release yet. (#157)
- **A security event token with two events revokes.** The SSF receiver
  read only the first event of a SET, in the byte order of the event
  URIs. Thus a CAEP `session-revoked` next to an event whose URI sorts
  before it got 202 and revoked nothing. Now a SET revokes when any of its
  events revokes. The receiver is not in a release yet. (#146)
- **The root path of a provider goes through a hosted proxy.** `/proxy/`,
  `/explain/proxy/` and `/grant/proxy/{key}/` gave 404 `unknown_route`, so
  a call to `/` worked with an embedded San Mateo and failed with a hosted
  one, also when `/grant/check` allowed it. Now they take `/`, with the
  same scope, grant rules and call log as another path. `api::ROUTES` has
  the three new routes. (#205)

- **The audit export reads the grants of a page together.** `GET
  /audit/ocsf` read each grant of a page, and each grant above it, with
  its own statement: up to some hundred for one page. Now it sends one
  statement for each level of the longest grant chain. The events do not
  change. New `Store::get_grants`, with a default for a store of your own.
- **The grant check reads a path with a query string as the proxy does.**
  `POST /grant/check` compared the query string with the path rules, so
  `/issues?state=open` got `grant_path` while the grant proxy allowed the
  call. Now the rules see the path only. A query that asks for another
  method, for example `?_method=DELETE`, gives `grant_method`, as in the
  proxy. The `path` of the check is not in a release yet. (#197)
- **A read child of a grant names only the read methods.** A child grant
  or an exchanged grant with read access kept `POST` in `methods` when its
  parent had it. `POST /grants/narrow` then refused the
  `authorization_details` of that child with `invalid_body`. The proxy
  always refused the `POST` call, so no access changes. Now the child keeps
  only `GET`, `HEAD` and `OPTIONS` of the list.
  `policy::grant_narrow_methods` takes the write access of the child, and
  the Verus spec proves the rule. Method lists are not in a release yet.
  (#198)
- **HubSpot sign-ins and refreshes work after 2027-02-16.** HubSpot stops
  its OAuth v1 API on that day, and the built-in entry `hubspot` used the
  token URL `/oauth/v1/token`. Now it uses `/oauth/2026-03/token`. A
  refresh reads the URL from the catalog, so a stored connection uses the
  new URL at its next refresh. Update before that day. A catalog file of
  your own that has a `hubspot` entry needs the same change.

### Security

- **A path parameter cannot hide a dot segment from a grant.** A servlet
  server such as Apache Tomcat cuts the path parameters (`;name=value`)
  before it resolves the dot segments. It serves `/v3/notes/..;/admin` as
  `/v3/admin`. The path list of a grant took `..;` as the name of a segment.
  Thus an agent with the path list `/v3/notes/**` could call other paths of
  such a provider, and the policy hook, the approval request and the call
  log had a path that the provider did not serve. Now a grant call with such
  a segment gets 403 `grant_path`, with or without a path list. With a path
  list, an empty segment with path parameters (`/;a=1/`) gets it too. The
  path list is not in a release yet. ADR 0047.
- **An integration can have its own OAuth callback URL.** All integrations
  share `/oauth/callback`. Thus a malicious provider in the integration
  list could send the browser of a person to the consent page of another
  provider, and San Mateo then posted the code of that provider to the
  token endpoint of the malicious one. With that code, another end user
  could connect the account of the person as their own (mix-up, RFC 9700
  section 4.4). Now `custom.own_callback` = `"true"` gives an integration
  the callback URL `/oauth/callback/<integration key>`, and that URL ends
  only a flow of that integration. The default does not change: see
  Upgrade. New `SanMateo::oauth_callback_of` and `OWN_CALLBACK`. ADR 0058.
- **A remote grant call stays on the route of its integration.**
  `RemoteClient` put the endpoint of a call after
  `/grant/proxy/<integration>`, and the HTTP client then resolved the `..`
  segments. An agent gives the endpoint, and the app holds the grant
  token. Thus an endpoint such as `/../../../grants/narrow` gave the model
  of a harvest `GrantTool::write` a child grant token, and `/../slack/...`
  went past the integration list of the tool. Now `RemoteClient` refuses
  an endpoint that leaves its integration (`invalid_body`), before it
  sends. `GrantCaller` (San Mateo in the same process) did not have this
  problem.
- **A `null` does not release a grant.** `POST /grant/release` and the
  `grant_release` MCP tool read `{"grant_id": null}` as no `grant_id`,
  and ended the grant of the caller and each grant below it. Now a `null`
  `grant_id` or a `null` body gives 400 `invalid_body` and ends nothing.
  To end your own grant, send no body or `{}`.
- **A record filter with more than one action stays in its connection on
  Postgres.** `GET /records?filter=added,updated` matched the later actions
  in all connections, models and environments of the database. A sealed
  record of another connection made the read fail. A pruned record has no
  sealed data, so the reply gave its external id and times. `SqliteStore`,
  `DoStore` and `MemoryStore` did not have the error.
- **A revoked grant ends its MCP sign-in.** A grant sign-in refreshed to a
  new grant after the owner revoked the current one, or after the holder
  released it. Now that refresh revokes the sign-in and gives
  `invalid_grant`.
- **A security event ends a sign-in whose access token is expired.** The
  SSF receiver skipped each expired grant. Thus an agent that had only its
  refresh token when the event arrived got a new grant with the next
  refresh. Now the event ends that sign-in too. The receiver is not in a
  release yet.

- **A grant retry uses the call budget.** The grant proxy charged one call
  and then sent the retries that the grant holder asked for with `Retries`
  and `Retry-On`. Thus an agent with a write grant of 1 call could send a
  `POST` up to 10 times. After a 5xx the provider possibly did each write.
  Now the proxy charges each grant of the chain before each retry, and
  sends no retry when a grant has no call left. The send after a token
  refresh is not charged.
- **The end of a grant stops its retries.** The grant proxy checked the
  expiry one time, before the first send. It obeys a `Retry-After` of up
  to 60 seconds before each retry. Thus an agent that asked for `Retries`
  could write up to 9 minutes after its grant expired, and one more time
  after the owner revoked the grant. Now a retry whose wait ends after the
  expiry is not sent and not charged, and each send after the first one
  reads the chain again. The agent gets the last reply of the provider. A
  call whose grant expires before the first send gets `grant_expired`. A
  grant with transaction tokens (ADR 0045) had the expiry check, but not
  the check for a revocation.
- **An end user cannot read a secret of the session defaults.** The connect
  link has the token of the connect session, and `GET /connect/session` gave
  the holder of that token each value of `integrations_config_defaults`.
  Some fields of a Nango catalog are a secret of the developer that only
  the session defaults can set, such as `developer_token` of `google-ads`.
  Thus an end user could read it. Now a `connection_config` value is
  `REDACTED` when the catalog marks its field `secret` or `automated`, or
  does not have the field. The connect flow and the proxy use the real
  value. The built-in catalog has no such secret field.
- **An import cannot send the client secret to a host of the caller.**
  `POST /connections` and `SanMateo::import_connection` now check the
  connection config as the connect flow does. Each value must fit its
  catalog schema (`pattern`, `allowed`). A value that sets the host of a
  token or refresh URL needs a catalog rule that fixes the domain, or a
  host in the allowed hosts of the proxy. Before, a key with only
  `environment:connections:create` could import a connection with, for
  example, the Salesforce `hostname` set to its own host. The next
  refresh then sent the client secret of the integration to that host.
- **An `OAUTH1` consumer secret goes only to a permitted host.** San
  Mateo signs each `OAUTH1` request with the consumer secret, and a
  `PLAINTEXT` signature is the consumer secret. An end user could set the
  host of the request token URL with a connection config value, and an
  import (`environment:connections:create`) could set the proxy base host
  of an `OAUTH1` connection. Both now get the host rule of a token URL: an
  `allowed` list, a pattern that fixes the domain, or a host in
  `proxy.allowed_hosts`. This needs a catalog entry whose host is a free
  config value with no pattern. The built-in catalog and the Nango catalog
  have no such `OAUTH1` entry.
- **A URL pattern does not fix the domain of a host value.** The
  end-user host check said that a catalog pattern fixes the domain when it
  rejects two bare probe hosts. A pattern for a full URL, such as
  `^https://.*$` (the usual form of a URL value in a Nango catalog), rejects
  them because they have no scheme, but it accepts each host. Thus an end
  user in a connect session could set such a value to its own host. With a
  token URL from that value, the token exchange sent the client secret
  there; an import (`environment:connections:create`) did the same at the
  refresh. With a proxy base URL from that value (in the Nango catalog,
  some `API_KEY` and `BASIC` entries), the verification call and the proxy
  went to that host. Now the check also tries the value with its domain
  replaced by a probe host.
- **The call policy hook and the provider get the same path.** The hook
  (ADR 0049) and the call log got the path as the agent sent it, and the
  URL parser then removed its dot segments. Thus `/repos/acme/../../admin`
  passed a rule for `/repos/acme/`, and the provider served `/admin`. Now a
  grant call whose path the URL parser changes (`..`, `%2e%2e`, `\`, `#`)
  gets 403 `grant_path`, with or without a hook. The hook is not in a
  release yet. (#145)
- **A grant holder cannot end other grants through SSF signals.** The
  `session-revoked` event of a release or a last call named the end user,
  and a San Mateo receiver ends each grant of a named person. Thus a
  sub-agent could end the grants of other agents there, and the grant
  above its own when the two environments send to each other. Now only an
  owner revocation names the person, and a signal does not come back. The
  receiver takes a `session-revoked` with a `session` and no `user` with
  202, and it changes nothing. The transmitter is not in a release yet.
  (#151)
- **A token exchange binds its subject grant.** The first good DPoP proof
  binds a grant with `require_dpop` and no `dpop_jkt`. A token exchange
  bound only the child, so another key could still take the subject grant.
  Now it binds the subject grant too. DPoP grants are not in a release
  yet. (#159)
- **A method override does not pass the rules of a grant.** Some providers
  run the method that a header or a query parameter names. Thus an agent
  with a read grant could send a `GET` with `_method=DELETE` to a WordPress
  API, and an agent with only `POST` in its `methods` could delete with
  `X-HTTP-Method-Override: DELETE` on a Google API. The approval request and
  the call log showed the method of the request. Now a grant call that asks
  for another method with `X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`, `_method` or `_HttpMethod` gets 403 `grant_method`.
  Read grants are in 0.3. Method lists and approvals are not in a release
  yet.
- **A nested config value cannot set the host of a token URL.** A URL
  template can read a path with dots, such as
  `https://${connectionConfig.tenant.host}/oauth/token`. The end-user host
  check did not see a value with the key `tenant.host`, and with a `||` in
  the template it did not see an object `tenant`. Thus an end user in a
  connect session, or an import (`environment:connections:create`), could
  send the client secret of the integration to its own host. Now the check
  finds the value where the template reads it. This needs a custom catalog
  entry: the built-in catalog has no such URL, and the Nango catalog has one
  only as a proxy base URL (`teamwork`).
- **An MCP client cannot run a script in the login page of the app.** Any
  person can be an MCP client: the client is a URL with a metadata
  document. San Mateo took each redirect URI in that document, also a
  `javascript:` URI, and gave it to the app as `redirect_to` after an
  approval or a denial. An app that opens `redirect_to` from a script or a
  link then ran the script of the client in its own page, with the session
  of the person. An app that sends an HTTP redirect was safe: browsers do
  not run a script from a `Location` header. Now a redirect URI must be an
  `https` URL, or an `http` URL of `localhost` or a loopback address, as
  MCP 2026-07-28 says. ADR 0018.

### Upgrade

- An MCP client with a redirect URI of its own scheme (`agent://...`), or
  of `http` on another host, now gets 400 at `/oauth2/{env}/authorize`. The
  client must list an `https` or a loopback URI in its metadata document.
- The built-in `notion`, `linear`, `zendesk`, `stripe` and `discord`
  providers now check the signature of the provider. They no longer take the
  `webhookSecret` of the connection in `X-Nango-Webhook-Secret`, in
  `X-San-Mateo-Webhook-Secret` or in the query. Set the webhook secret that
  the provider gives (README, "Provider webhooks").
- In Rust, `inbound::hmac_facts` is now `inbound::signature_facts`, and it,
  `shared_secret_facts`, `signed_bytes` and `challenge_reply` have new
  parameters. The fields of `provider::WebhookChallenge` are optional.
  `WebhookSignature`, `InboundWebhook` and `InboundReport` have new fields.
  An empty `InboundReply::Challenge` is a 204. `SignatureMode` has the new
  variant `Ed25519`.
- If a provider in your integration list is not one that you trust, give
  each other `OAUTH2` integration its own callback URL. Register
  `<callback URL>/<integration key>` at the provider, set
  `custom.own_callback` to `"true"`, then remove the shared callback URL at
  the provider. While the shared URL stays registered there, the attack
  still works. `PATCH /integrations/{key}` replaces all of `custom`: send
  the other keys too.
- A frontend that reads `integrations_config_defaults` from
  `GET /connect/session` gets `REDACTED` for the values above. The keys do
  not change. If an end user had a connect link with a secret in its
  defaults, replace that secret at the provider.
- A URL host that comes from a path with dots now needs what each other
  host value needs: an `allowed` list or a pattern that fixes the domain in
  the catalog, a value in the session defaults, or a host in the allowed
  hosts of the proxy.
- An app that gives an agent `GrantTool` with a `RemoteClient` must update.
  `RemoteClient` still takes an endpoint with `..` that stays below its
  integration: it sends the resolved path.
- A grant call with a method override that differs from its method now gets
  403 `grant_method`. Send the call with the method that the provider must
  run. `SanMateo::proxy` and `/proxy` do not change.
- A grant call with a dot segment (also `..;`), a `\` or a `#` in its path now gets 403
  `grant_path`. Send the resolved path. In Rust, the endpoint of
  `SanMateo::grant_proxy` must be a path, not a full URL.
- Run the new migration `20261220053945_grant_windows` (Postgres and
  SQLite). It adds `sm_grant_windows`.
- `Store::charge_grants` takes `&[GrantCharge]` instead of `&[Uuid]`
  (`GrantCharge::plain(id)` is the old charge), and `Store` has a new
  method, `list_grant_windows`. A store outside this repository must
  move the rate window in the charge transaction with
  `store::charge_window`.
- `GrantIntegration` has four new fields and refuses an unknown field.
  Build one with `GrantIntegration::new(key, write)`. A request body
  with a misspelled rule now gives 400. `GrantIntegrationView` has
  `rules`, `GrantCheck` has `window_calls_left`, `IntegrationFit` has
  the method and tool fields, and `McpToken` has
  `authorization_details`.
- A `Store` of your own needs three new methods: `count_sealed`,
  `list_sealed` and `replace_sealed`. No migration.
- `GrantSpec`, `NarrowSpec`, `Grant`, `GrantRow`, `GrantCheck`,
  `TrustedIssuer`, `TrustedWorkload` and `McpApproval::Grant` have a new `approval` (or
  `needs_approval`) field. A struct literal must set it:
  `ApprovalMode::None` keeps the old behaviour. `ProviderCaller` has a new
  method, `approval`. A `Store` implementation needs the six new grant
  approval methods. Run the migrations.
- `GrantRow`, `GrantSpec`, `NarrowSpec` and `Grant` have the new fields
  `require_dpop` and `dpop_jkt`. Set `require_dpop: false, dpop_jkt: None`
  in a struct literal for the old behaviour. A `Store` of your own needs
  the new method `bind_grant_key`. The database stores add the migration
  `20261220054626_dpop`. The new error `Error::DpopRefused` gives 401.
- `ApiKeyRow` and `McpRefreshFamilyRow` have the new field `dpop_jkt`,
  `McpToken` has `dpop_jkt`, and `McpTokenRequest` has `dpop_proof` and
  `dpop_urls`. Set `None` (or an empty `Vec`) for the old behaviour.
  `SanMateo::authorize` refuses an API key from a DPoP sign-in: use
  `SanMateo::authorize_sender` with the proof.
- Run migration `20261220053551_grant_actor`. The server metadata of each
  token endpoint now lists the token exchange grant. `McpToken` has a new
  field, `issued_token_type`, and `McpTokenRequest` has the token
  exchange fields: a struct literal of either needs them.
- An agent that asks for retries uses more of its grant budget: one call
  for each send. Give such a grant a larger `max_uses`.
- An import (`POST /connections`) with a value that fails its schema, or
  that sets a token URL host with no domain rule, now gets 400
  (`invalid_body`). Add such hosts to `allowed_hosts`. Values for other URLs, such as the
  Salesforce `instance_url` of the proxy, do not change.
- A custom `OAUTH1` provider whose request token URL or proxy
  base URL takes its host from a config value with no pattern now refuses
  an end-user or import value for it (400 `invalid_body`). Give the value
  a pattern or an `allowed` list, add the host to `proxy.allowed_hosts`,
  or set it in the session defaults.
- A provider whose URL takes its host from a config value with a URL
  pattern (such as `^https://.*$`) now refuses an end-user or import value
  on a host that is not in `proxy.allowed_hosts` (400 `invalid_body`).
  Add the host to `proxy.allowed_hosts`, give the value a pattern that
  fixes the domain, or set it in the session defaults.

### Added

- **Catalog diff.** `san-mateo catalog-diff <file>...` shows what a new
  provider catalog changes for the integrations in use, before a restart
  takes it: each host that gets a secret (token and refresh URLs; each
  URL for `OAUTH1`), the tokens (the proxy base URL) or the end user (the
  authorization URL) under the new catalog and not under the current
  one, a new auth mode, a missing provider and the fields that change,
  with the integrations and the count of their connections. The exit
  code is 3 when a provider in use is gone, changes its auth mode or
  gets a new host, so a deploy step can stop. It writes nothing.
  `SanMateo::catalog_diff`, `CatalogDiff` and `CatalogVerdict` in Rust.
  `policy::catalog_change` and `policy::catalog_blocks`, proved in Verus
  never to hide a new host. A URL whose text does not show for certain
  which host the HTTP client uses, for example one with a `\` before an
  `@`, is a new host (issue #204). ADR 0054.
- **Camel steps through a grant.** `SanMateoComponent::with_caller` takes a
  `ProviderCaller` in place of a `SanMateo`, so a `san-mateo:` step calls
  through a grant, in the same process or against a hosted San Mateo. The
  new endpoint options `goal` and `intent`, and the headers `SanMateoGoal`
  and `SanMateoIntent`, go to the call log. An option that the grant picks
  (`connectionId`, `environment`, `baseUrlOverride`) and
  `operation=webhook` fail the route at start. `to_camel_error` now gives
  `Unauthorized` for a grant refusal and a pending approval, and
  `Unauthenticated` for an unknown grant and a DPoP refusal. All of them
  gave `Config` before. ADR 0053. (#129)
- **Finer grants.** Each integration of a grant can carry `methods`,
  `paths` (patterns such as `/repos/acme/*/issues/**`), `tools` and a
  `rate` window (`calls` in `window_ms`). Each rule only takes calls
  away, with the new refusals `grant_method`, `grant_path`, `grant_tool`
  (403) and `grant_rate_limited` (429). `POST /grant/tools/{key}/{name}`
  and the grant MCP tool `tool_call` call a tool that the grant names.
  `POST /grant/check` takes `path` or `tool`, and gives
  `window_calls_left`. `POST /grants`, `POST /grants/narrow` and an
  ID-JAG claim take RFC 9396 `authorization_details`, and each grant
  reply and grant token reply has them. The fit suggests `fit_methods`
  and `fit_tools`. `verus/policy.rs` proves that a narrowed method mask,
  path pattern list or tool list never widens, and that a rate window
  never holds more than its calls. New in Rust: `SanMateo::grant_tool`,
  `SanMateo::grant_preflight_call`, `GrantCall`, `AuthorizationDetail`.
  ADR 0047.
- **Approval-gated grants.** A grant can hold a call until a person
  approves it: `approval` is `none` (the default), `writes` or `all` on
  `POST /grants`, `POST /grants/narrow`, an MCP sign-in grant approval,
  `[[san_mateo.trusted_issuer]]` and `[[san_mateo.trusted_workload]]`. A
  child keeps the stricter mode, and so does a token exchange. A held
  call gives 403 `approval_pending` with `error.approval` (the request id
  and the link to `grant_approval_url`, `SAN_MATEO_<ENV>_GRANT_APPROVAL_URL`).
  The app decides with `POST /grant-approvals/{id}/approve` or `/deny`
  (scope `environment:grant_approvals:write`) and lists with
  `GET /grant-approvals`. The agent waits with `GET /grant/approvals/{id}`
  (`?wait_ms=` long poll), then sends the same call again: it goes
  through once. A denial gives `approval_denied`. The grant MCP server
  opens the approval page with a URL elicitation and has a
  `grant_approval` tool. `POST /grant/check` tells `needs_approval`. In
  Rust: `caller::call_when_approved`, `ProviderCaller::approval`,
  `Error::ApprovalPending` and `Error::UnknownApproval`. Five policy
  functions with Verus proofs. Migration `20261220054540_grant_approvals`
  in both database stores. ADR 0050.
- **DPoP on grant tokens.** A grant with `"require_dpop": true` takes
  only `Authorization: DPoP` requests with a DPoP proof (RFC 9449) of the
  key of its holder, so a stolen token alone does not use it. Give the
  key thumbprint (`dpop_jkt`, RFC 7638) at creation, or let the first
  good proof bind the grant. Each holder route checks the proof, a `jti`
  is good once, and a narrowed grant keeps DPoP. New in Rust:
  `dpop::DpopKey`, `RemoteClient::with_dpop`, `SanMateo::grant_sender`.
  The Verus spec proves that a DPoP grant never takes a bearer request.
  ADR 0046.
- **DPoP on MCP sign-in tokens.** `POST /oauth2/{env}/token` takes a
  `DPoP` proof. The new access token (an API key for `/mcp`, a grant for
  `/grant/mcp`) and the refresh token are bound to the key of the client,
  and the reply has `token_type` `DPoP`. A bound API key takes only DPoP
  requests with a proof of its key. A bound refresh token needs a proof
  of its key, else the sign-in is revoked. An ID-JAG with `cnf.jkt` now
  works with a proof of that key, where it was refused before. New in
  Rust: `SanMateo::authorize_sender` and `TokenPresentation`. ADR 0046.
- **Call policy hook.** An outside policy engine can refuse a grant call.
  San Mateo asks it after the grant chain allows the call and before it
  charges the call. The built-in engine speaks the OpenID AuthZEN
  Authorization API 1.0: `SanMateoBuilder::authzen(AuthzenConfig)`, or
  `SAN_MATEO_AUTHZEN_URL`, `SAN_MATEO_AUTHZEN_TOKEN` and
  `SAN_MATEO_AUTHZEN_TIMEOUT_MS` on the server. An app can give its own
  engine with `SanMateoBuilder::call_policy` and the `CallPolicy` trait.
  The preflight check asks the engine too. A deny gives
  `grant_policy_denied` (403). An error or a time out (default 2 seconds)
  gives `grant_policy_unavailable` (503, retryable): the hook fails
  closed. The call log names them `policy_denied` and
  `policy_unavailable`. `policy::policy_hook_verdict`, proved in Verus to
  allow a call only on a permit. ADR 0049.
- **Workload identity and token exchange** (ADR 0048). An environment can
  trust workload issuers (`EnvironmentConfig::trusted_workloads`,
  `[[san_mateo.trusted_workload]]`): SPIRE with a SPIFFE `trust_domain`, a
  CI token service, a cloud workload token. A workload sends its assertion
  to `/oauth2/{env}/token` with the JWT bearer grant (the MCP workload
  identity federation shape, no client secret) and gets a grant or an API
  key. The token endpoint also takes RFC 8693 token exchange: a grant
  token as `subject_token` and a workload assertion as `actor_token` give
  a child grant that the workload holds. Each integration of the child
  gets the lowest access of the parent, the actor issuer and `scope`
  (`policy::exchange_access`, with Verus proofs that an exchange never
  widens the parent or the actor). A grant now has `actor` (`issuer`,
  `subject`) in `GET /grants`, `GET /grants/{id}` and the grant tree.
  Migration `20261220053551_grant_actor` (both stores) adds
  `actor_issuer` and `actor_subject` to `sm_grants`.
- **Delegation chains that a downstream can read.** For each integration
  that the owner lists in `EnvironmentConfig::txn_tokens` (or the
  `[san_mateo.txn_token]` table, with the key in the variable of
  `key_env`), a grant call carries a signed transaction token in the
  `Txn-Token` header: `typ` `txntoken+jwt`, RS256, `sub` the end user,
  `act` the grant of the call, `actchain` the grants above it, root
  first, and `txn` the `metadata.uid` of the OCSF event of the call.
  `intent = true` adds `agentic_ctx.intent`. The public keys are at the
  open route `GET /txn-token/{env}/jwks`. A token lives at most 5
  minutes and never past its grant chain: `policy::txn_token_expiry_ms`,
  proved in Verus. The OCSF export adds `unmapped.san_mateo.act` and
  `unmapped.san_mateo.actchain` to each event. New in Rust:
  `TxnTokenConfig`, `ocsf_event_in_chain`, `ActChain` and
  `sig::rs256_public`. ADR 0045.
- **Provider catalogs in TOML.** A catalog file can now be TOML, with the
  keys of the Nango `providers.yaml` format: one table for each provider,
  `alias` and `inbound_webhook` included. A `.toml` name gives TOML, and
  each other name gives YAML as before. This holds for `catalog` in
  `[san_mateo]`, `SAN_MATEO_PROVIDERS_FILE`, the autumn-web
  `providers_file` and the Python `catalog` path. New in Rust:
  `Catalog::from_toml_str`, `Catalog::from_toml_file` and
  `Catalog::from_file`. New in Python: the `catalog_toml` keyword of
  `SanMateo.open`. ADR 0043.
- **Grant runway.** `GET /grants/{id}/runway` (scope
  `environment:grants:read`) tells when a grant stops: at the first
  expiry of its chain, or earlier when the calls of a grant of the chain
  run out at the rate of a recent window (`?window_ms=`, default one
  hour). The calls of the grants below count, because they share the
  calls. The holder of a grant token reads `GET /grant/runway` (and
  `?grant_id=` for a grant below it); it sees no id of a grant above
  it. The grant MCP server has a `grant_runway` tool.
  `SanMateo::grant_runway`, `SanMateo::holder_grant_runway` and
  `GrantRunway` in Rust. `policy::grant_runway_ms`, proved in Verus
  never to give more time than the calls left buy. ADR 0042.
- **Holder grant tree.** `GET /grant/tree`: the holder of a grant token
  sees the delegation tree of its grant, or with `?grant_id=` of a grant
  narrowed from it, in the shape of `GET /grants/{id}/tree`. It never
  shows a grant above or beside the holder (404 `unknown_grant`). The
  grant MCP server has a `grant_tree` tool. `SanMateo::holder_grant_tree`
  in Rust. The reach is the reach of the release. ADR 0041.
- **Grant release.** `POST /grant/release`: the holder of a grant token
  ends its own grant, or with `grant_id` a grant narrowed from it, and
  each grant below. It never reaches a grant above or beside the holder
  (404 `unknown_grant`). The reply has `ended`, the number of grants that
  stopped. The grant MCP server has a `grant_release` tool.
  `SanMateo::release_grant` and `GrantRelease` in Rust.
  `policy::grant_release_reaches`, proved in Verus. ADR 0040.
- **`Store::list_end_user_grants`.** The grant tree, the grant runway, the
  grant fit, a grant release and a security event read all grants of the
  environment to find those of one end user. Now they read only the grants
  of that end user. The method has a default that filters `list_grants`,
  so a store of your own still compiles. The migration
  `20261224080000_grant_end_user_index` (all stores) adds the index
  `sm_grants_end_user` on (environment, end_user_id, created_at, id), so
  the cost does not grow with the grants of the environment. On Postgres,
  writes to the grants wait while the migration makes the index.
- **`Store::list_connection_keys` and `Store::get_connections`.** The sync
  scheduler and `GET /sync/status` read only the id and the connection id
  of each connection of an integration, not the full rows. The scheduler
  then reads the full rows of the due connections in one read. SQLite at
  8000 connections: the background tick does 171,674 VM steps, not
  267,579 (-35.8 %), and `GET /sync/status` 99,640, not 148,622 (-33.0 %).
  Postgres does not change. Both methods have a default, so a custom
  `Store` still compiles (`docs/perf/ledger/README.md`).
### Fixed

- **A reconnect keeps the last read of a connection.** A reconnect, or an
  import over a stored connection, set `last_fetched_at` to null. The
  health report then counted the idle time from the creation, so a
  connection that a caller read one day ago was `idle` with the next step
  `review`. Now only a read changes `last_fetched_at`, in each store, and
  `GET /connection/{id}` shows the last read after a reconnect. A token
  refresh or a metadata change at the same time as a read also keeps the
  read time. For an app with its own `Store`: `upsert_connection` on a
  stored connection and `update_connection` must keep the stored
  `last_fetched_at` (the conformance suite checks it). No migration.
- **A denied `OAUTH1` connect tells the integrator.** X/Twitter sends a
  denial back with only `denied=<request token>`. The callback found no
  flow, so the end user saw `invalid_oauth_state` and no `auth` webhook
  went out. Now it gives `authorization_denied` and sends the failure
  webhook. The message no longer holds the request token. Issue #123.
- **The grant tree shows no limit for a used grant with no limit.**
  `GET /grants/{id}/tree` gave such a grant a `calls_left` and an
  `effective_calls_left` near 2^64, not `null`. Its children counted in
  the `promised` calls of their parent, so a tree with no limit at all
  said `oversubscribed`. `POST /grant/check` gave `null`.
- **A denied consent is a 400, not a 502.** When the end user says no at
  the provider, `GET /oauth/callback` showed the correct page with status
  502, so a normal choice counted as a server error. The code stays
  `authorization_denied`. A provider that reports its own failure in the
  redirect (`server_error`, `temporarily_unavailable`) still gives 502,
  now with the new code `authorization_failed`, also in the `auth`
  webhook. `openapi.yaml` lists each error status of the callback and of
  `GET /oauth/connect/{key}`.
- **`san-mateo plan` makes no SQLite file.** With a `sqlite://` path that
  did not exist, the plan made an empty database file and failed with
  `no such table`. Now the plan opens the file read-only
  (`SqliteStore::open_read_only`). When the SQLite file or the tables do
  not exist, on SQLite and on Postgres, it gives a warning and shows each
  integration as new. New `SqliteStore::is_migrated` and
  `PgStore::is_migrated`.
- **`RemoteClient` keeps a failed token refresh.** A hosted San Mateo
  answered `refresh_failed`, and `RemoteClient` gave `Error::Upstream`
  (`UpstreamError` in Python) with the code `upstream_error`. Now it gives
  the same `Error::Provider` (`ProviderError`) as `GrantCaller`, with the
  same code and the same `is_retryable`. The other provider codes and
  `invalid_template` keep their kind too. For this, the body of a provider
  error has a new optional field, `error.upstream_status`: the HTTP status
  that the provider gave. A reply of an older server has no such field,
  and the error is then retryable, as before (issue #73).
- **The grant tree holds each field of a grant.** `GET /grants/{id}/tree`
  and `GET /grant/tree` left out `end_user_id`, `require_purpose`,
  `created_at`, `revoked_at`, `approval`, `require_dpop`, `dpop_jkt` and
  `authorization_details`. Now each node has the fields of
  `GET /grants/{id}`, as ADR 0039 says (#113).
- **The grant call log has each refused call.** A grant call that San
  Mateo refuses because it cannot read it was not in the log: a bad goal
  or intent, a bad `Retries` or `Retry-On` header, a tool body that is not
  valid, or a body that is too large. Now `GET /grants/{id}/calls` and
  `GET /audit/ocsf` have it, with the new verdict `invalid_request`. The
  reply does not change. The entry keeps no bad text. New in Rust:
  `policy::GRANT_INVALID_REQUEST`, `SanMateo::log_invalid_grant_call`,
  `CallPurpose::valid_texts` and `CallPurpose::valid_from_headers`.
  ADR 0023.
- **The proxy explain asks the refresh gate.** After a failed token
  refresh, `/explain/proxy/{path}` said `allowed: true` and
  `refresh_first: true` for an expired token, but the proxy refused the
  call. Now it gives `allowed: false` with `connection_refresh_backoff` or
  `connection_refresh_exhausted`. `refresh_first` and `refresh_on_401` are
  `false` while a refresh cannot start. Issue #84.
- **A grant fit or runway of exactly 1000 calls is complete.** With 1000
  entries in a call log, `GET /grants/{id}/fit` and the runway routes read
  each entry but gave `complete: false`. Now `complete` is `false` only
  when the log has an entry that the read did not count. For the runway,
  that entry must also be in the window. Issue #140.
- **One approval sends one call.** An agent could add `Retries` and
  `Retry-On` to a call that a person approved. After a 5xx the proxy then
  sent the approved write up to 10 times. Now an approved call gets
  no retry, and the next send asks a person again. The send after a token
  refresh does not change. ADR 0050 (#158).
- **A grant retry carries a live transaction token.** The grant proxy made
  the `Txn-Token` one time, so a retry after a wait longer than its life
  went out with an expired token. Now each retry, and the send after a
  token refresh, has a new token with the same `txn`. `exp` has whole
  seconds: a call in the last part-second of a grant now gives
  `grant_expired`, and a retry that would go out after the grant ends is
  not sent or charged. New in Rust: `policy::txn_token_live`, with Verus
  proofs. ADR 0045. Issue #165.

### Changed

- **A token refresh reads the connection two times, not three.** The first
  write of a new token uses the row that the refresh read under the lease.
  The version check finds a change during the token call, and then the
  refresh reads the row again. Statements of one hour of refresh sweeps:
  -14 % on Postgres and on SQLite.
- **A connect compiles the pattern of a catalog field one time.** Each check
  of a value of the end user compiled its pattern again, two times for a
  value that can set a host. Now the catalog keeps each compiled pattern.
  The checks do not change. `cargo xtask bench connect_flow` (one Zendesk sign-in, from the
  session to the callback): instructions -21.2 %, heap blocks -20.2 %, heap
  bytes -22.7 % (`docs/perf/connect_flow/README.md`).
- **One body for the two SQLite stores.** `SqliteStore` and `DoStore`
  compile the same file, `crates/san-mateo-sqlite/src/store.rs`, so a
  store change is one edit. `san-mateo-sqlite` has a new feature `exec`
  with `DoStore` and its statement API. `san-mateo-workers` exports them
  again: its public paths and its behaviour do not change. ADR 0036.
- **A pause of all syncs of an integration writes in batches.** `POST
  /sync/pause` and `POST /sync/start` with no `connection_id` sent one
  write and one commit for each connection and sync. Now a store changes
  many states with one statement: up to 1,000 on SQLite and 50 on Postgres.
  The states do not change. With 8,814 sync states: Postgres 8,814 to 177
  statements, SQLite 8,814 to 9 statements and 8,814 to 1,332 page writes
  (`docs/perf/ledger/README.md`). `Store` has the new method
  `set_syncs_paused`, with a default. When a connection goes away during the
  request, the error is the same, but other states can be changed than
  before.
- **The grant list, the grant tree and the call log make no JSON value for
  each item.** `GET /grants`, `GET /grants/{id}/tree`, `GET /grant/tree`,
  `GET /grants/access` and `GET /grants/{id}/calls` write each item from
  its row. The replies keep their bytes. `cargo xtask bench grant_reads`
  (a list of 400 grants, a tree of 4 and a log of 100 calls): instructions
  -53.8 %, heap blocks -75.2 %, heap bytes -49.5 %
  (`docs/perf/grant_reads/README.md`).
- **A poll of the pending approval requests reads no old requests.** A
  store keeps each approval request, and a request with no decision keeps
  the state `pending`. So `GET /grant-approvals?status=pending` read back
  through all requests of the environment. Now the list for `pending`
  starts 15 minutes in the past and the list for `approved` 20 minutes
  (`policy::approval_live_since`, proved in Verus): no older request can
  be live. The replies do not change. With 16,000 requests, a poll goes
  from 64,845 to 17 VM steps on SQLite and from 5,442 to 2 buffers on
  Postgres (`docs/perf/ledger/README.md`). `Store::list_grant_approvals`
  has the new parameter `since`. Approval-gated grants are not in a
  release yet.
- **A call makes no value for DPoP or for an approval that it does not
  use.** Each call with a secret key or a grant token made the URLs of a
  DPoP proof, also with no proof. Each grant call hashed its full body for
  the approval step, also when no grant of the chain asks for an approval.
  The checks and the hashes do not change. `cargo xtask bench proxy_load`:
  instructions -12.8 %, heap blocks -10.3 %. `cargo xtask bench
  grant_proxy`: instructions -21.4 %, heap blocks -14.0 %, and more with a
  request body (`docs/perf/grant_proxy/README.md`).
- **The OCSF export writes each event from the row of its call.** `GET
  /audit/ocsf` made a JSON value for each event, about 20 maps, and
  dropped it after the write. Now it writes the text directly. The reply
  keeps its bytes. `cargo xtask bench audit_export` (a page of 1,000
  events): instructions -65.6 %, heap blocks -95.2 %, heap bytes -78.7 %
  (`docs/perf/audit_export/README.md`).
- **`paginate` makes no copy of the records of a page.** Each page was
  copied two times: one time to count the records and one time to return
  them. Now `SanMateo::paginate`, and `paginate` of a sync or an action,
  move the records out of the parsed reply. The results do not change.
  `cargo xtask bench sync_run` (a sync that reads and saves 1,000
  contacts): instructions -25.2 %, heap blocks -58.3 %, heap bytes
  -39.5 % for each run (`docs/perf/sync_run/README.md`).
- **A grant proxy call reads its connection one time.** `grant_proxy`
  picks the connection of the end user, then the proxy read the same row
  from the store again. Now the proxy uses the row that the grant picked:
  one `SELECT` less for each grant call on Postgres and SQLite. With no
  call policy hook, the call makes no `PolicyCall`. The `grant_proxy`
  workload (`cargo xtask bench grant_proxy`) goes from 163,271 to 154,735
  instructions (-5.2 %) and from 213 to 187 heap blocks (-12.2 %) for each
  call (`docs/perf/grant_proxy/README.md`).
- **The core uses the 0.11 generation of the RustCrypto hashes and AEAD.**
  `hmac` 0.13, `sha1` 0.11, `sha2` 0.11 and `aes-gcm` 0.11, with no
  default features that the core does not use. These crates are not in
  the public API, and sealed values, lookup hashes and webhook signatures
  have the same bytes (`tests/stored_formats.rs`). The core was the only
  crate on the old generation, so the graph had each crate two times. The
  duplicate crates (`cargo xtask deps`) go from 7 to 2 for the WebAssembly
  core, from 13 to 7 for the server and from 43 to 32 for the workspace.
- **An MCP tool call does not build the REST router again.** Each tool call
  of `POST /mcp` and `POST /grant/mcp` made all the routes of the API, used
  one of them and dropped them. Now an API router keeps one REST router for
  its tool calls. The first tool call makes it. A `proxy` tool call with a
  4 KiB reply uses 48.2 % fewer instructions and 50.9 % fewer heap blocks.
  The replies do not change. See `docs/perf/grant_mcp/`.
- **An MCP tool call makes no copy of the reply body.** The tools of
  `POST /mcp` and `POST /grant/mcp` copied the parsed reply two or three
  times on its way to the client. Now the body moves into the reply. A
  `proxy` tool call with a 4 KiB reply uses 37.1 % fewer instructions and
  52.0 % fewer heap blocks. The replies do not change. See
  `docs/perf/grant_mcp/`.
- **`tools/list` of the two MCP servers builds no JSON tree.** The names,
  descriptions and schemas of the tools are constants, but each request of
  `POST /mcp` and `POST /grant/mcp` built them again. Now each server makes
  the JSON text of its tools one time. `POST /mcp` still shows only the
  tools that the key can call. The start of an MCP session on both servers
  uses 54.3 % fewer instructions and 72.1 % fewer heap blocks. The replies
  do not change. See `docs/perf/mcp_session/`.
- **The connect pages tell the person what to do next.** Each error page
  and each form error has a next step, such as "Go back to the app to get
  a new link". A provider error shows no developer text, and the code has
  its own line. The OAuth result page names the integration by its display
  name. A form error marks the field with `aria-invalid`. A form success
  closes the popup, as the OAuth flow does, and a form with an expired
  connect session sends `AUTHORIZATION_FAILED` to the opener. The message
  for a config value that fails its pattern has the pattern and the
  catalog example, also in the JSON error. (#86)
- **A SQLite record save writes only a pruned record with the same
  data.** `SqliteStore` and `DoStore` sent `UPDATE ... AND data = ''`
  for each record of a save batch with the same data, to put back the
  data of a pruned record. For a record that is not pruned, the update
  changed no row. Now the read of the record also tells if it is pruned
  (as in `PgStore`), and the store sends the update only for a pruned
  record. In the ledger profile (20 save batches of 100 records and 20
  delete batches of 20), the statements go from 4,880 to 3,795 (-22 %)
  and the VM steps from 119,405 to 107,628 (-9.9 %), with the same
  results. See `docs/perf/ledger/record-restore-*`.
- **A SQLite record batch reads its records with one statement.**
  `SqliteStore` and `DoStore` read the state of each record of a save or
  delete batch with its own `SELECT`. Now one statement reads the states
  of all records of the batch (`json_each` over the ids, then a primary
  key search for each id), as in `PgStore`. A batch with a repeated id
  still reads one record at a time, so each write sees the write before
  it. In the ledger profile (20 save batches of 100 records and 20 delete
  batches of 20), the statements go from 3,795 to 1,435 (-62 %) and the
  VM steps from 107,628 to 98,108 (-8.8 %), with the same results. On a
  Durable Object, each statement is a call into the SQL API: a save of
  100 records makes 99 fewer calls. See `docs/perf/ledger/record-read-*`.
- **`GET /records` writes the stored JSON of each record with no parse.**
  The route puts `_nango_metadata` into the JSON text that `save_records`
  stored, in the place that the `Value` path gave it. The reply has the
  same bytes. `cargo xtask bench records_page`: instructions -55 %, heap
  blocks -79 % for each call (`docs/perf/records_page/README.md`).
  `SanMateo::list_records` does not change.
- **`GET /records` writes the `_nango_metadata` of each record with no
  heap blocks.** The cursor and the RFC 3339 times go into the reply
  directly, not into a `String` for each field first. The bytes do not
  change. `cargo xtask bench records_page`: instructions -12.1 %, heap
  blocks -44.0 % for each call (`docs/perf/records_page/README.md`).
- **A SQLite sync state write is one statement.** `SqliteStore` and
  `DoStore` wrote a sync state in a write transaction of five statements:
  `BEGIN IMMEDIATE`, a check that the connection exists, a read of the
  stored state, the upsert and `COMMIT`. Now they send one upsert. Its
  `json_set` keeps the stored `paused`, `frequency_override_ms` and
  `checkpoint`, as the `PgStore` upsert does. An unknown connection still
  gives `Error::UnknownConnection`. In the ledger profile of one tick at
  8,000 connections, statements go from 2,023 to 1,239 and write
  transactions from 197 to 1, with the same results and the same page
  writes. See `docs/perf/ledger/sqlite-sync-write-*`.
- **An inbound webhook makes no copy of the payload for its forward event.**
  `WebhookEvent::body` writes a `forward` event from the payload in its
  place, not from a new `Value` that `to_json` made. The bytes and the
  signature do not change. `receive_webhook` gives the payload to its last
  use (the last forward event or webhook handler) and copies it only for
  the uses before that one. `cargo xtask bench webhook_receive` (a GitHub
  `push` of 5 KiB): instructions -21.7 %, heap blocks -43.4 % for each
  call (`docs/perf/webhook_receive/README.md`).
- **A page of records starts at its cursor.** The stores asked for the
  records after a cursor with `updated_at > ? OR (updated_at = ? AND id >
  ?)`. The index had no start bound, so each page of `GET /records` read
  all rows before its cursor again. Now `PgStore`, `SqliteStore` and
  `DoStore` compare `(updated_at, id) > (?, ?)`. In the ledger profile at
  8,000 connections (307 record pages), they go from 3,120,451 to 485,584
  VM steps on SQLite (-84 %) and from 37,926 to 7,032 buffers on Postgres
  (-81 %), with the same results. No schema change. See
  `docs/perf/ledger/cursor-reads-*`.
- **A page of the refresh sweep starts at its cursor on Postgres.** Tokens
  that expired and have no refresh token stay in the range of the sweep, so
  each tick reads all of them in pages. `PgStore` asked for the rows after
  the cursor with an `OR` that is no start bound of the index, so each page
  read all rows before its cursor again. Now it compares
  `(credentials_expires_at, id)` as one row. In the ledger profile at 8,000
  connections (one hour of ticks), the pages go from 502,084 to 94,790
  buffers (-81 %), with the same results. No schema change. See
  `docs/perf/ledger/refresh-sweep-*`.
- **The connection list and the provider list make no copy of the rows for
  the reply.** `GET /connections` and `GET /providers` write each item from
  its row, not from a `serde_json::Value` tree. The bytes do not change.
  `cargo xtask bench connections_list` (500 connections): instructions
  -54.7 %, heap blocks -74.3 % for each call. `cargo xtask bench
  providers_list` (1000 providers): instructions -63.3 %, heap blocks
  -99.6 % (`docs/perf/connections_list/README.md`,
  `docs/perf/providers_list/README.md`).
- **The refresh sweep reads only tokens that a refresh can renew.** An
  expired token with no refresh token stayed in the range of the sweep, so
  each tick read all of them again. Connections have a new column
  `refreshable`, in all stores, and the index of the sweep holds only the
  refreshable rows. In the ledger profile at 8,000 connections (one hour of
  ticks), the page reads go from 2,715,877 to 24,277 VM steps on SQLite and
  from 94,906 to 2,315 buffers on Postgres. **Breaking:** `ConnectionRow`
  has the field `refreshable`, which a struct literal must set, and a
  `Store` of your own must leave out the rows with `false` in
  `connections_expiring_before`. `RefreshReport::skipped` does not count
  these rows. **Upgrade:** migration `20261226220000` adds the column and
  builds the index again, with a short lock on `sm_connections`. Stored
  rows start as refreshable, and the sweep corrects at most 100 a tick.
  ADR 0059.
- **`san-mateo keys` reads only the start of each sealed value on
  Postgres.** The count of the values of a key read all of each large
  record to find the key id in its first characters. In the ledger profile
  at 8,000 connections, with records of 0.3 to 100 KB, the command goes
  from 50,039 to 22,809 buffers. `san-mateo reseal` ends with the same
  count. No schema change.
- **A small record prune no longer scans the records table on Postgres.**
  `PATCH /records/prune` joined its due records again to `sm_records`, with
  a scan of the records of all connections. `PgStore` now updates the rows
  that it locked by their `ctid`. In the ledger profile at 8,000
  connections, the prune after each sync goes from 75,023 to 18,141
  buffers. No schema change.
- **A record prune no longer reads the pruned records twice.** After its
  update, `PATCH /records/prune` asked if a record at or before the cursor
  still has data, and that read passed each record that was already
  pruned. The stores now know it from the prune itself, or look only after
  the last pruned record. In the ledger profile at 8,000 connections, the
  prune after each sync goes from 160,711 to 75,023 buffers on Postgres
  and from 778,986 to 408,243 VM steps on SQLite. The reply does not
  change (`docs/perf/ledger/prune-more-after/plans.md`).

### Fixed

- **`GET /records` gives each number with the digits it was saved with.**
  The route parsed the stored JSON again. Without the `float_roundtrip`
  feature of `serde_json`, the parse can give a different `f64` for some
  numbers: a save of `4.02378584955572e-28` came back as
  `4.0237858495557197e-28`. `SanMateo::list_records` still parses.
- **The audit export gives each call to a collector that keeps its
  cursor.** `GET /audit/ocsf` paged on the start time of the calls, but a
  call enters the log when it ends. A collector whose cursor passed the
  start of a slow call never got that call. Now the export pages in the
  order in which the calls entered the log, so `time` can go back between
  two events. A cursor from before the upgrade still works. A cursor that
  names no call of the environment gives 400. Calls that a collector missed
  before the upgrade do not come again: read the export once with no
  cursor, and drop the known `metadata.uid` values. **Breaking for a
  `Store` of your own:** `after` of `list_environment_grant_calls` is the
  id of a row, and the rows come in the order of their inserts. The
  database stores add the migration `20261224013728_grant_call_seq`. It
  writes each row of `sm_grant_calls` once and holds the lock of the table
  on Postgres, so plan for it with a large log. On SQLite, stop each
  process of the older version first: its new rows get no place in the
  export. ADR 0022, issue #164.

## 2026-12-17 release

| Crate | Version |
|---|---|
| `san-mateo-sqlite` | 0.5.0 |
| `san-mateo-server` | 0.3.1 |
| `san-mateo-workers` | 0.3.1 |

The other crates keep their 0.3 release versions.

### Breaking changes

- **`san-mateo-sqlite` uses `rusqlite` 0.43**, the version of
  `autumn-harvest-sqlite` 0.12. The crate re-exports `rusqlite`, and
  `SqliteStore::with_connector` takes its `Connection`. With 0.4.0, an app
  on Harvest 0.12 held two `rusqlite` versions: a connection or an error of
  one did not fit the other. `san-mateo-server` 0.3.1 and
  `san-mateo-workers` 0.3.1 move to `san-mateo-sqlite` 0.5. Their APIs do
  not change.

### Upgrade

1. Move `san-mateo-sqlite` to 0.5 and your own `rusqlite` to 0.43.
2. Move `san-mateo-server` and `san-mateo-workers` to 0.3.1 if you use them.

## 2026-12-16 release (San Mateo 0.3)

| Crate | Version |
|---|---|
| `san-mateo` | 0.3.0 |
| `san-mateo-postgres` | 0.4.0 |
| `san-mateo-sqlite` | 0.4.0 |
| `san-mateo-server` | 0.3.0 |
| `san-mateo-camel` | 0.3.0 |
| `san-mateo-workers` | 0.3.0 (first release) |
| `san-mateo-harvest` | 0.7.0 |
| `autumn-plugin-san-mateo` | 0.7.0 |

All crates need the same release of `san-mateo`, so all of them get a new
minor version. This release has two security fixes for the OAuth callback
and for unverified webhooks, and more fixes below. Upgrade soon.

### Breaking changes

- **autumn-web and autumn-harvest 0.12.** `autumn-plugin-san-mateo` 0.7.0
  needs autumn-web 0.12, and `san-mateo-harvest` 0.7.0 needs autumn-harvest
  0.12. Their 0.6.0 releases make the same move on `san-mateo` 0.2. Apps on
  autumn-web 0.11 or autumn-harvest 0.11 stay on 0.5.0.
- `WebhookSender::new` takes a `Runtime` as its second argument. It makes
  the wait between retries.
- `KeyExchange`, `ReqwestTransport`, `SanMateoBuilder::tls_key_exchange`
  and `SanMateo::tls_key_exchange` need the `reqwest` feature, which is
  on by default. A crate that depends on `san-mateo` with
  `default-features = false` must pick a signature backend, `aws-lc` or
  `rustcrypto`.
- `TrustedIssuer` and `TrustedIssuerSettings` have the new field
  `require_purpose`, and `McpApproval::Grant` has it too. Code that builds
  them with a struct literal must set it. `TrustedIssuer::new` sets
  `false`.
- `ProxyRequest` has the new field `purpose`. `GrantRow`, `GrantSpec`,
  `NarrowSpec` and `Grant` have the new field `require_purpose`, and
  `GrantCallRow` has `goal` and `intent`. Code that builds them with a
  struct literal must set them. The database stores add the migration
  `20261208162600_grant_call_purpose`.
- The `proxy` tool of `/grant/mcp` and the harvest `GrantTool` list `goal`
  and `intent` as required in their input schemas. A call without them
  still works on a grant that does not require them.
- The `Store` trait has the new method `list_environment_grant_calls`.
  The Postgres and SQLite stores add the migration
  `20261208014003_grant_call_audit_index`.
- `EnvironmentConfig` has the new field `trusted_issuers`, and
  `McpTokenRequest` has the new fields `assertion`, `client_assertion` and
  `client_assertion_type`. Code that builds them with a struct literal
  must set them. The `Store` trait has the new method `use_assertion`, and
  `purge_expired` also deletes expired assertion uses. The Postgres and
  SQLite stores add the migration `20261207201012_assertion_uses`.
- An MCP request with an unknown `MCP-Protocol-Version` now gets a
  JSON-RPC error (`-32022`) with the supported versions, not the REST
  error body. The status is still 400.
- `san_mateo_server::ServerConfig` has the new fields `settings` and
  `integration_secrets`, and `EnvironmentConfig` has the new field
  `grant_connect_url`. Code that builds them with a struct literal must
  set them. `EnvironmentConfig::new` sets it to `None`. The same applies
  to the new field `oauth_login_url`.
- The `Store` trait has the new methods `insert_mcp_auth_request`,
  `get_mcp_auth_request`, `decide_mcp_auth_request` and
  `take_mcp_auth_code`. `ApiKeyRow` has the new field `expires_at`.
  `purge_expired` also deletes expired MCP sign-ins. The Postgres and
  SQLite stores add the migration `20261207014123_mcp_auth`.
- The `Store` trait has the new methods `insert_mcp_refresh_family`,
  `rotate_mcp_refresh_token`, `set_mcp_refresh_access` and
  `revoke_mcp_refresh_family`. `McpAuthRequestRow` has the new field
  `client_refresh`. The database stores add the migration
  `20261207141434_mcp_refresh`.
- `McpApproval` variants have the new field `refresh_for_ms`, `McpToken`
  has `access_id` and `refresh_token`, `McpTokenRequest` has
  `refresh_token`, and `McpSignIn` has `refresh`.
- `ApiKey` has the new field `expires_at`, and `Error` has the new variant
  `UnknownSignIn` (404, `unknown_mcp_sign_in`).

### Security

- **The OAuth callback needs the browser that started the flow.**
  `GET /oauth/connect/{key}` sets a cookie for the flow, and
  `GET /oauth/callback` refuses a browser without it
  (`invalid_oauth_state`). Before, an end user could start a flow in
  their own connect session and send the provider URL to another person.
  When that person agreed, the connection got the tokens of that person
  and the end user of the sender. This applies to `OAUTH2`, `OAUTH1` and
  `APP`. RFC 9700, section 4.7.1.

  Upgrade: open `GET /oauth/connect/{key}` in the browser of the user
  (the connect page and the frontend SDK popup do this). A server that
  reads the 302 itself and gives the provider URL to a browser must also
  give the cookie. A host that calls `SanMateo::oauth_callback` from its
  own route can check `SanMateo::oauth_browser_binding`.
- **An unverified webhook starts no sync handler.** With
  `allow_unverified_webhooks`, a webhook with no signature, or with no
  secret to check it, still sends the `forward` event with
  `unverified: true`. It no longer starts the `on_webhook` handlers of the
  syncs. Before, a caller with no key could name a connection
  (`connectionId` or a routing value) and run its handlers with any body.
  The handler got no unverified flag, and its records went to the product
  as provider data. The reply and the explain show `handlers: 0` and no
  handler names for such a webhook.

  Upgrade: to run a handler, sign the webhooks. Set the integration
  webhook secret for a provider with a signature config, or a
  `webhookSecret` in the connection metadata for a provider without one.

- **A nested JSON body does not stop the server.** `serde_json` before
  1.0.157 started its depth count again in each nested
  `$serde_json::private::RawValue` string (RUSTSEC-2026-0650). San Mateo
  reads the body of `POST /webhook/{env}/{key}` into a JSON value before
  the signature check, and the token endpoint reads a client assertion
  before its signature check. One unsigned request of less than 1 MiB
  overflowed the stack of the worker thread, and the full process stopped.
  The workspace now needs `serde_json` 1.0.157 or later. Upgrade: an app
  with its own `Cargo.lock` runs `cargo update -p serde_json`.
- **A connection list does not give the shared webhook secret.** For a
  provider with no signature config, the `webhookSecret` of the connection
  metadata is the auth of `POST /webhook/{env}/{key}` (ADR 0010). `GET
  /connections`, `GET /connection`, the MCP tool `connections_list` and
  `SanMateo::list_connections` gave it, so a key with only
  `environment:connections:list` could send webhooks that San Mateo
  accepted as verified. Now a list removes this key from the metadata.
  `GET /connections/{id}` (scope `environment:connections:read_credentials`)
  still gives it. Upgrade: a client that writes the listed metadata back
  with `POST /connections/metadata` (replace) now removes the secret, and
  the webhooks of that connection fail closed. Use `PATCH` (merge) or send
  the secret again.
- **A create key cannot replace a connection.** `POST /connections`
  replaced a connection that exists: its credentials, connection config,
  end user and webhook URL. A key with only
  `environment:connections:create` could do this. Now the import refuses a
  connection that exists with 403 unless the key also has
  `environment:connections:update` (or full access). A new connection
  needs only the create scope, as before. `SanMateo::import_connection` in
  Rust and Python still replaces: it has no key. Upgrade: give
  `environment:connections:update` to a key that imports again to replace
  credentials.
- **A key with an expiry cannot make access that lives longer.** An MCP
  sign-in access token is an API key with an expiry. It could make an API
  key with no expiry (`POST /environments/{env}/api-keys`), a grant of up
  to 366 days (`POST /grants`), or approve a new MCP sign-in of up to 366
  days (`POST /oauth2/requests/{id}/approve`). Thus a one-hour token gave
  itself access for a year. Now the new key gets the expiry of the caller
  key, and the life of a grant, an approved access token and an approved
  refresh life stop at that expiry. A key with no expiry, and the secret
  key of the configuration, work as before. The Rust API has
  `SanMateo::create_api_key_as` and `SanMateo::create_grant_as`, and
  `Principal` has a new field `expires_at`.
- **A refresh does not reset the call limit of a grant sign-in.** A
  `/grant/mcp` sign-in with `max_uses` and a refresh token got a new root
  grant with the full `max_uses` at each refresh. Thus a client that
  refreshed got more calls than the app approved, until the end of the
  sign-in. Now the grant of a refresh has only the calls that the old
  grant had left. The old grant is revoked before the count, so no call
  can come between.

### Added

- **See who an agent delegated to, and the calls that they share.**
  `GET /grants/{id}/tree` (scope `environment:grants:read`) and
  `SanMateo::grant_tree` give the grant and each grant narrowed from it,
  depth first. Each node has its own standing and its standing in the
  full chain (`live`, `revoked`, `expired`, `exhausted`), and the calls
  left of both. The grant proxy charges each call to each grant of the
  chain, so the children share the calls of their parent. `promised` and
  `oversubscribed` show when the live children were promised more calls
  than the parent has left. `verus/policy.rs` proves that a grant that
  is not live refuses each call, and that a chain is live only when each
  of its grants is live. See ADR 0039.
- **Fit a grant to what the agent did.** `GET /grants/{id}/fit` (scope
  `environment:grants:read`) and `SanMateo::grant_fit` read the call log
  of a grant and of each grant narrowed from it. For each integration,
  the fit is `drop` (no allowed call), `read` (no allowed write) or
  `write`. `narrow` is a body for `POST /grants/narrow`. The reply also
  counts the refused calls by verdict and lists the integrations that
  the agent asked for and the grant does not list. `verus/policy.rs`
  proves that the fit never adds write access and that the fitted grant
  allows each counted call. See ADR 0038.
- **See why a provider webhook passes or fails.** `POST
  /explain/webhook/{key}` (scope `environment:connections:list`), the MCP
  tool `webhook_explain` and `SanMateo::explain_webhook` take the same raw
  body, headers and query as `POST /webhook/{env}/{key}` and give the
  outcome (`accepted`, `challenge` or `rejected`) with the refusal code,
  the facts and decision of each signature check, how the connections
  were found, the connections and their sync handlers, and the event
  type. Nothing is forwarded, no handler runs and nothing is written. The
  webhook route and the explain use one plan, so they always agree. No
  secret or signature is in the reply. See ADR 0035.
- **See what a proxy call would send.** `ANY /explain/proxy/{path}`
  (scope `environment:proxy`), the MCP tool `proxy_explain` and
  `SanMateo::explain_proxy` take the same method, path and headers as
  `/proxy/{path}` and give the upstream URL, each header with its source
  (`provider`, `auth` or `caller`), the host check verdict, the refresh
  plan and the retry plan. Nothing goes to the provider, the token is not
  refreshed and the read time is not written. Each credential value, the
  integration client and the connection config are `REDACTED`. See ADR
  0034.
- **The health of your connections.** `GET /health/connections` (scope
  `environment:connections:list`), the MCP tool `connections_health` and
  `SanMateo::connection_health` name the connections that need a step,
  worst first: `exhausted` (reconnect), `failing` (with the days of
  failed refresh left before it is exhausted), `expired` and `idle` (no
  read for `idle_days`, default 30). It reads only the refresh columns:
  no credentials, no provider call, no write. The state rule is
  `policy::connection_health`, proved in Verus. See ADR 0033.
- **Syncs and actions in WASM.** The new feature `wasm-functions` adds
  `san_mateo::wasm`: `WasmHost`, `WasmSync` and `WasmAction` run a WASM
  module in the `autumn-harvest-wasm` sandbox. The module reaches San Mateo
  only through seven host calls (`proxy`, `batch_save`, `batch_delete`, the
  checkpoint calls and `metadata`), never sees a token, and gets only the
  capabilities that it declares. An action never writes records or a
  checkpoint (`policy::function_grants`, proved in Verus). Each run has
  fuel, memory, wall-clock and host-call limits. The feature needs Rust
  1.97. See ADR 0032.
- **The scope gaps of an integration.** `GET
  /integrations/{key}/scope-gaps` (scope
  `environment:connections:list`) and
  `SanMateo::integration_scope_gaps` name the `OAUTH2` connections whose
  granted scopes lack a scope of the integration, with the missing
  scopes. After a scope change, call `POST /connect/sessions/reconnect`
  for each of them. The reply holds no credential value. See ADR 0031.
- **See the plan before you apply.** `SanMateo::plan_integrations` shows
  what `apply_integrations` would do with a `[san_mateo]` table, and
  writes nothing: the action for each integration (create, update,
  unchanged, a provider conflict, an unknown provider), the client id
  and scope changes, and the secret (keep, same, write, missing). It
  reads the granted scopes of each `OAUTH2` connection and names the
  connections that need a reconnect for a scope of the table. It also
  lists the stored integrations that the table does not hold. The server
  runs it as `san-mateo plan` (exit code 0, or 3 when apply would fail).
  See ADR 0030.
- **Cloudflare Workers.** The new crate `san-mateo-workers` runs San
  Mateo in a Worker. `DoStore` keeps the store in the SQLite of a Durable
  Object, with the SQL and the migrations of `SqliteStore`, and runs each
  write in `transactionSync`. `FetchTransport` makes outbound calls with
  `fetch` and never follows a redirect. `WorkerRuntime` spawns with
  `spawn_local`. The `workers` example serves the REST API from one
  Durable Object and runs the background work from its alarm.
  `cargo xtask workers` runs the store conformance suite in a real
  Durable Object under `wrangler dev`. See ADR 0029.
- **`SanMateo::background_tick`.** One pass of the background loops (the
  refresh sweep, the sync scheduler and the session purge), for a host
  with no long task, such as the alarm of a Durable Object.
- **`san-mateo-sqlite` without the store.** The new default feature
  `store` holds `SqliteStore` and `rusqlite`. With
  `default-features = false` the crate gives only the migrations
  (`MIGRATIONS`, `full_migrations_sql`). `DoStore` uses that build.
- **A portable core.** `san-mateo` builds for `wasm32-unknown-unknown`,
  the target of a Cloudflare Worker, with
  `default-features = false, features = ["rustcrypto"]`. The default
  feature `native` keeps the build of today: `tokio` (`TokioRuntime`),
  `reqwest` (`ReqwestTransport`) and `aws-lc` (signatures). A new
  `Runtime` seam spawns tasks and makes timers; set it with
  `SanMateoBuilder::runtime`. The `rustcrypto` backend signs and checks
  RS256 and ES256 in pure Rust (`rsa` 0.10, `p256`), with the same bytes
  as aws-lc. `cargo xtask wasm` gates both. See ADR 0028.
- **Grant preflight.** `POST /grant/check` tells the holder of a grant
  token if a call would go through now, before it makes the call. The
  reply has `allowed`, `refusal` (the error code that `/grant/proxy` would
  give), `connected` and `calls_left` (the fewest calls of the chain). The
  check sends nothing upstream, charges no call and writes no call log
  entry. The grant MCP server has a `grant_check` tool. In Rust:
  `SanMateo::grant_preflight`. See ADR 0027.
- **Desktop and edge recipe.** The `desktop` example of `san-mateo-sqlite`
  runs San Mateo in a desktop app and on an edge node. The OAuth redirect
  comes back to a loopback listener that serves only the callback
  (RFC 8252). The key stays out of the database file. A restart and a
  copy of the file on an edge node keep each connection. The example
  checks that the file holds no token as plain text. The README shows
  where each step goes in a Tauri app. See ADR 0026.
- **Sign-in grants can require a purpose.** The `grant` approval of an MCP
  sign-in and a `[[san_mateo.trusted_issuer]]` take `require_purpose`.
  The grant then refuses a call with no goal or no intent
  (`grant_no_purpose`). A refresh keeps the rule. The default is `false`.
  See ADR 0023.
- **Camel event sources.** The `san-mateo:` camel endpoint has the option
  `operation=webhook`. It sends an event from any camel consumer (Kafka,
  JMS, a file drop) into the inbound webhook path, with the same signature
  check, routing, URL check, `forward` events and sync handlers as
  `POST /webhook/{env}/{key}`. `SanMateoWebhook-<Name>` headers become the
  request headers. See ADR 0024.
- **See the reach of an API key before you hand it out.**
  `POST /environments/{env}/api-keys/reach` takes a list of scopes and
  shows the routes, the management MCP tools and the strong powers
  (`connection_credentials`, `integration_credentials`, `provider_calls`,
  `api_keys`) that they open. No key is made.
  `GET /environments/{env}/api-keys/{id}/reach` shows the same for a stored
  key. Both need full access in the same environment. The reach comes from
  the scope table of the access checks, so it cannot drift from them.
  `api::reach::key_reach` gives the same data in Rust. See ADR 0025.
- **Goal and intent of grant calls.** An agent sends the goal of the user
  and its intent with a grant call: the `San-Mateo-Goal` and
  `San-Mateo-Intent` headers (percent-encoded UTF-8),
  `ProxyRequest::purpose`, the `goal` and `intent` arguments of the
  `/grant/mcp` `proxy` tool and of the harvest `GrantTool`, and `goal=`
  and `intent=` in Python. The call log and the OCSF export keep them. The
  provider never gets them. A grant with `require_purpose` refuses a call
  without them (`grant_no_purpose`, 400), and so does each of its
  children (Verus). See ADR 0023.
- **OCSF audit export.** `GET /audit/ocsf`, with the new scope
  `environment:audit:read`, returns the grant call log of an environment
  as OCSF 1.3.0 API Activity events (class 6003), oldest first. Page with
  `limit` (1 to 1000) and `next_cursor`. `policy::ocsf_outcome` sets the
  status and the severity: a refused call is never a success (Verus). See
  ADR 0022.
- **Enterprise sign-in with an ID-JAG.** An environment can trust
  identity providers (`EnvironmentConfig::trusted_issuers`,
  `[[san_mateo.trusted_issuer]]` in TOML). Its token endpoint then accepts
  the JWT bearer grant with an Identity Assertion JWT Authorization Grant
  (draft-ietf-oauth-identity-assertion-authz-grant-06), as the MCP
  Enterprise-Managed Authorization extension sends it. The client
  authenticates with `private_key_jwt` and the keys of its metadata
  document. The issuer settings bound the access, and the `scope` claim
  can only narrow it. Each assertion works one time. Verus proves the
  assertion check (`policy::assertion_check`). See ADR 0021.
- **An agent tool that waits for a connection.** The `agent` feature of
  `san-mateo-harvest` adds `agent::GrantTool`, a harvest-agent tool that
  calls providers through the grant of the end user of the run. When the
  user has no connection, it returns `authorization_required` with the
  grant connect link, so the agent loop waits durably. `answer_connected`
  resumes each wait of a user after a connection. See ADR 0020.
- **`ProviderCaller::connect_link`** and **`caller::needs_connection`**: the
  connect page of an integration that the end user of a grant has not
  connected, from `GrantCaller` and `RemoteClient` alike. A custom
  `ProviderCaller` must add the method.

- **Python bindings.** `crates/san-mateo-python`, published to PyPI as
  `san-mateo`: an abi3 wheel for CPython 3.10 and later, built with PyO3
  and maturin. `SanMateo` (embedded, SQLite or memory store), grants and
  narrowing, `GrantCaller` and `RemoteClient`, `Settings` for the
  `[san_mateo]` table, and `FakeTransport` for tests. Each wait is an
  asyncio awaitable. `cargo xtask python test`, `wheel` and `publish`
  (manual only). See ADR 0019.
- **Grants for agents.** Grants that narrow, expire and can be revoked:
  `/grants`, `/grants/narrow`, `/grants/{id}/calls` and
  `/grant/proxy/{integration}/{path}`, with the `environment:grants:*`
  scopes. Verus proofs for the grant check. See ADR 0014. (#29)
- **Integrations in TOML.** `san_mateo::settings` reads the `[san_mateo]`
  table that apps, clients and the server share.
  `SanMateo::apply_integrations` creates or updates its integrations.
  `san-mateo-server` reads the file of `SAN_MATEO_CONFIG`. See ADR 0017.
- **One caller for embedded and hosted.** `caller::ProviderCaller`, with
  `GrantCaller` (same process) and `RemoteClient` (a hosted San Mateo).
- **The grant MCP server.** `POST /grant/mcp` with a grant token: the tools
  `grant_get`, `proxy` and `grant_narrow`. When the end user has no
  connection, a client with URL elicitation (MCP 2026-07-28) gets an
  `InputRequiredResult` that opens the connect page of the app. See
  ADR 0016.
- **`GET /grant`.** The holder of a grant token reads its grant, which
  integrations are connected, and the connect links.
- **`EnvironmentConfig::grant_connect_url`** and the server variable
  `SAN_MATEO_<ENV>_GRANT_CONNECT_URL`.
- **MCP 2026-07-28.** `/mcp` and `/grant/mcp` speak the stateless
  version: `server/discover`, `_meta` on each request, the
  `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` header checks,
  `resultType`, and cache hints. The handshake versions still work. A URL
  elicitation has no `elicitationId`, as that version says.
- **`San-Mateo-Error` header.** Each API error response has it, with the
  error code. A provider reply through the proxy never has it.
- **MCP sign-in.** San Mateo is the OAuth server of `/mcp` and
  `/grant/mcp`: protected resource metadata (RFC 9728), server metadata
  (RFC 8414), Client ID Metadata Documents, PKCE S256, `resource`
  (RFC 8707) and `iss` (RFC 9207). The app approves each request on its
  own login page (`EnvironmentConfig::oauth_login_url`,
  `SAN_MATEO_<ENV>_OAUTH_LOGIN_URL`) through `/oauth2/requests/{id}`, with
  the new scopes `environment:mcp_sign_ins:read` and `:write`. A token for
  `/mcp` is an API key with an expiry. A token for `/grant/mcp` is a grant
  token. See ADR 0018.
- **MCP sign-in refresh tokens.** An approval can name `refresh_for_ms`.
  A client that lists `refresh_token` in its `grant_types`, or asks for
  `offline_access`, then gets a refresh token. A refresh rotates it and
  removes the old access token. A reused refresh token revokes the
  sign-in. `POST /oauth2/{env}/revoke` (RFC 7009) revokes a sign-in. See
  ADR 0018.
- **API key expiry.** `ApiKey::expires_at` and `expires_at` in the API
  key JSON. An expired key does not authorize.
- **`Store::list_integration_sync_states`**: the states of one sync for
  all connections of an integration, in one read. The sync scheduler and
  `GET /sync/status` use it in place of one read for each connection and
  sync. A background tick with 8000 connections does 2127 SQLite
  statements, not 22899, and `GET /sync/status` does 10, not 15472. The
  trait has a default that does the old loop, so a custom `Store` still
  compiles. Profile with `cargo xtask ledger` (`docs/perf/ledger/`).
- **`trace` feature of `san-mateo-sqlite`**: turns on `rusqlite/trace`
  for statement profiles.

### Changed

- The `wasm-functions` feature of `san-mateo` uses `autumn-harvest-wasm`
  0.12 from crates.io. The workspace no longer patches the Harvest crates
  to git commits.
- **The connect flow tells the user and the app about an error.** A
  browser page load of `GET /oauth/connect/{key}` that fails (for example
  a connection config value that does not match its pattern, or a connect
  session that is not valid) now gets the HTML error page, with the same
  status. The page sends `AUTHORIZATION_FAILED` to the window opener.
  Before, the user saw raw JSON and the app got no event. A request with
  no `Accept` header, `*/*` or `application/json` still gets the JSON
  error. On the connect page, each form result has `role="status"` and
  each field names it with `aria-describedby`, so a screen reader reads
  the result. See issue #86.
- **A Postgres sync state write is one statement.** `PgStore` wrote a
  sync state in a transaction of four statements: `BEGIN`, a
  `SELECT ... FOR KEY SHARE` on the connection row, the upsert and
  `COMMIT`. Now it sends the upsert only. The foreign key still refuses
  a state for an unknown connection, with the same
  `Error::UnknownConnection`. A change of a stored state no longer locks
  the connection row: about 20 % less WAL for each write. In the ledger
  profile of one tick at 8,000 connections, statements go from 1,213 to
  623, with the same results. See `docs/perf/ledger/sync-write-*`.
- **The Postgres pool checks only an idle connection.** `PgStore::connect`
  sent `SELECT 1` before each store call (the diesel-async default
  `RecyclingMethod::Verified`): 37 % of the Postgres statements of the
  ledger bench. Now the pool sends the check query only to a connection
  that was idle for 30 seconds or more (`POOL_CHECK_IDLE`,
  `policy::pool_check_due`, proved in Verus). A busy connection goes out
  with no extra round trip: 3,742 to 2,346 statements at 8,000
  connections, with the same results. A broken connection is still not
  given out. `PgStore::connect_with_idle_check` sets another idle time
  (`Duration::ZERO` checks each time, as before). A pool that you make and
  give to `PgStore::new` does not change. See issue 91 and
  `docs/perf/ledger/pool-check-*`.
- **A sealed record and its AAD come from buffers of the full length.**
  `crypto::aad` grew its `Vec` from empty, `KeyRing::seal` made the
  sealed text with `format!` and a new `String` for each base64 part, and
  the record AAD, the record id and the sync checkpoint AAD wrote each
  UUID to a new `String`. Each now writes into one buffer of the full
  length (the UUID text into a stack buffer). The bytes do not change:
  golden tests and proptests compare them with the first version. A batch
  of 1,000 records goes from 62.1M to 56.4M instructions (-9.1 %) and
  from 44,043 to 30,044 heap blocks (-31.8 %).
  See `docs/perf/records_save/README.md`.
- **The data hash writes its canonical JSON with no heap blocks.**
  `records::hash_data` wrote each key and each scalar through
  `serde_json` to a new `String` (3 heap blocks for each key and value),
  and grew one more `String` for the full text. It now escapes the text
  itself and writes the canonical JSON directly into the HMAC. The bytes
  and the hash values do not change: a proptest compares them with the
  first version. A batch of 1,000 records goes from 73.3M to 62.0M
  instructions (-15.4 %) and from 75,044 to 44,043 heap blocks (-41.3 %).
  See `docs/perf/records_save/README.md`.
- **A record batch makes the data hash key one time.** `save_records`
  made the key of the record data hash, and its HMAC pads, again for each
  record. It now makes them one time for each batch. The hash values do
  not change. New API: `KeyRing::keyed_hasher` and `KeyedHasher`, and
  `records::data_hasher` and `records::hash_data`. Under callgrind, a
  batch of 1,000 records goes from 93.8M to 79.1M instructions (-15.7 %).
  Callgrind runs the soft SHA-256; on a CPU with SHA-NI the change is
  smaller.
- **A routed webhook finds its connections through a route table.** An
  inbound webhook that the provider routes by a connection config value
  (for example `installation_id`) read all connections of the
  integration and checked the value of each. The new table
  `sm_connection_routes` holds each top-level string and number value of
  each connection config, and triggers keep it in the transaction of
  each write. `PgStore`, `SqliteStore` and `DoStore` look up the route
  table first. The exact check does not change, so the results do not
  change. The migration `20261212120000_connection_routes` (both stores)
  fills the table for the connections that exist. In the ledger profile
  (72 webhooks at 8,000 connections), Postgres buffers go from 23,448 to
  464 and SQLite VM steps from 1,008,996 to 10,384. A connection insert
  writes about 80 % more WAL on Postgres; a token refresh writes no
  route row. See ADR 0037 (`docs/perf/ledger/webhooks-*`).
- **The connections of an integration come from an index.** The
  migration `20261213120000_connection_list_index` (both stores) adds the
  index `sm_connections_list` on (environment, provider_config_key,
  created_at, id). On SQLite, the list of the connections of an
  integration reads the rows in this order, so SQLite does not sort them
  in a temporary B-tree. At 8,000 connections, the background tick does
  34 % fewer VM steps and `GET /sync/status` 33 % fewer. The result does
  not change. `DoStore` applies the same migration. An insert of a
  connection writes about 1.5 more pages. Postgres gets the same index, so
  that all stores have one schema. Its reads do not change (the planner
  still sorts in memory at 8,000 connections), and a connection insert
  writes about 50 % to 100 % more WAL. See `docs/perf/ledger/list-index-*`.
- **The connections of an environment come from an index.** The
  migration `20261214120000_connection_env_list_index` (both stores) adds
  the index `sm_connections_env_list` on (environment, created_at, id).
  On SQLite, `GET /connections` with no filter reads the rows in this
  order, so SQLite does not sort them in a temporary B-tree. The list
  statement does 50 % fewer VM steps at 500, 2,000 and 8,000 connections.
  The result does not change. `DoStore` applies the same migration. An
  insert or a delete of a connection writes about one more page. Postgres
  gets the same index, so that all stores have one schema. Its reads do
  not change, and a connection insert writes about 5 % more WAL. See
  `docs/perf/ledger/env-list-*`.
- **`PgStore` writes a record batch with a fixed count of statements.**
  `upsert_records` and `delete_records` read and locked each record with
  one statement, then wrote it with another: two round trips for each
  record. Now one statement reads and locks all the records of the batch
  (in id order, as before), and one statement writes each class of change
  (added, added again after a delete, updated, pruned data back; deleted).
  A batch that holds an id two times still goes one record at a time. The
  results do not change. In the ledger profile (20 save batches of 100
  records and 20 delete batches of 20), the statements go from 4922 to
  462 and the buffers from 27,800 to 23,000 (-17 %)
  (`docs/perf/ledger/records-*`). `SqliteStore` and `DoStore` do not
  change: they send no statement over a network.
- **A connection read writes its read time at most one time a minute.**
  Each `GET /connection/{id}`, each proxy call and each
  `SanMateo::get_connection` wrote `last_fetched_at`: one database write
  for each proxy call. Now a read writes it only when the stored time is
  60 seconds old or more (`policy::READ_TIME_INTERVAL_MS`), or when the
  row has none. A read still gives its own time in `last_fetched_at`. The
  stored time can be up to 60 seconds older than the last read. In the
  ledger profile (100 proxy calls, 5 pages for each of 20 connections),
  the writes go from 100 to 20: Postgres buffers -42 %, WAL bytes -37 %,
  SQLite VM steps -35 % (`docs/perf/ledger/proxy-*`).
- **The proxy opens the integration client secret only when it uses it.**
  An `OAUTH2` proxy call reads the integration row and opens its client
  secret only when a provider proxy template reads `${clientId}` or
  `${clientSecret}`. `OAUTH1` calls always open it. Thus a client secret
  that does not open no longer stops an `OAUTH2` call that does not use
  it. The proxy workload does 10.1 % fewer instructions for each call
  (`docs/perf/proxy_load/README.md`).
- **A record batch save or delete is linear in the batch size.** The merge
  of records with the same id in `save_records` and `delete_records` (and
  thus the `batch_save` and `batch_delete` of a sync) did a linear search
  for each record: `n (n - 1) / 2` id compares for a batch of `n`. Now a
  hash index finds the first use of each id. The results do not change: the
  order of first use stays and the last record for each id wins. The new
  workload `cargo xtask bench records_save --size N` does 14.8 % fewer
  instructions for a batch of 1,000 records and 46.6 % fewer for 5,000
  (`docs/perf/records_save/README.md`).

### Upgrade

1. Change all San Mateo crates to the versions in the table at the same time.
2. If your app makes its own `PgStore` or `SqliteStore`, call `migrate()`.
   It runs the eight new migrations, from `20261207014123_mcp_auth` to
   `20261214120000_connection_env_list_index`.
3. If you have your own `Store`, add the new methods and run
   `store::conformance` on it.
4. Read the upgrade notes of each entry under "Security": the OAuth
   callback needs the browser cookie, and unverified webhooks start no
   sync handler.
5. Move to autumn-web 0.12 and autumn-harvest 0.12 if you use
   `autumn-plugin-san-mateo` or `san-mateo-harvest`.

## 2026-12 release

| Crate | Version |
|---|---|
| `san-mateo` | 0.2.0 |
| `san-mateo-postgres` | 0.3.0 |
| `san-mateo-sqlite` | 0.3.0 |
| `san-mateo-server` | 0.2.0 |
| `san-mateo-camel` | 0.2.0 |
| `san-mateo-harvest` | 0.5.0 |
| `autumn-plugin-san-mateo` | 0.5.0 |

All crates need the same release of `san-mateo`, so all of them get a new
minor version.

### Breaking changes

- **`Store` trait.** New methods for sync checkpoints, per-connection sync
  frequency, record prune, API keys, the webhook signing key and inbound
  webhook data. A custom `Store` must add them. Use
  `store::conformance` to test it. (#19, #20, #21)
- **Database migrations.** `san-mateo-postgres` and `san-mateo-sqlite` have
  new migrations. `san-mateo-server` runs them at start. An app that makes
  its own store must call `migrate()` before it uses the new version.
- **`san-mateo-camel`: no retry of a non-idempotent call.** After a 5xx, a
  408, a 425 or a network error, a `POST` or `PATCH` call with no
  `SanMateoProxy-Idempotency-Key` gives a non-retryable `CamelError::Config`.
  So a camel redelivery does not send it again. To get the old behaviour,
  set `retryNonIdempotent=true` on the endpoint. (#17)
- **`san-mateo-camel`: camel 0.72 and Rust 1.96.** The component moves from
  rust-camel 0.57 to 0.72, and its `rust-version` is 1.96. Older camel pulls
  `zip` 8, which has a critical advisory. An app that uses the component must
  use camel 0.72 crates. (#28)
- **`san-mateo-harvest`: activity queue type.** `SyncLoopInput::activity_queue`
  and the new `RefreshSweepInput` take an `ActivityQueue` (`"default"`,
  `"workflow"` or `{"named": "<queue>"}`). The JSON of existing inputs is
  still valid. Rust code that set a `String` must use the enum. (#17)
- **Route scopes.** Each route has a scope. An environment secret key has
  all scopes, as before. A scoped API key gets 403 `forbidden` on a route
  outside its scopes. (#21)

### Added

- **Tools route.** `POST /connections/{id}/tools/{name}/calls` runs an action
  as a tool, with the shape of the Nango tools API. `POST /action/trigger`
  still works. (#18)
- **OpenAPI 3.1 document** at `GET /openapi.yaml` (no key). A test compares it
  with the route list. (#18)
- **Refresh recovery webhook.** After failed refreshes, the first success
  sends an `auth` webhook with `operation: refresh` and `success: true`.
  (#18)
- **Syncs.** Sync checkpoints, `POST /sync/trigger` with `opts.reset`,
  `PUT /sync/update-connection-frequency` and `PATCH /records/prune`. (#19)
- **Inbound provider webhooks.** `POST /webhook/{env}/{key}` checks the
  provider signature, routes the event to its connections and sends a
  `forward` webhook. The accept decision is proved in Verus. Webhooks are at
  least once. ADR 0010. (#20)
- **Scoped API keys.** `smk_` keys with Nango scopes, stored only as lookup
  hashes, at `/environments/{env}/api-keys`.
  `POST /environment/webhook-signing-key/rotate` rotates the webhook signing
  key. ADR 0011. (#21)
- **Auth modes.** `TWO_STEP`, `JWT` (HS256, RS256), `APP` (GitHub App, with a
  built-in `github-app` provider) and `OAUTH1` (HMAC-SHA1, PLAINTEXT).
  ADR 0012. (#22)
- **Management MCP server** at `POST /mcp` (scope `environment:mcp`). Each of
  the 15 tools calls one REST route as the caller. ADR 0013. (#23)

### Changed

- New Verus proofs: the refresh lease and version fence, the SSRF IP
  classes, the inbound webhook decision and the scope relation. Verus: 82
  verified, 0 errors. `verus_bodies_match` compares 19 function bodies.
  (#17, #20, #21)
- `serde_yaml` is replaced by `serde_norway`. (#17)
- Docs: new ADRs 0010 to 0013, and the README, `docs/plan.md`, `CLAUDE.md`
  and `docs/ac-evidence.md` describe the new features. (#25)

- Dependency fixes for the Dependabot alerts: `zip` 9.9, and patch versions
  of other crates. The `harvest_camel` example uses harvest-camel 0.6 from a
  git pin until 0.6.0 is on crates.io. (#28)

### Known differences from Nango

- When refresh attempts are used up, the error code is
  `connection_refresh_exhausted`. Nango gives 424 `invalid_credentials`.
- San Mateo does not revoke the upstream token when a connection is deleted.
  Nango does not do it either.

### Upgrade

1. Change all San Mateo crates to the versions in the table at the same time.
2. If your app makes its own `PgStore` or `SqliteStore`, call `migrate()`.
3. If you have your own `Store`, add the new methods and run
   `store::conformance` on it.
4. Move camel crates to 0.72 and Rust to 1.96 or later if you use
   `san-mateo-camel`.
5. If a camel route sends `POST` calls that are safe to send again, add an
   idempotency key or set `retryNonIdempotent=true`.
