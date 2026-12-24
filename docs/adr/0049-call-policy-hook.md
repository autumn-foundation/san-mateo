# ADR 0049: Call policy hook

- Status: Accepted
- Date: 2026-12-20

## Context

A grant decides each call alone: the integration, read or write, the
expiry, the call budget and the purpose rule (ADR 0014, ADR 0023). These
rules live in San Mateo. A company that runs an agent often has its own
policy engine already: OPA, Cedar, Topaz, a cloud authorizer. That engine
knows facts that San Mateo does not know: the role of the end user, the
hour, the risk of the account, a change freeze. Today the company must
copy those rules into grants, or put a gateway in front of San Mateo
that does not see the grant.

The OpenID AuthZEN Authorization API 1.0 (final, January 2026) is the
standard wire format between an enforcement point and a decision point:
`POST /access/v1/evaluation` with a subject, an action, a resource and a
context, and a reply `{"decision": true|false}`. The COAZ framework of
the AuthZEN working group maps an API call or an MCP tool call to such a
request, and says that the enforcement point fails closed on a deny, on
a mapping error and on a communication error.

## Decision

San Mateo is the enforcement point for grant calls. It asks an outside
decision point before each grant call.

- `call_policy::CallPolicy` is the seam: one async method,
  `decide(&PolicyCall) -> Result<PolicyDecision, PolicyError>`. An app
  that embeds San Mateo gives its own engine with
  `SanMateoBuilder::call_policy`.
- `call_policy::AuthzenPolicy` is the built-in engine. It sends one
  AuthZEN Access Evaluation request for each call through the
  `HttpTransport` of the service, so it uses the same TLS and never
  follows a redirect. Set it with `SanMateoBuilder::authzen`, or on the
  server with `SAN_MATEO_AUTHZEN_URL`, `SAN_MATEO_AUTHZEN_TOKEN` and
  `SAN_MATEO_AUTHZEN_TIMEOUT_MS`.
- The request:
  - `subject`: type `san_mateo_grant`, id the grant id. Properties:
    `environment`, `end_user_id`, `display_name` and `chain` (the grant
    ids, root first).
  - `action`: name `read` or `write` (the access class of the grant).
    Property: `method`.
  - `resource`: type `san_mateo_integration`, id the integration key.
    Properties: `connection_id`, and `path` with no query string.
    The path is the one that goes upstream. The grant rules refuse a path
    that the URL parser changes (dot segments, also as `%2e`, a `\`, a
    `#`, a tab) with `GRANT_PATH` before the hook, for each grant call
    (#145). Otherwise the engine permits `/repos/acme/../../admin` and
    the provider serves `/admin`. San Mateo refuses and does not rewrite:
    a path can also climb above the base URL of the provider, and the
    path rules of ADR 0047 and the MCP proxy tool already refuse. The
    parser itself is the check, so no form is missed. `%2F` and other
    encoded characters stay as they are, on both sides.
  - `context`: `time` (RFC 3339, UTC), and `goal` and `intent` when the
    call has them.
  - Header `X-Request-ID`: the id of the call log entry, so an audit can
    join the decision log of the engine to the call log.
- Order in `grant_proxy`: the grant chain, the connection, then the hook,
  then the charge and the send. The hook is not asked when the chain
  refuses. A call that the hook refuses is not charged and does not go
  upstream. It gets an entry in the call log with its verdict.
- The preflight (`POST /grant/check`, `grant_check` tool) asks the hook
  too, with the `path` when the check has one, so its verdict matches the
  proxy. It still charges nothing and writes no log entry.
- Two new verdicts:
  - `GRANT_POLICY_DENIED` (8): `grant_policy_denied`, 403, final. The
    log name is `policy_denied`.
  - `GRANT_POLICY_UNAVAILABLE` (9): `grant_policy_unavailable`, 503,
    retryable. The log name is `policy_unavailable`.
- The hook fails closed. An error of the engine, a status other than
  200, a reply with no boolean `decision`, and a time out (default 2
  seconds) refuse the call. There is no fail-open switch: COAZ forbids
  it, and an operator who wants it can wrap the engine in a
  `CallPolicy` that permits on error, in the open.
- The reason of a deny is not passed to the caller. The `context` of an
  AuthZEN reply can hold the rules of the company. San Mateo logs that
  the engine gave no decision, with no body.
- `RemoteClient` maps both codes back to the same `Error`, so an agent
  sees the same refusal embedded and hosted.

### What the Verus spec proves

`policy::policy_hook_verdict(outcome)` turns the outcome into a verdict.
`verus/policy.rs` proves:

- the verdict is `GRANT_ALLOW` exactly when the outcome is
  `PDP_PERMIT`, so each other value, also an unknown one, refuses;
- a deny and an error give different verdicts, and both differ from
  each earlier grant verdict;
- `lemma_the_hook_only_narrows`: a call that passes is one that the
  chain allows, and a call with any outcome but a permit never passes;
- neither refusal is an OCSF Success.

## Consequences

- No `Store` change: the call log already keeps a verdict code.
- Each grant call with a hook costs one round trip to the engine. Put
  the engine near San Mateo, for example as a sidecar on `http://127.0.0.1`.
  A slow engine slows every grant call up to the time limit.
- A grant can only narrow and the hook can only narrow, so a hook never
  widens a grant.
- Not in this change: the AuthZEN batch API (`/access/v1/evaluations`)
  for a function that makes many calls, PDP metadata discovery
  (`/.well-known/authzen-configuration`), a decision cache, the hook for
  calls with an environment secret key (`/proxy`), and a COAZ mapping
  document that the operator can change.
