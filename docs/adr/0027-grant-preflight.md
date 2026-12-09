# ADR 0027: The grant preflight

- Status: Accepted
- Date: 2026-12-09

## Context

ADR 0014 gives an agent a grant: one end user, a list of integrations
with an access class each, an expiry and a call budget. ADR 0023 lets a
grant require a goal and an intent. The agent learns that a call is not
allowed only when it makes the call. Then:

- a refused call is an entry in the call log, so a careful agent that
  only explores its limits fills the log of the owner with refusals;
- the agent can plan a task with many steps and find at step five that
  the grant is read only;
- the agent cannot ask whether a write would go through without the risk
  that it goes through.

`GET /grant` shows the grant, but the agent must apply the rules of the
chain by hand: the access of each grant of the chain, the calls left, the
revocation of a parent, the purpose rule.

## Decision

`POST /grant/check` is the preflight of `/grant/proxy`. The caller sends
its grant token and a body with `integration`, `method` (default `GET`),
`goal` and `intent`. The reply is:

- `allowed`: `true` when the proxy would let the call go now.
- `refusal`: `null`, or the error code that the proxy would give, for
  example `grant_read_only`.
- `connected`: whether the end user has a working connection. `null` for
  an integration that the grant does not list.
- `calls_left`: the fewest calls that a grant of the chain has left.
  `null`: no limit.

Rules:

- **Same verdict.** The check and the proxy use one function,
  `chain_verdict`, over `policy::grant_check` and `policy::purpose_check`.
  The check reads the same chain and the same newest connection. A test
  runs each case of the proxy through the check and the proxy, and
  compares the two.
- **No side effects.** The check sends nothing upstream, charges no call
  and writes no call log entry. It is not a call.
- **No new leak.** The refusal is the public code of the proxy, so
  another end user and an integration outside the grant still look the
  same. `connected` shows only for an integration of the grant: the same
  facts as `GET /grant`.
- **Advice only.** Another holder of the chain can use the last call
  between the check and the call. The proxy decides again at each call.
- **MCP.** The grant MCP server has a `grant_check` tool. It calls
  `POST /grant/check` with the grant token of the caller.

No change to `policy.rs`. The feature uses the proved kernel as it is.

## Consequences

- An agent can plan before it acts, and it does not spend its budget or
  fill the call log to learn its limits.
- The call log shows only real calls. A check that a holder makes is not
  audited. An owner who wants to see checks must log them at the app.
- `ProviderCaller` has no `check` method yet. A later change can add one
  for `GrantCaller` and `RemoteClient` and use it in the harvest
  `GrantTool`.
