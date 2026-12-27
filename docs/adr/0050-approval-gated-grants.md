# ADR 0050: Approval-gated grants

- Status: Accepted
- Date: 2026-12-20

## Context

A grant (ADR 0014) decides each call at the time of the call: the chain
allows it, or it refuses it. Some calls need a person: a payment, a
message to a customer, a delete. Today the app has two bad choices. It
gives the agent no write access, and the agent cannot do the task. Or it
gives write access, and nobody sees the call before it goes out.

The field moved to approval in the middle of a task. CIBA is the
standard for an out-of-band approval of a client-started action. The
AuthZEN Access Request and Approval Profile draft makes approval a
precondition of a policy decision. A2A 1.0 has `TASK_STATE_AUTH_REQUIRED`,
and its guide says that one approval does not cover later messages.
Auth0 sells CIBA approval of one call. MCP 2026-07-28 has URL
elicitation, and the grant MCP server already uses it to connect an
account (ADR 0016).

## Decision

A grant has an approval mode. A held call waits until a person approves
it. One approval lets one call through.

### The mode

- `approval` on `POST /grants`, `POST /grants/narrow`, an MCP sign-in
  approval of a grant, `[[san_mateo.trusted_issuer]]` and
  `[[san_mateo.trusted_workload]]`: `none` (the
  default), `writes` or `all`. `writes` holds each method other than
  `GET`, `HEAD` and `OPTIONS`. `all` holds each call.
- A child takes the stricter of the mode of its parent and the mode that
  it asks for: `policy::grant_narrow_approval`. An RFC 8693 token exchange
  (ADR 0048) asks for the mode of the actor trust, so the child keeps the
  stricter of the subject grant and the actor trust.
- The proxy holds a call when a grant of the chain holds it:
  `policy::approval_needed`. The approval step comes after each other
  check of the chain and after the connection lookup, so a call that the
  grant refuses never asks a person.

### The parked call

- A held call does not go upstream and uses no call of the budget. The
  proxy makes an approval request and gives 403 `approval_pending`. The
  body has `error.approval`: `id`, `grant_id`, `expires_at` and
  `approval_url`. The call log gets the verdict `approval_pending`.
- The request binds the whole call: the keyed lookup hash of the
  integration, the method, the endpoint with its query, the query
  parameters, the headers (sorted, names in lower case) and the SHA-256 of
  the body. The row keeps the method, the integration, the path with no
  query, the goal and the intent (ADR 0023). It keeps no body, header or
  query string, as the call log does.
- The agent sends the same call again. The proxy finds the newest request
  of the same call for the same grant. No new request while one is
  pending. So the CIBA "poll" is the call itself, and the agent needs no
  extra header.
- One store step, `Store::park_grant_approval`, finds the live request of
  the call or adds the new one. So equal calls at the same time share one
  request (issue #157). In `PgStore`, a lock on the grant row puts equal
  calls in order. In the SQLite stores, the write lock does. A request can
  be decided before the store gives it to a late call. The late call then
  obeys that decision.
- A pending request lives 15 minutes (`APPROVAL_WAIT_MS`). A decision
  sets a new end, 5 minutes later (`APPROVAL_USE_MS`). In that time an
  approval lets the next same call through, and a denial refuses it with
  403 `approval_denied`. After it, the same call asks again.
- The proxy marks an approval used with a compare-and-swap before it
  charges the chain. Of two calls that race for one approval, one wins,
  and the other gets a new request. Equal calls that lose share it. When the charge then fails, the
  approval is spent: the call needs a new one. This order never sends a
  call twice on one approval.
- An approved call gets no retry: the proxy ignores `Retries` and
  `Retry-On`, for each method and each failure. After a 5xx or a network
  error the provider possibly did the call, so a retry can do it twice on
  one approval (issue #158). The agent gets the failure. The same call
  sent again asks a person again. The alternative was to put the retries
  in the hash and show them to the person. Then one decision covers more
  than one possible payment, and the person must know the retry rules.
  One more send stays: after a 401, the proxy refreshes the token and
  sends the call again, because the provider refused the first send.
- The order of the steps in the proxy: the grant chain, the call policy
  hook (ADR 0049), the approval step, the charge. A person never decides a
  call that the hook refuses, and a refusal of the hook wastes no
  approval. The hook decides again on the approved call.
- The proxy takes the hash of the call before it adds the transaction
  token (ADR 0045), and without the `Txn-Token` header of the agent. The
  token is new on each send, so a hash with it never matches.

### Who decides

- The app decides on its own page. `EnvironmentConfig::grant_approval_url`
  (`SAN_MATEO_<ENV>_GRANT_APPROVAL_URL`) gets `approval_id` and `grant_id`
  in its query, as the connect page does (ADR 0016). The page signs in
  the person, shows the call, and calls
  `POST /grant-approvals/{id}/approve` or `/deny`.
- New scope resource `grant_approvals` with `read` and `write`, so an
  approver key needs no grant rights. Routes: `GET /grant-approvals`
  (`?status=`, `?limit=`), `GET /grant-approvals/{id}`, and the two
  decisions. A decision of a request that is decided or whose time ended
  gives 409.
- A grant token cannot decide: the holder never approves its own call.

### How the agent waits

- `GET /grant/approvals/{id}` with the grant token reads a request of its
  own grant. `?wait_ms=` (at most 25 seconds) is a long poll: the server
  reads the request again every 500 ms through `Runtime`, so it works on
  a Worker too. A request of another grant and an unknown id give the
  same 404 `unknown_approval`. The token passes the DPoP sender check
  (ADR 0046), as on each other holder route. The proof header of the
  agent never goes into the hash of the call: it is new on each send.
- `ProviderCaller::approval` reads it from each caller, and
  `caller::call_when_approved` makes the parked call: it calls, waits with
  long polls up to a time that the agent gives, and sends the same call
  again after the approval. `Error::ApprovalPending` carries the ticket,
  and a `RemoteClient` gives the same error as a `GrantCaller`.
- The grant MCP server: the `proxy` tool gives an `InputRequiredResult`
  with a URL elicitation to the approval page, for a client that declares
  URL elicitation. Its retry is the same call. Another client gets a tool
  error with the approval id and the link. The `grant_approval` tool calls
  `GET /grant/approvals/{id}`. This is the "both" answer of the research
  round: elicitation is the fast path, the page is the fallback.
- `POST /grant/check` tells `needs_approval`. Its verdict does not count
  the approval.

### What the Verus spec proves

`verus/policy.rs` has five new functions and seven lemmas:

- `lemma_approval_mode_holds_its_calls`: `all` holds each call, `writes`
  holds each write, `none` holds nothing.
- `lemma_approval_mode_is_monotone` and
  `lemma_narrowed_grant_keeps_the_approval_rule`: a child holds each call
  that its parent holds.
- `lemma_a_held_call_needs_a_live_approval`: a held call goes through only
  with a request that is approved, not used and not past its end.
- `lemma_an_approval_is_used_once`: a used approval lets no call through.
- `lemma_a_decision_is_final`: an approved or a denied request takes no
  second decision.
- `lemma_a_held_call_is_never_a_success`: the OCSF export shows a held or
  a denied call as a Failure.

## Consequences

- `Store` has six new methods, with a conformance case on `MemoryStore`,
  `PgStore`, `SqliteStore` and `DoStore`. Migration
  `20261220054540_grant_approvals` in both database stores adds
  `sm_grants.approval` and `sm_grant_approvals`.
- `GrantSpec`, `NarrowSpec`, `Grant`, `GrantRow`, `GrantCheck`,
  `TrustedIssuer`, `TrustedWorkload` and `McpApproval::Grant` have a new field, and
  `ProviderCaller` has a new method. Code that builds them with a struct
  literal, or implements the trait, must add it.
- A store deletes no request, and a request with no decision keeps the
  state `pending`. So the list for `pending` starts at now less the wait
  time, and the list for `approved` at now less the wait time and the use
  time (`Store::list_grant_approvals`, `since`).
  `policy::approval_live_since` gives the start, and the Verus spec proves
  that no live request is older. A longer wait or use time must go through
  the same two constants.
- Two new `GRANT_*` verdicts: `GRANT_APPROVAL_PENDING` (14) and
  `GRANT_APPROVAL_DENIED` (15). The values leave 8 to 13 to the finer grants and the policy hook.
- The Python bindings make grants with mode `none` only. A binding for
  the mode is a follow-up.
- Not in scope: a push to the person (the app sends it from its page or
  from a webhook of its own), approval of a class of calls, and a
  decision by an outside policy engine. The policy hook is its own work.
