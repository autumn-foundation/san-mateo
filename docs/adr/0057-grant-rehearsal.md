# ADR 0057: Grant rehearsal

- Status: Accepted
- Date: 2026-12-26

## Context

The fit (ADR 0038) and the path fit (ADR 0055) suggest a narrower grant
from the call log. The owner then edits the suggestion: a pattern is too
wide, or a method must go. The fit also says nothing about the rate
window, `max_uses`, `require_purpose` and `approval`.

Today the owner finds the effect of an edit only when the agent gets a
refusal, in the middle of its work. The owner also cannot tell how many
calls each day wait for a person with `approval: writes`.

San Mateo has the past calls, and it has the function that decides a
call. These two parts did not meet yet.

## Decision

- `POST /grants/{id}/rehearse` and `SanMateo::grant_rehearsal` take the
  fields of a narrowing that decide on a past call: `integrations` (or
  `authorization_details`), `max_uses`, `require_purpose` and `approval`.
- The rehearsal makes the child grant in memory, with the narrowing of
  `POST /grants/narrow`. The reply shows the `integrations` that the child
  gets, so the owner sees each rule that the narrowing cuts.
- It takes the calls that the grant and its children made and the grant
  allowed, oldest first. It gives each one to `chain_verdict`, the
  function of the grant proxy, at the time of the call. After each allowed
  call it charges the child in memory, with the window kernel that the
  stores use.
- The reply counts `allowed`, `held` and `refused`, and groups the refused
  calls by integration, method, path and reason. It shows at most 50
  groups.
- A held call counts as approved: it uses a call of the limits.
- The scope is `environment:grants:read`. The route is a `POST` for its
  body only: it writes nothing. A key with this scope already reads the
  call log. A grant token gets 401.
- No new `Store` method, no migration, and no new kernel in `policy.rs`.
  The proofs of `grant_check`, `grant_detail_check`, `path_glob_matches`,
  `purpose_check` and `rate_window_charge` hold for the rehearsal, because
  it calls them through the same function.

The test `the_real_child_does_what_the_rehearsal_says` sends the same
calls at the same times through the real child grant, and compares the
refusals.

## Consequences

- The owner can try a rule, read what stops, and change the rule before
  the agent sees it.
- The past is not the future. A rehearsal with no refusal does not say
  that the next task of the agent passes.
- The log has no entry for a retry of the proxy, but a retry uses a call.
  Thus the child can reach a call limit or a rate limit earlier.
- The rehearsal reads the newest 1000 entries of each call log.
  `complete` is false when a log has more.
- The rehearsal does not ask the call policy hook (ADR 0049), and does
  not check DPoP or an expiry: they do not depend on the past calls.
- Without `max_uses` the child has no call limit. A real child also gets
  no more calls than its parent has left.

## Alternatives

- A second set of rules for the replay. Rejected: it can differ from the
  proxy, and then the rehearsal is wrong where it matters.
- A shadow mode, where a real grant logs a refusal but sends the call.
  Rejected: it needs a new state in each store, and a grant that does not
  refuse is easy to forget.
- A dry run field on `POST /grants/narrow`. Rejected: that route takes the
  token of the agent, and the owner does not have it.
