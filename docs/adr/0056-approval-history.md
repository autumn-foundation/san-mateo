# ADR 0056: Approval history

- Status: Accepted
- Date: 2026-12-25

## Context

A grant can hold its calls until a person approves them (ADR 0050). The
approval page of the app shows one held call: the method, the
integration, the path, the goal and the intent.

A person who gets many requests stops to read them. Ten equal approvals
teach the person to click "approve", and the request that is different
looks the same as the others. The page cannot show the difference: it
sees one request, and a list of all requests that it must compare itself.

San Mateo keeps each decision. The path fit (ADR 0055) already knows how
to see that `/v1/refunds/41` and `/v1/refunds/42` are the same kind of
call. These two parts did not meet yet.

## Decision

- `GET /grant-approvals/{id}/history` and
  `SanMateo::grant_approval_history` count the earlier decisions on calls
  that are like the held call.
- The decisions come from each grant of the same end user. An app often
  makes a new grant for each task, so the history of one grant is almost
  empty. A decision for another end user never counts.
- There are three parts, from narrow to wide. Each part holds the
  decisions of the part before it:
  - `same_call`: the same call hash, so also the same query, headers and
    body.
  - `same_path`: the same integration, method and path.
  - `similar`: the same integration and method, and the same path when
    each segment that looks like an id is `*` (the rule of ADR 0055).
- Each part has `approved`, `denied` and `last`, the newest decision. A
  request that nobody decided is not a decision.
- `precedent` sums up `similar`: `new`, `approved`, `denied` or
  `unknown`. One denial gives `denied`, also beside many approvals.
- San Mateo reads the newest 1000 approvals and the newest 1000 denials
  of the environment, in two reads. So many approvals never push out a
  denial. When a list is at its limit, `complete` is false. The precedent
  is then `unknown`, unless the decisions that San Mateo read settle it.
- The scope is `environment:grant_approvals:read`. A key with it already
  lists each decision. A grant token gets 401: an agent does not learn
  which calls a person approves without a look.
- No new `Store` method and no migration.

`verus/policy.rs` has `approval_precedent` and two lemmas:

- `lemma_approvals_never_hide_a_denial`.
- `lemma_a_part_of_the_history_never_clears_a_call`: when a person denied
  a like call, a history that is cut never says `approved` or `new`.

## Consequences

- An approval page can mark a request that is new, or that a person
  denied before, and show "approved 14 times, last on Tuesday" for the
  others.
- The history is advice. Do not approve a call from it with a program.
  `approved` compares the path, not the body: a refund of 5 and a refund
  of 5000 can have the same path. `same_call` compares the body too.
- An id that the rule of ADR 0055 does not see keeps its text. The
  request then shows as `new`. This error is on the safe side.
- The end user is the end user of the grant. The history does not tell
  which person decided: San Mateo does not know that person.
- An environment with 1000 or more denials gets `unknown` in place of
  `approved` and `new`. A `Store` method that filters by end user can
  remove this limit later.

## Alternatives

- Approve a call by itself after a number of approvals. Rejected: one
  approval lets one call through (ADR 0050), and an agent could first
  collect approvals for small calls.
- Put the history in `GET /grant-approvals/{id}`. Rejected: each read of
  a request, also each poll, would then read up to 2000 rows more.
- Count the requests that expired. Rejected: no person decided them.
