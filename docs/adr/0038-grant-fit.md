# ADR 0038: Grant fit

- Status: Accepted
- Date: 2026-12-15

## Context

A grant (ADR 0014) lists integrations, each read only or with write
access. An owner makes the grant before the agent runs, so the owner
guesses. The guess is usually too wide: all integrations that the agent
can use, with write access "to be safe". A wide grant stays wide for its
full life.

The grant call log has the data to fix the guess: each call, allowed or
refused, with its integration, its method and its verdict. Narrowing
(ADR 0014) can make a smaller child grant. But no part of San Mateo
connects the log to the narrowing. The owner must read the log and
calculate the smallest grant by hand.

## Decision

- `crate::policy::grant_fit(may_write, calls, writes)` gives the
  narrowest access for one integration: `FIT_DROP` when no call went
  through, `FIT_WRITE` when the grant has write access and an allowed
  call wrote, `FIT_READ` in each other case. `verus/policy.rs` proves:
  - the fit never adds write access (`FIT_WRITE` only when `may_write`);
  - `lemma_fit_keeps_each_allowed_call`: a grant with the fitted access
    allows each call that the grant allowed and that the counts include;
  - `lemma_fit_never_widens`: a grant with the fitted access refuses
    each call that the grant refuses.
- `SanMateo::grant_fit(env, id)` reads the call log of the grant and of
  each grant that was narrowed from it, at most `MAX_GRANT_CALLS` (1000)
  newest entries of each. It counts the allowed calls and writes of each
  integration, the refused calls by verdict, and the integrations of
  refused calls that the grant does not list (`not_granted`, at most 20).
  It gives `GrantFit`. `GrantFit::narrow` is the list of integrations of
  the narrowest grant. `GrantFit::change` is `none`, `narrow` or `unused`.
- `GET /grants/{id}/fit` gives it as JSON. `narrow` is a body for
  `POST /grants/narrow`, so the agent can narrow its own grant in one
  call.
- The route scope is `environment:grants:read`, the scope of
  `GET /grants/{id}/calls`. The reply holds less than the call log: no
  path, no goal, no intent, no connection id and no token.
- The calls of the children count. A child call passed the check of the
  whole chain, so the parent allowed it too. Without them, a parent that
  only its children use looks unused.
- No new `Store` method and no migration. The fit only reads.

## Consequences

- The owner can start wide and then narrow to what the agent did. The
  proofs make sure that the narrowing does not break a past call pattern
  and does not open a new one.
- The fit is advice. It sees only past calls. A call that the agent has
  not made yet, for example a monthly write, is not in the log, and the
  fit drops its access.
- `not_granted` is caller text from the grant proxy path. It is sorted
  and has a limit, and the call log already shows it.
- With no connection for an integration, the proxy logs
  `other_end_user`, not `no_integration`. Thus `not_granted` looks at the
  key of the call, not at the verdict.
- The cost grows with the number of grants in the subtree: one log read
  for each. `complete` is `false` when a log has more than 1000 entries.
- Out of scope: an MCP tool, a Python binding, a fit for `max_uses` or
  for the expiry, and a fit that applies itself.
