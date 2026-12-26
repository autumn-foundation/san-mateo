# ADR 0055: Grant path fit

- Status: Accepted
- Date: 2026-12-24

## Context

A grant can carry path patterns (ADR 0047), for example
`/repos/acme/web/issues/**`. They are the rule that keeps an agent in one
repository. But an owner must know the paths of the provider API, and the
calls that the agent will make, to write them. An owner who does not know
them makes a grant with no path list.

The call log holds the path of each call. The fit (ADR 0038) reads that
log and suggests the access, the methods and the tools. It keeps the
paths of the grant as they are.

## Decision

- `GET /grants/{id}/fit/paths` and `SanMateo::grant_path_fit` give the fit
  of ADR 0038 with a path list for each integration. `narrow` is a body
  for `POST /grants/narrow`. Its `integrations` also go into a new grant
  with `POST /grants`.
- The patterns come from the paths of the allowed proxy calls, of the
  grant and of each grant that was narrowed from it:
  1. A segment that looks like an id becomes `*`: digits only, a UUID, a
     hash in hex, or 8 or more letters, digits and `_` with an upper case
     letter and a digit. Each other segment keeps its text.
  2. While there are more than 16 patterns, the patterns that differ in
     one segment only become one pattern with `*` in that place. The
     largest groups go first.
  3. A pattern that another pattern covers goes.
- A step that would leave the path list of the grant is not done. So the
  fit of a grant with paths stays in those paths.
- The fit keeps the paths of the grant, and `kept_because` says why, when
  a past path is not plain (`not_plain`), when it is too long for a
  pattern (`too_long`), or when 16 patterns are not enough
  (`too_varied`). It never gives a list that refuses a past call.
- The scope is `environment:grants:read`, the scope of
  `GET /grants/{id}/calls`, which already shows each path.
- `GET /grants/{id}/fit` does not change. It still shows no path.
- `policy::path_seg_join` joins two segments. `verus/policy.rs` proves
  that the join of two patterns of the same length covers both
  (`lemma_glob_join_covers_both`), so it matches each path that one of
  them matches (`lemma_glob_join_keeps_each_path`). A proptest checks the
  two promises of the full fit: it keeps each past path, and it allows no
  path that the grant refuses.
- No new `Store` method and no migration. The fit only reads.

## Consequences

- An owner can start with a wide grant, let the agent work, and then
  bind it to the paths that it used.
- The list is advice, and a person must read it. A `*` allows more than
  the past calls: `/projects/*` allows each project, also when the agent
  used only project 42. `distinct_paths` is 1 for such a pattern. A
  person who wants less puts the text back.
- An id that the rule does not see keeps its text. The next id is then
  refused with `grant_path`. This error is on the safe side.
- A path list applies to each method of the integration. An agent that
  only reads `/user` can also write there, when the grant has write
  access.
- The path text comes from the agent. Show it as text.
- `IntegrationFit` has two new fields, `paths` and `used_paths`.

## Alternatives

- Add the paths to `narrow` of `GET /grants/{id}/fit`. Rejected: nearly
  each grant would change from `none` to `narrow`, and that reply
  promises to show no path.
- Give a `**` pattern for a common prefix. Rejected: it allows paths of a
  depth that no call used.
- Learn while the agent runs, and enforce after a time. Rejected: a grant
  must not change on its own.
- Compare each pair of patterns and join the nearest pair. Rejected: the
  work grows with the cube of the number of paths. The group step reads
  each path at most 128 times.
