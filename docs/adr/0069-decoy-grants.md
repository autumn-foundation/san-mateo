# ADR 0069: Decoy grants

- Status: Accepted
- Date: 2027-01-01

## Context

An agent holds its grant token in places that leak: an environment file, a
prompt, a memory store, the log of a tool. A grant limits what a thief can
do with a stolen token. It does not tell the owner that somebody stole one.
A stolen token that works looks the same in the call log as the agent.

A decoy (a canary token) is a known answer. Nobody has a reason to use it,
so each use is a signal with almost no noise. San Mateo already has the
parts: grant tokens, a call log, an audit export and signed webhooks.

## Decision

- `POST /grants/decoy` and `SanMateo::create_decoy_grant` make a decoy from
  a name, an end user and a life. The scope is
  `environment:grants:create`.
- A decoy is a grant that lists no integration. `POST /grants` and
  `POST /grants/narrow` refuse an empty list, so no real grant has one. The
  grant check already refuses each call of such a grant, also on an older
  server. There is no new column and no migration.
- The token has the same form as each grant token. Each route that takes a
  grant token, each route that takes a secret key, and the token exchange
  answer it as they answer an unknown token: the same status, headers and
  body. The work of the alert is in a tracked task, so it does not make the
  reply slower, and a hang-up does not stop it.
- Each use of a live decoy counts in `uses`, and gets an entry in the call
  log with the verdict `decoy` and the method and the path of the request to
  San Mateo. The entry has no query string.
- The use sends a `grant_decoy` webhook. One decoy sends at most one alert
  in 5 minutes. The store keeps this window, so all processes share it. When
  the store fails, the alert goes out.
- A revoked or expired decoy is silent.
- `POST /grants/revoke`, and a security event of an identity provider
  (ADR 0044), do not end a decoy. It gives no access, and a sign-out of the
  person must not switch the alarm off. `GET /grants/access` does not list
  it.
- The end of a decoy sends no security event. Such an event names the
  person, and a receiver would end the real grants of that person.

`verus/policy.rs` has `decoy_use`, and three lemmas:

- `lemma_a_decoy_refuses_each_call`: a decoy allows no call. Thus a grant
  that can allow a call is never a decoy.
- `lemma_an_ended_decoy_stays_silent`: no time brings an ended decoy back.
- `lemma_a_decoy_use_is_never_a_success`: the audit export never shows a
  use as a success.

## Consequences

- The owner learns about a leak at the first use of the decoy, with the name
  of the place and the person. `POST /grants/revoke` is the answer.
- No alert is no proof. A thief can take only the real token, or not use
  the decoy.
- The webhook is at least once, as each other webhook. A delivery that fails
  is lost after its retries. The call log still has the use.
- No setting turns the event off. An environment with no webhook URL has
  only the call log and the audit export.
- `WebhookEvent` has a new variant, so a `match` on it needs a new arm.
- A person who has the decoy can fill its call log, as the holder of a real
  grant can.

## Alternatives

- A token with a signed mark and no row. Rejected: the owner could not list,
  name, revoke or expire a decoy, and there would be no call log.
- A reply that looks as a working grant, to keep the thief busy. Rejected:
  the reply must not invent provider data, and a grant view shows the
  person.
- An automatic stop of all agents of the person. Rejected: a person who
  finds the decoy could then stop the agents at any time. The owner decides.
- An alert for a use of a revoked real token. Rejected: an agent that
  sleeps uses its old token for good reasons.
