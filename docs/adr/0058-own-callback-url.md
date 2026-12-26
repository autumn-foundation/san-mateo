# ADR 0058: An own callback URL for an integration

- Status: Accepted
- Date: 2026-12-26

## Context

Each OAuth flow of an environment uses one redirect URI, by default
`<server URL>/oauth/callback`. The `state` finds the flow, and the flow
gives the token endpoint that gets the code.

A malicious provider can use this (mix-up, RFC 9700 section 4.4):

1. The attacker, also an end user of the product, starts a flow for the
   honest provider H and keeps its URL.
2. A victim starts a flow for the malicious provider M. The authorization
   endpoint of M sends the browser to the URL of step 1, with the `state`
   of the victim.
3. H sends its code to the shared callback. The `state` is of M, so San
   Mateo posts the code of H to the token endpoint of M.
4. The attacker puts the code in the callback of step 1. The connection of
   the attacker gets the tokens of the victim at H.

PKCE does not stop it: the code has the challenge of the flow of step 1.
The flow cookie does not stop it: each browser started its own flow. The
attack needs a malicious or compromised provider in the integration list,
and a victim who connects it.

## Decision

- `custom.own_callback` = `"true"` gives an integration the redirect URI
  `<callback URL>/<integration key>`. The new route
  `GET /oauth/callback/{key}` takes it.
- `/oauth/callback/{key}` ends only a flow of the integration `key` that
  sent that redirect URI. `/oauth/callback` ends only a flow that sent the
  shared one. Else the reply is `invalid_oauth_state`, and no token
  endpoint gets the code.
- The honest integration needs the option. M does not: San Mateo refuses
  the code because it arrives at the callback of H with a flow of M.
- The option is off by default. A new redirect URI must first be
  registered at the provider, so a new default would stop each connect
  flow that works now.
- A value other than `"true"` or `"false"` gives 400.
- The flow row already holds its redirect URI. No migration.

## Consequences

- Remove the shared URL at the provider after the change. While it stays
  registered, the attacker can still ask H to use it.
- An integration without the option has the risk of the Context.
- When the callback URL of an environment is on another host or path, the
  proxy or redirect there must also send `<callback URL>/<key>` to
  `/oauth/callback/<key>`. The return to the server URL keeps the key.

## Alternatives

- Check the `iss` parameter (RFC 9207). Rejected as the main defense: many
  providers do not send it, and the Nango catalog format has no issuer.
- An own callback URL as the default. Rejected for now: it stops all
  current integrations until the developer registers new URLs.
