# ADR 0063: Webhook checks for more providers

- Status: Accepted
- Date: 2026-12-29
- Extends: ADR 0010

## Context

ADR 0010 checks one signature shape: HMAC-SHA256, one value in its own
header, and an optional send time in a header, in Unix seconds. Only GitHub
and Slack have a block in the built-in catalog. The next providers differ:

| Provider | Difference |
| --- | --- |
| Notion | None for the signature. It sends the secret one time, at the setup. |
| Linear | The signed send time is in the body, in milliseconds. |
| Sentry | None. |
| Telegram | No signature. A shared secret in its own header. |
| Zendesk | The send time is RFC 3339 text. Each account has its own secret. |
| Stripe | One header has the send time and one signature for each active secret. |
| Discord | Ed25519. The ping and each event need an empty 204. |
| Microsoft Graph | No signature. A secret in each item of the body, a URL check in the query, and subscriptions that end. |

## Decision

- The `inbound_webhook` block stays data. It has new fields:
  - `signature.algorithm`: `hmac_sha256` or `ed25519`. For `ed25519`, the
    webhook secret is the public key of the provider in hex.
  - `signature.signature_key` and `timestamp_key`: the header is a list of
    `key=value`. One valid signature is sufficient.
  - `signature.timestamp_pointer` and `timestamp_format`, and `${timestamp}`
    in the signed template.
  - `signature.connection_secret`: the `webhookSecret` of the connection
    that `connectionId` names is the key, else the secret of the integration.
  - `shared_secret`: a header or a JSON pointer where the provider puts the
    `webhookSecret` of the connection. A `*` segment is each item of an
    array, and each item must have the secret.
  - `challenge.query`, and a challenge with no `reply`: an empty 204.
  - `empty_reply`: an empty 204 for each accepted webhook.
- `policy::webhook_check` and `policy::webhook_fresh` do not change. The new
  fields only change how San Mateo gets their inputs, so the proofs hold.
- The check signs and ages one send time. A header with two times cannot
  pass one check with each of them.
- San Mateo checks the age only of a send time that the provider signs. The
  `linear-timestamp` header has no signature, so the block uses the time in
  the body. Notion and Sentry sign no time, so their blocks have no
  age check.
- With `connection_secret`, an unknown connection gives the same 401 as a
  wrong secret, as for a shared secret.
- `GraphSubscription` is a sync. It makes the Graph subscription of a
  connection, runs four times in its lifetime, renews in the second half,
  and acts on `reauthorizationRequired` and `subscriptionRemoved`. Its
  checkpoint holds the subscription id. It needs no store change.

## The setup token of Notion

Notion sends its `verification_token` before a secret can exist, so no
signature check is possible. The token goes to the product as a `forward`
event only while `allow_unverified_webhooks` is on. San Mateo does not save
the token by itself: a person who knows the URL could send a token first,
and could then sign webhooks.

## Results

- Good: eight more providers work with no app code, and other providers with
  these shapes need only a catalog block.
- Bad: the five providers with a new `signature` no longer take the
  `x-nango-webhook-secret` header. A relay that used it must send the
  provider signature.
- Bad: the `webhookSecret` of a connection is in the connection metadata,
  which is not sealed (ADR 0010). It now also holds Zendesk and Stripe keys.
- Bad: a Notion or Sentry webhook can be replayed. A product must remove duplicates.
- Not included: Discord interactions (they need a reply that the app makes)
  and the encrypted content of Graph notifications.
