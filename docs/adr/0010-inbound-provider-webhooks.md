# ADR 0010: Inbound provider webhooks

- Status: Accepted
- Date: 2026-12-06

## Context

Providers send webhooks when data changes. Nango takes these webhooks,
checks them, forwards them to the backend of the product and starts
webhook functions. Before this ADR, San Mateo had no inbound path, so syncs
could only poll.

Nango routes each provider webhook with a TypeScript script. San Mateo
does not run TypeScript, and it must not copy Nango code (ADR 0001).

A webhook route has no secret key of San Mateo. Any person can send a
request to it. A forged webhook can start syncs or send false events to the
product.

## Decision

- Route: `POST /webhook/{env}/{key}`. It is open: it needs no secret key.
- Each provider can have an `inbound_webhook` block in the catalog. It is
  a San Mateo extension of the Nango file format. The block has:
  - `signature`: HMAC-SHA256 with the integration webhook secret. Header,
    prefix, hex or base64, a template of the signed bytes, a time header
    and a tolerance.
  - `routing`: rules that read a JSON pointer in the body and find the
    connections whose connection config has that value.
  - `challenge`: a URL check that San Mateo answers.
  - `event_type`: a header or a JSON pointer.
- Without a provider signature, a connection can hold a shared secret
  (`webhookSecret` in its metadata). The caller sends it in a header or in
  the query.
  The secret is a credential: a connection list (`GET /connections`,
  `SanMateo::list_connections`) removes it from the metadata. Only a read
  with `environment:connections:read_credentials` gives it.
- `policy::webhook_check` makes the accept decision: verified, unverified
  or reject. Verus proves that a wrong or stale signature is always
  rejected, and that `allow_unverified_webhooks` changes only webhooks
  that San Mateo cannot check.
- An accepted webhook sends a `forward` event to the product. An event
  that San Mateo did not check has `unverified: true` and the
  `X-Nango-Webhook-Unverified` header.
- Syncs subscribe with `webhook_subscriptions` and get the body in
  `on_webhook`. Only a verified webhook starts a handler. A handler gets
  no unverified flag, and its records go to the product as provider data,
  so an unverified webhook goes only as the flagged `forward` event.
- San Mateo seals the integration webhook secret with the AAD of its row
  (ADR 0003).

## Reasons

- Routing rules are data. A user can add a provider without code.
- The accept decision is small and critical, so it is in the verified
  core with the other policy functions.
- An unknown connection id gives the same 401 as a wrong secret, so the
  route does not tell which connections exist.

## Results

- Good: syncs can react to provider events. Products get `forward`
  events with the Nango shape.
- Good: a forged webhook with a signature config never goes through.
- Bad: a provider with a complex routing rule needs more rule types. The
  JSON pointer rule covers GitHub and Slack.
- Bad: delivery is at least once. A product must remove duplicates.
