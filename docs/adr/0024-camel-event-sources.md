# ADR 0024: Camel event sources into inbound webhooks

- Status: Accepted
- Date: 2026-12-08
- Amended by: ADR 0053 (a component with a caller has no webhook)

## Context

San Mateo receives provider webhooks on `POST /webhook/{env}/{key}`
(ADR 0010). It checks the signature, finds the connections, sends one
`forward` event to the product backend for each connection, and starts the
webhook handlers of the syncs.

Some provider events do not come over HTTP. A provider can deliver them to
a Kafka topic, a JMS queue, an Amazon EventBridge bus or a file drop. An
on-premises install can also have no public URL for the webhook route. The
roadmap (Phase 3, theme 4) asks for a camel source that turns such events
into inbound webhooks. rust-camel already has the consumers: `kafka:`,
`jms:`, `file:` and others. The `san-mateo:` component (ADR 0006) has only
a producer that calls the proxy.

## Decision

The `san-mateo:` endpoint gets the option `operation`. The default,
`proxy`, keeps the current behavior. `operation=webhook` sends the
exchange into `SanMateo::receive_webhook`, the same code as the HTTP route.

```text
from("kafka:hub-events?brokers=...")
    .to("san-mateo:hub?operation=webhook&environment=prod")
```

- **Same checks.** A camel event goes through the same signature check,
  routing, URL check, `forward` events and sync handlers as an HTTP
  webhook. `policy::webhook_check` makes each accept decision, so its
  Verus proofs hold for camel events with no new proof. There is no
  option that skips a check. An event with no signature goes through only
  when the integration allows unverified webhooks, and its `forward` event
  then has `unverified: true`.
- **The request.** The body is the raw bytes of the in body. A JSON body is
  serialized again, which changes its bytes, so a signed event must keep
  its body as bytes or text. The `SanMateoWebhook-<Name>` headers become
  the request headers, as `<name>`. Only these headers go in, so a camel
  header such as `CamelKafkaKey` never acts as a provider header. The
  `connectionId` option becomes the `connectionId` query parameter.
- **The reply.** An accepted event sets the in body to
  `{"connections": [...], "unverified": bool, "event_type": ...}` and
  `CamelHttpResponseCode` to 200. A URL check sets the in body to the
  challenge text. A refusal fails the exchange with the mapped camel error
  of the San Mateo error. A refused event is not retryable, so harvest does
  not send it again.
- **Options.** With `operation=webhook`, only `environment`,
  `connectionId` and `maxBodySize` apply. Each proxy option fails the route
  at start with `InvalidUri`.

## Consequences

- An app gets inbound events from any camel source with one route, and
  keeps one place for the checks and the routing.
- At-least-once stays the rule (ADR 0010). A camel source can deliver one
  event two times. The product backend must handle a repeated `forward`
  event.
- `EndpointOptions` has the new field `operation`. The struct is
  `non_exhaustive`, so this is not a breaking change.
