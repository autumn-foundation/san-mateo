### Security

- **A grant refuses a Telegram write that comes as a `GET`.** The Telegram
  Bot API runs each call also as a `GET`, so a read grant could send a
  message or move the webhook. Now a grant and a sync rehearsal refuse a
  `GET` of a call that is not in the new catalog list `read_calls`, such as
  `sendMessage` or `getUpdates`, with `grant_method`. Send it as a `POST`.
  No release had the `telegram` provider. `Provider` has the new field
  `read_calls`. ADR 0047. (#272)
