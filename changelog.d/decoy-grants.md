### Added

- **Decoy grants.** `POST /grants/decoy` (scope
  `environment:grants:create`) and `SanMateo::create_decoy_grant` make a
  grant token that opens nothing. Each route answers it as an unknown token.
  Each use is in the call log with the new verdict `decoy`, and sends a
  `grant_decoy` webhook, at most one in 5 minutes for each decoy. Each
  grant in a reply has the new field `decoy`. The enum `WebhookEvent` has
  the new variant `Decoy`: a `match` on it needs a new arm. New
  `policy::decoy_use`: `verus/policy.rs` proves that a grant that can allow
  a call is never a decoy. ADR 0069.
