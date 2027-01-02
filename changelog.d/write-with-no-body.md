### Fixed

- **A `POST`, `PUT` or `PATCH` with no body now has `Content-Length: 0`.**
  San Mateo sent no length, also when the caller of the proxy did. Some
  providers, for example those behind the Google load balancer, answer such
  a call with 411. The checks of an API key that are a `POST` with no body
  have it too.
- **A token call of a `TWO_STEP` provider and the check of a credential send
  each header one time.** When the catalog entry had a `content-type` or an
  `accept` header, the call had the header two times. Now the value of the
  catalog replaces the default value. 50 of the 68 `TWO_STEP` entries of the
  Nango catalog had this.
