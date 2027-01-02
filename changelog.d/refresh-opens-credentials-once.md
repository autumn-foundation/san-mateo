### Changed

- **The background token refresh costs less CPU time.** The refresh sweep
  opens the sealed credentials of a connection one time, not four times. It
  opens them again only when another writer stored new ones. One sweep of 100
  connections runs 38.5 % fewer instructions.
