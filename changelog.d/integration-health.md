### Added

- **Is it the user, our app or the provider?** `GET /health/integrations`
  (scope `environment:audit:read`) and `SanMateo::integration_health` compare
  the connections of each integration in the grant call log. A 401 of some
  connections gives `reconnect`, a 401 of most gives `check_integration`, and
  a 5xx of most gives `wait`. One connection alone never looks like an
  outage. See ADR 0070.

### Breaking changes

- The `Store` trait has the new method
  `list_newest_environment_grant_calls`. An app with its own store must add
  it. The stores of San Mateo have it, with no migration.
