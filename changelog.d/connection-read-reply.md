### Changed

- **A connection read makes no JSON value for the full connection.** `GET
  /connections/{connection_id}`, the call that gives an app its token, and
  `POST /connections` copied each field into a JSON value, then wrote the
  value and dropped it. Now they write the reply from the connection. The
  replies keep their bytes, and refresh tokens stay hidden as before.
  `cargo xtask bench connection_read`: instructions -33.6 %, heap blocks
  -49.1 %, heap bytes -37.4 % (`docs/perf/connection_read/README.md`). (#243)
