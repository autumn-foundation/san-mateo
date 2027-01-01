### Changed

- **A grant MCP message reads no connections.** Each message to
  `POST /grant/mcp` made the full grant view to check the token: one
  connection list for each integration of the grant. The token check
  before it is enough. Also, `GET /grant` and the `grant_get` tool read
  the connections of the end user in one statement, not one for each
  integration. The replies do not change. 40 agent sessions: -56 %
  statements and -56 % buffers on Postgres, -65 % VM steps on SQLite
  (`docs/perf/ledger/README.md`).
