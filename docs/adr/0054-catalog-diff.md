# ADR 0054: Catalog diff

- Status: Accepted
- Date: 2026-12-20

## Context

A catalog entry is data, but it tells San Mateo where each credential
goes:

- The token URLs and the refresh URL get the client secret, or a JWT
  signed with the app key. For `OAUTH1`, each URL gets a request signed
  with the consumer secret (ADR 0012, and the `OAUTH1` host check).
- The proxy base URL and the verification base URL get the tokens of
  each connection (ADR 0004).
- The authorization URL gets the end user, who types a password there.

The catalog changes in three ways: a new `SAN_MATEO_PROVIDERS_FILE`, a
new `catalog` in `[san_mateo]` (ADR 0017), or a new build with a new
built-in catalog. A TOML catalog (ADR 0043) makes hand-written entries
easier, so more teams will keep their own. Each of these changes goes
live at the next start, for each connection at once, and nothing shows
it before. A pull request that changes one `token_url` line sends the
client secret of each integration of that provider to another host. A
reviewer must know the catalog format to see it.

`san-mateo plan` (ADR 0030) shows what the next start does to the
integrations of the config file. It does not look at the catalog.

## Decision

`SanMateo::catalog_diff(&next, planned)` compares the catalog of the
service with `next`, for each provider in use, and returns a
`CatalogDiff`. `san-mateo catalog-diff <file>...` runs it with the
settings of the server.

- **In use.** The stored integrations of each environment of the
  config, and the integrations of `planned` (the `[san_mateo]` table
  that the next start applies). A provider that no integration uses is
  not in the diff. For each provider, the diff lists the integrations
  (`environment/key`) and counts their connections with
  `list_connection_keys`.
- **Hosts.** Three host sets for each entry: secret hosts (the token
  and refresh URLs, the same list as the token URL host check; each URL
  for `OAUTH1`), token hosts (the proxy base URL and the verification
  base URL) and user hosts (the authorization URL). A host is the text
  between `http://` or `https://` and the first `/`, `?` or `#`, with no
  user part and no port, in lower case. A host that a template sets stays
  as text, with its case, so a change of the template is a change of the
  host. Each `||` part of a template gives a host.
- **Unclear hosts.** The HTTP client reads some URLs in another way than
  their text shows. It reads `\` as `/`, so `https://a.test\@b.test/`
  goes to `a.test`. It removes tabs, line breaks and a space at the end,
  and it accepts `https:/a.test` and `https:///a.test`. A template host
  does not parse as a URL, so the diff cannot ask the parser. When the text does not
  show the host for certain, the full text of the URL is the host. A new
  URL of this kind is then always `egress`, and a URL that does not
  change stays `same`. A property test compares the rule with the `url`
  crate, which the client uses (issue #204).
- **Fields.** The top-level fields that are not the same, from the
  serde form of the entry.
- **Verdict.** `policy::catalog_change(gone, egress, mode, changed)`
  gives the worst fact first: `gone` (the next catalog has no such
  provider), `egress` (a host is in a new set and not in the old set),
  `breaks` (the auth mode changes), `changed` (another field changes),
  `same`. An entry that starts to exist has no old hosts, so each of its
  hosts is new: `egress`.
- **Gate.** `policy::catalog_blocks` blocks `breaks`, `egress` and
  `gone`. The command exits with 3 when a provider blocks, 0 when none
  does, 1 when the diff fails, and 2 when the settings are wrong or no
  file is given. These are the codes of `san-mateo plan`.
- **Next catalog.** The built-in catalog of the binary, with each file
  added in order: the order of the server start. To check a new build,
  run the current binary with the built-in file of the new build.
- **Reads only.** The diff opens no secret, runs no migration, writes
  nothing and calls no provider. No `Store` change, no route, no config
  switch.

### What the Verus spec proves

The spec starts from the facts, for example "a host is new". The property
test of `template::url_hosts` covers the step from a URL to its host.

`verus/policy.rs` has `spec_catalog_change`, `spec_catalog_blocks` and
three lemmas:

- `lemma_catalog_new_host_is_never_hidden`: a new host is rated
  `egress` or worse, and `egress` when the provider is not gone.
- `lemma_catalog_same_only_when_nothing_changes`: `same` comes only
  when no fact is true.
- `lemma_catalog_blocks_exactly_the_dangerous_facts`: the gate blocks
  when, and only when, the provider is gone, gets a new host or changes
  its auth mode.

## Consequences

- A deploy pipeline can run `san-mateo catalog-diff` and stop on exit
  code 3. A person reads the hosts and then lets the deploy go.
- A host that a template sets is compared as text. A new template that
  gives the same host is a false alarm, and a value of the connection
  config is not read. The host checks at connect time (the pattern and
  `allowed` rules) still apply to each value.
- A removed host does not block. A new host does.
- The diff sees only the environments of the config. An environment
  that was removed from `SAN_MATEO_ENVIRONMENTS` is not read.
- No route or MCP tool: the catalog is a file of the deploy, not data of
  the API. A route can come later if an operator needs it.
