# connect_flow: profiles of an end user who connects an account

`cargo xtask bench connect_flow` writes these numbers. See `docs/xtask.md`
and the bench in `crates/san-mateo/benches/connect_flow.rs`. One call of the
workload is one full flow for the built-in `zendesk` provider: `POST
/connect/sessions`, the connect page with four integrations, `GET
/oauth/connect/zendesk` with the subdomain of the end user, and `GET
/oauth/callback` with the code exchange and the signed `auth` event. The
requests go through `api::router`. The store is a `MemoryStore`, and the
transport is a fake with no I/O. The counts are from valgrind callgrind
(instructions) and DHAT (heap). They do not use the clock. They change by
less than 1 % between runs.

## Baseline: each check of a field compiles its pattern (main @ 45b73c0)

`cargo xtask bench connect_flow --calls 100`:

| Counter | Value for each flow |
|---|---|
| Instructions | 1,149,146 |
| Heap blocks | 1,521 |
| Heap bytes | 189,844 |

The cost of one flow (callgrind, inclusive, from the call records):

| Function | Instructions for each flow | Part of the flow |
|---|---|---|
| `SanMateo::connection_config` | 353,050 | 30.7 % |
| of which `check_field` (the pattern of the subdomain) | 122,867 | 10.7 % |
| of which `pattern_fixes_domain` (the same pattern) | 125,401 | 10.9 % |
| of which `template::value_sets_host`, 3 URLs | 100,760 | 8.8 % |
| `html::connect_page` | 203,536 | 17.7 % |
| `KeyRing::lookup_hash`, 10 times (soft SHA-256 under valgrind) | 108,736 | 9.5 % |

`fancy_regex::Regex::new` is 169,417 instructions (14.7 %) for two
compiles of one pattern. The rest of the two checks is the first match of
each new `Regex`, which builds its lazy DFA, and the drop. DHAT gives 308 of
the 1,521 heap blocks (20 %) and 43 of the 190 KB to sites in the regex
crates.

In the pinned Nango catalog, 51 of the 359 `OAUTH2` providers and 177 of all
1,048 providers have a pattern for a value of the end user. An import of
connections (`POST /connections`) makes the same `check_field` check.

## After: the catalog keeps each compiled pattern

`Catalog` compiles a pattern at the first check of a value and keeps it, by
its text. `check_field` and `pattern_fixes_domain` get the same `Regex`. The
checks and their results do not change.

`cargo xtask bench connect_flow --calls 100`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 1,149,146 | 905,946 | -21.2 % |
| Heap blocks | 1,521 | 1,214 | -20.2 % |
| Heap bytes | 189,844 | 146,703 | -22.7 % |

The after numbers include the one compile, divided by the 100 flows.
The catalog keeps about 21 KB for each pattern that it checked. All 77
patterns of the pinned Nango catalog are 1.6 MB (DHAT, bytes at the end).

What is left (callgrind, inclusive, from the call records):

| Function | Instructions for each flow | Part of the flow |
|---|---|---|
| `html::connect_page` | 203,828 | 22.5 % |
| `KeyRing::lookup_hash`, 10 times (soft SHA-256 under valgrind) | 108,836 | 12.0 % |
| `template::value_sets_host`, 3 URLs, 6 renders | 101,345 | 11.2 % |
| `SanMateo::started` (reads the state back from the provider URL) | 50,813 | 5.6 % |
