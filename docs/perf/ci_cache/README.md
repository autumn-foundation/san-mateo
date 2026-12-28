# CI caches

GitHub keeps 10 GB of caches for one repository. It evicts the least
recently used cache first. A branch reads its own caches and those of
`main`, not those of another branch.

`cargo xtask ci-cache` reads the job logs of the CI runs in a time window.
It counts how often a job found its cache, then replays the same jobs
against a model of the cache store. The replay starts with an empty store.
Thus it misses more than the real store, for each save rule by the same
start. Compare the replay lines with each other.

"Full" is the cache of the same `Cargo.lock`. "Part" is the cache of
another `Cargo.lock`: only the changed crates build again. The last column
is the mean time of the two jobs with a cache that a pull request waits on,
one after the other. It takes the median time of each result.

## Baseline, 2026-12-24 to 2026-12-28

Each branch saved each cache. One set of caches is 9,959 MiB, so the first
pull request with its own set evicted the set of `main`.

```sh
cargo xtask ci-cache --since 2026-12-24T06:30:00Z --until 2026-12-28T09:00:00Z \
  --without wasm,wheels-ubuntu-latest
```

83 runs, 913 jobs with a cache

| Cache | MiB | Full | Part | Miss | Job s, full | Job s, part | Job s, miss |
|---|---|---|---|---|---|---|---|
| clippy | 753 | 30 | 10 | 43 | 111 | 135 | 353 |
| example-harvest-camel | 2091 | 46 | 1 | 36 | 205 | 554 | 840 |
| example-workers | 431 | 35 | 12 | 36 | 127 | 122 | 295 |
| examples | 1302 | 40 | 14 | 29 | 611 | 637 | 797 |
| msrv | 733 | 48 | 14 | 21 | 126 | 142 | 341 |
| test | 2046 | 19 | 5 | 59 | 446 | 456 | 969 |
| verus | 262 | 19 | 16 | 48 | 295 | 305 | 364 |
| verus+1 | 256 | 35 | 0 | 48 | - | - | - |
| wasm | 615 | 41 | 13 | 29 | 129 | 134 | 203 |
| wheels-macos-latest | 496 | 38 | 8 | 37 | 246 | 279 | 506 |
| wheels-ubuntu-latest | 590 | 40 | 11 | 32 | 241 | 283 | 316 |
| wheels-windows-latest | 384 | 43 | 12 | 28 | 248 | 280 | 483 |

one full set: 9959 MiB, in the replay: 8754 MiB, budget: 9536 MiB

| Full/part/miss | All caches | clippy | test | clippy + test, mean s |
|---|---|---|---|---|
| observed | 434/116/446 | 30/10/43 | 19/5/59 | 1057 |
| replay: each branch saves | 288/88/620 | 28/9/46 | 11/4/68 | 1121 |
| replay: only main saves | 529/150/317 | 49/14/20 | 23/9/51 | 941 |
| replay: only main saves, `--without` | 510/131/189 | 56/14/13 | 41/10/32 | 800 |

## After: only `main` saves, and one set fits

Each `rust-cache` step now has `save-if: ${{ github.event_name == 'push' }}`,
and the `wasm` job and the Linux wheel have no cache. The table above
replays the jobs of the baseline with these two changes in its last line:

| Counter | Each branch saves | Only `main` saves, 10 caches | Change |
|---|---|---|---|
| `test` jobs with no cache | 68 of 83 | 32 of 83 | -53 % |
| `clippy` jobs with no cache | 46 of 83 | 13 of 83 | -72 % |
| `clippy` + `test`, mean time | 1,121 s | 800 s | -29 % |

This is a replay, not a measurement of new runs. Run the command again on a
window after the merge to get the measured numbers.

The two changes go together. When only `main` saves but one set stays at
9,959 MiB, the set is over 10 GB in decimal bytes and evicts itself: 51 of
83 `test` jobs miss.

The cost: the `wasm` job and the Linux wheel take about 75 s longer than
with a cache. A pull request that changes `Cargo.lock` builds the changed
crates again on each push, because it does not save its own cache.
