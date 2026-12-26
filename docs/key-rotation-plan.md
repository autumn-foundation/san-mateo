# Key rotation plan

An operator sees what each encryption key still seals, moves the values of
the old keys to the active key, and removes an old key with no loss. See
ADR 0052.

## Goal

End a key rotation. ADR 0003 made the start a config change and left the
re-seal for later.

## Steps

1. SPEC and PROOF: `key_state` and its model in `verus/policy.rs`, with
   the lemmas: a drop of an unused key loses nothing, a re-seal keeps each
   value readable, a full re-seal frees each old key. `cargo xtask verus`.
2. RED: the policy tests, the conformance case `sealed_values` (each
   store), `crates/san-mateo/tests/key_rotation.rs` (each kind of value,
   versions and times, missing and unknown keys, a refresh at the same time
   in this process and in another one) and the command tests in
   `crates/san-mateo-server/tests/server.rs`.
3. GREEN: `SealedColumn` and three `Store` methods in `MemoryStore`,
   `PgStore`, `SqliteStore` and `DoStore`.
4. GREEN: `SanMateo::encryption_keys` and `SanMateo::reseal` in
   `service/key_rotation.rs`. `san-mateo keys` and `san-mateo reseal`.
5. Docs: README, CHANGELOG, `docs/plan.md`, `docs/ac-evidence.md`,
   CLAUDE.md, ADR 0003, ADR 0052.

## Out of scope

- A change of the lookup key. The store has no plaintext of the tokens.
- An HTTP route, an MCP tool or a Python binding.
- A re-seal in the background of the server.
