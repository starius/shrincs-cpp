# AI Handoff

This is the current handoff for continuing the MPC SHRINCS work in
`/root/shrincs-cpp`.

Read this first, then use the deeper docs as needed:

- [AGENTS.md](./AGENTS.md)
- [MPC-RUNNING.md](./MPC-RUNNING.md)
- [fors-grind-mpc-plan.md](./fors-grind-mpc-plan.md)
- [stateful-mpc-plan.md](./stateful-mpc-plan.md)
- [TODO.md](./TODO.md)

## Working Context

- The current source of truth is the local/server checkout in
  `/root/shrincs-cpp`.
- The repo was cleaned to run directly on this server; the old SSH/rsync helper
  workflow is not active in-tree anymore.
- The user is considering going back to a remote-heavy workflow because the
  coding agent was OOM-killed repeatedly during long sessions. That is only an
  operator concern right now, not a repo-level change that has been
  implemented.

## Current Branch State

The branch now has two persisted simulator modes:

- `stateful_only`
- `full`

Both modes are written to `mode.txt` in the saved setup directory, printed by
`inspect`, and enforced at sign time.

The key recent commits are:

- `51fdeff` `Reuse libOTe base setup across repeated triple batches`
- `71dc633` `Plan MPC-friendly FORS grind experiment`
- `ec9c467` `Clarify per-ctr FORS grind cost in plan`
- `6acb55b` `Refocus FORS plan on revealed-share PRF grind`
- `6b0b51b` `Rewrite FORS plan around one full-mode design`
- `ead23a2` `Add persisted full-mode setup switch`
- `2be015d` `Add full-mode stateless signing path`

## Mode Summary

### `stateful_only`

This is the current fast path.

- Setup runs the real MPC-backed stateful WOTS/cache generation.
- `sl` is a public binder value derived outside MPC.
- It supports the current stateful signing flow.
- It does not provide a real stateless signing path.

### `full`

This restores a real stateless-capable public-key structure and stateless
signing flow.

- Setup still runs the real MPC-backed stateful WOTS/cache generation.
- Setup also derives a real top-stateless `sl` root.
- Stateless signing is available through `sign-stateless`.
- Stateless signing uses a fresh jointly derived per-signature replacement for
  `sk_prf` so the FORS grind can happen outside MPC.

## Current Data Model

`DealerlessSecretShares` now carries:

- `wots_start_share_seed`
- `stateless_seed_share`
- `prf_share`
- `pk_seed_share`

`CombinedSecrets` now carries:

- `stateless_sk_seed`
- `sk_prf`
- `pk_seed`

`LocalSimulatorSetup` now persists:

- `mode`
- separate stateless session logs:
  - `party0.stateless.log`
  - `party1.stateless.log`

The most relevant code paths are:

- [include/mpc/protocol.h](./include/mpc/protocol.h)
- [src/protocol.cpp](./src/protocol.cpp)
- [include/mpc/simulator.h](./include/mpc/simulator.h)
- [src/simulator.cpp](./src/simulator.cpp)
- [src/persistence.cpp](./src/persistence.cpp)
- [src/fors_c.cpp](./src/fors_c.cpp)
- [include/fors_c.h](./include/fors_c.h)
- [src/stateful_setup.cpp](./src/stateful_setup.cpp)
- [tools/mpc_simulator_libote/main.cpp](./tools/mpc_simulator_libote/main.cpp)
- [tools/mpc_simulator.cpp](./tools/mpc_simulator.cpp)

## Important Stateless Note

The most important subtlety on the branch is this:

- the old share-level top-stateless leaf derivation still followed the earlier
  seedless/share-start semantics;
- real cleartext stateless signing expects ordinary `sk_seed`-based
  `wots_pk_gen(...)` semantics for the top stateless tree;
- these two did not match.

Because of that, `full` mode setup currently derives the top-stateless leaves
through the direct cleartext helper in
[src/stateful_setup.cpp](./src/stateful_setup.cpp), using
`combined.stateless_sk_seed` and the normal `WOTS_C::wots_pk_gen(...)` path.

This means:

- `full` mode now matches the real stateless signer semantics;
- the old libOTe/share-level `secure_top_xmss_leaf_batch(...)` path still
  exists in the tree;
- but that share-level top-stateless path is not currently the semantic source
  of truth for `full` mode stateless signing.

Any future attempt to make `full` mode top-stateless setup fully MPC-backed
must reconcile those stateless seed semantics first. The blocker was not only
FORS grinding.

## Stateless Signing Design

The `full`-mode stateless signer now does the following:

1. each party samples a fresh per-signature revealed share;
2. each party commits to its share;
3. both reveal;
4. derive the joint replacement for `sk_prf` from the revealed shares;
5. use the first valid `ctr` deterministically;
6. bind commitments, reveals, derived value, `ctr`, `R`, digest, and parsed
   FORS indices into the inter-signer transcript.

The stateless transcript support includes:

- `StatelessSigningTranscript`
- `stateless_signing_transcript_hash_hex(...)`
- `simulate_local_stateless_sign(...)`
- `FORS_C::fors_sign_from_parts(...)`
- CLI command `sign-stateless`

The stateful and stateless session logs both prevent concurrent reuse of the
same reserved session ids.

## Latest Measured Results

### Stable `stateful_only` performance

After the exact triple-budget trim and persistent libOTe base setup reuse:

- full 16-core setup: `148183 ms`
- improvement vs pre-reuse run (`159731 ms`): `-7.23%`
- improvement vs the old first full real setup (`~5209 s`): about `-97.16%`

That path is the current fast baseline.

### Reduced `stateful_only` setup

Reduced run with `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1`:

- `mode=stateful_only`
- `stateful_wots_ms=8951`
- `top_stateless_wots_ms=0`
- `public_assembly_ms=5`
- `setup_total_ms=8959`

### Reduced `full` setup

Reduced run with `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1`:

- `mode=full`
- `sample_secret_shares_ms=2`
- `commitment_check_ms=0`
- `stateful_wots_ms=8815`
- `top_stateless_wots_ms=104`
- `public_sl_ms=0`
- `public_assembly_ms=6`
- `setup_total_ms=8930`
- `pk_seed=c5f088d89db1d7038aa78c7e3879b010`
- `pk_root=e9de72858a669d96b424155485a3d9b6`

This is the corrected result after switching `full` mode top-stateless setup to
the direct cleartext `sk_seed`-compatible derivation.

### Reduced `full` stateless signing

Reduced `sign-stateless` succeeded with:

- `sid=sid-stateless`
- `session_ordinal=1`
- `ctr=5320605`
- `fors_grind_iterations=5320606`
- `transcript_hash=56050cdd2e426e7a50cf25fddddaeda418dbf86afa63dd702982ef33a66e9c40`
- `grind_commit_reveal_ms=0`
- `public_prf_derivation_ms=0`
- `fors_grind_ms=2457`
- `fors_auth_build_ms=8563`
- `xmss_ht_ms=476`
- `stateless_sign_total_ms=11497`

A second reduced `sign-stateless` piped into `verify` returned:

- `valid=true`

Inspecting the saved setup after two reduced stateless signatures showed:

- `mode=full`
- `stateless_sessions_party0=2`
- `stateless_sessions_party1=2`
- no active sessions

## What The Numbers Mean

The reduced `full` run shows:

- making the FORS grind public does work functionally;
- the public grind itself is not the only cost;
- on the reduced test, `fors_auth_build_ms` was much larger than
  `fors_grind_ms`.

So the remaining stateless performance question is broader than just the
grinding loop.

## Known Dead End

One attempted optimization direction was larger cross-leaf frontier batching for
offline setup. That direction was not kept:

- it increased memory pressure badly;
- higher-concurrency versions triggered instability / OOMs;
- safer capped versions regressed wall-clock time.

The current stable performance wins are instead:

- exact triple-budget sizing;
- persistent libOTe base setup reuse.

## Recommended Next Steps

1. Decide whether the user wants to keep the repo local-first or explicitly
   reintroduce a remote execution workflow.
2. If continuing performance work, treat `stateful_only` as the stable fast
   baseline and `full` as the stateless-capable experimental mode.
3. If continuing `full`-mode work, focus on:
   - measuring full-range stateless performance,
   - understanding `fors_auth_build_ms`,
   - deciding whether top-stateless setup should stay direct-cleartext or be
     redesigned to regain full MPC semantics.
4. If the goal is public discussion/upstreaming, use
   [fors-grind-mpc-plan.md](./fors-grind-mpc-plan.md) as the current issue
   planning document.
