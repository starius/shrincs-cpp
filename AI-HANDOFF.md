# AI Handoff

Read these first:

- [AGENTS.md](./AGENTS.md)
- [MPC-RUNNING.md](./MPC-RUNNING.md)
- [full-mode-followup-plan.md](./full-mode-followup-plan.md)
- [stateful-mpc-plan.md](./stateful-mpc-plan.md)
- [TODO.md](./TODO.md)

## Current Status

This branch now has two persisted simulator modes:

- `stateful_only`
- `full`

Both are saved in `mode.txt`, shown by `inspect`, and enforced at sign time.

The important protocol milestone is now complete:

- `full` mode no longer uses `combined.stateless_sk_seed` as the active source
  of truth for top-stateless setup or stateless signing;
- top-stateless setup now uses the chosen share-start/XOR model;
- stateless FORS and XMSS secret-side helpers now derive from the two party
  stateless shares;
- the share-seed FORS auth path was rewritten to an iterative bottom-up form so
  the ASan simulator test no longer explodes memory.

## Most Relevant Recent Commits

- `ead23a2` `Add persisted full-mode setup switch`
- `2be015d` `Add full-mode stateless signing path`
- `5cf9062` `Make MPC tooling flake-shell-only`
- `bda435b` `Refocus WOTS start XOR plan on full mode`
- `e229fdd` `Move full mode to share-start stateless path`
- `29b99f1` `Fix stale q assumption in setup test`
- `ef58d24` `Fix setup test to use MPC public root`
- `bda8c15` `Stabilize full-mode FORS auth path`

## Mode Summary

### `stateful_only`

This is the fast baseline.

- setup runs the real MPC-backed stateful WOTS/cache generation;
- `sl` is a public binder value;
- stateful signing works;
- stateless signing is intentionally unavailable.

### `full`

This is the stateless-capable mode.

- setup runs the real MPC-backed stateful WOTS/cache generation;
- setup also builds the real top-stateless public layer under the chosen
  share-start/XOR semantics;
- `sign-stateless` works;
- stateless signing keeps the public-coin `public_prf` grind design.

## Relevant Code Paths

- [include/mpc/protocol.h](./include/mpc/protocol.h)
- [src/protocol.cpp](./src/protocol.cpp)
- [include/mpc/stateful_chain_layout.h](./include/mpc/stateful_chain_layout.h)
- [src/stateful_chain_layout.cpp](./src/stateful_chain_layout.cpp)
- [include/mpc/stateful_setup.h](./include/mpc/stateful_setup.h)
- [src/stateful_setup.cpp](./src/stateful_setup.cpp)
- [include/mpc/simulator.h](./include/mpc/simulator.h)
- [src/simulator.cpp](./src/simulator.cpp)
- [include/fors_c.h](./include/fors_c.h)
- [src/fors_c.cpp](./src/fors_c.cpp)
- [include/wots_c.h](./include/wots_c.h)
- [src/wots_c.cpp](./src/wots_c.cpp)
- [src/persistence.cpp](./src/persistence.cpp)
- [tools/mpc_simulator_libote/main.cpp](./tools/mpc_simulator_libote/main.cpp)

## Latest Validation

Focused simulator correctness slice passed:

- `MPCSetupTest.*`
- `MPCSimulatorTest.SetupAndStatefulSignProduceStandardSignatures`
- `MPCSimulatorTest.FullSetupAndStatelessSignProduceStandardSignatures`
- `MPCPersistenceTest.SaveLoadSimulatorSetupRoundTrip`

That run completed in about `50342 ms` under the ASan test binary.

Additional libOTe validation now confirmed:

- `stateful_only` libOTe smoke passed;
- reduced `full` libOTe `setup` passed;
- reduced `full` libOTe `sign-stateless` passed;
- reduced `full` libOTe `verify` returned `valid=true`.

## Latest Measurements

### `stateful_only` baseline

Full-range run with `SHRINCS_LIBOTE_SETUP_THREADS=16`:

- `stateful_wots_ms=150080`
- `setup_total_ms=150091`
- setup wall-clock: `150105 ms`
- first stateful sign wall-clock: `91 ms`
- verify: `valid=true`

### Reduced `full`

Reduced run with:

- `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1`
- `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1`
- `SHRINCS_LIBOTE_SETUP_THREADS=16`

Setup:

- `stateful_wots_ms=8759`
- `top_stateless_wots_ms=8858`
- `public_assembly_ms=6`
- `setup_total_ms=17627`
- setup wall-clock: `17641 ms`

`sign-stateless`:

- `ctr=483427`
- `fors_grind_iterations=483428`
- `fors_grind_ms=241`
- `fors_auth_build_ms=9989`
- `xmss_ht_ms=669`
- `stateless_sign_total_ms=10901`
- sign wall-clock: `10913 ms`
- verify: `valid=true`

Inspect after the reduced stateless sign:

- `mode=full`
- `stateless_sessions_party0=1`
- `stateless_sessions_party1=1`

## What The Numbers Mean

- The stateless-side share-start/XOR conversion is no longer just a plan; it is
  the active `full` path.
- The reduced `full` timing confirms that the public grind is not the dominant
  cost right now.
- The current stateless hot spot is `fors_auth_build_ms`, not `fors_grind_ms`.
- `stateful_only` remains the fast baseline, while `full` is now the coherent
  stateless-capable PoC mode.

## Remaining Work

The next branch should focus on:

1. broader `full`-mode measurement if practical;
2. a dedicated stateless benchmark runner;
3. `fors_auth_build_ms` optimization if the wider numbers require it;
4. CI only after the timing story is stable enough for the PoC claim.
