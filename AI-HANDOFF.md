# AI Handoff

Read these first:

- [AGENTS.md](./AGENTS.md)
- [MPC-RUNNING.md](./MPC-RUNNING.md)
- [full-mode-followup-plan.md](./full-mode-followup-plan.md)
- [full-stateless-mpc-plan.md](./full-stateless-mpc-plan.md)
- [stateful-mpc-plan.md](./stateful-mpc-plan.md)
- [TODO.md](./TODO.md)

## Current Status

As of 2026-04-13, the `full`-mode stateless MPC plan is complete.

This branch now has two persisted simulator modes:

- `stateful_only`
- `full`

Both are saved in `mode.txt`, shown by `inspect`, and enforced at sign time.

The important protocol milestone is now complete:

- `full` setup builds both the stateful cache and the top-stateless public
  layer through the active libOTe setup kernels;
- `sign-stateless` now uses backend-owned secret-side kernels for all
  secret-dependent stateless work;
- the public-coin `public_prf` grind remains outside MPC by design;
- top-stateless setup and stateless signing both follow the chosen
  verifier-compatible share-start/share-seed model;
- the active `full` path no longer depends on
  `combined.stateless_sk_seed` as the semantic source of truth.

One discarded design is important context:

- a setup-time public FORS auth cache was the wrong direction;
- with `A=22`, a full FORS public cache is impractical;
- the working design is to derive FORS and lower-XMSS auth material directly
  as signature-shaped public outputs from the two stateless share seeds.

## Most Relevant Recent Commits

- `ead23a2` `Add persisted full-mode setup switch`
- `2be015d` `Add full-mode stateless signing path`
- `bda435b` `Refocus WOTS start XOR plan on full mode`
- `e229fdd` `Move full mode to share-start stateless path`
- `da73086` `Route stateless signing through secure kernels`
- `a349252` `Make full stateless sign fully backend-owned`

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
- `sign-stateless` works through backend-owned stateless kernels;
- stateless signing keeps the public-coin `public_prf` grind design.

## Relevant Code Paths

- [include/mpc/secure_kernels.h](./include/mpc/secure_kernels.h)
- [src/secure_kernels.cpp](./src/secure_kernels.cpp)
- [src/libote_prf_msg_gmw.cpp](./src/libote_prf_msg_gmw.cpp)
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

Additional libOTe validation now confirmed:

- `stateful_only` libOTe smoke passed;
- reduced `full` libOTe `setup` passed;
- reduced `full` libOTe `sign-stateless` passed;
- reduced `full` `verify` returned `valid=true`;
- unreduced `full` `setup` completed with no range shortcuts;
- unreduced `full` `sign-stateless` passed;
- unreduced `full` `verify` returned `valid=true`.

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

- `stateful_wots_ms=8815`
- `top_stateless_wots_ms=8954`
- `public_assembly_ms=6`
- `setup_total_ms=17778`

`sign-stateless`:

- `ctr=3671725`
- `fors_grind_iterations=3671726`
- `fors_grind_ms=1823`
- `fors_auth_build_ms=0`
- `xmss_ht_ms=17943`
- `stateless_sign_total_ms=19767`
- verify: `valid=true`

### Unreduced `full`

Full-range run with `SHRINCS_LIBOTE_SETUP_THREADS=16` and no range shortcuts:

Setup:

- `stateful_wots_ms=147247`
- `top_stateless_wots_ms=2851537`
- `public_assembly_ms=10`
- `setup_total_ms=2998797`
- setup wall-clock: about `49m 59s`

`sign-stateless`:

- `ctr=5984824`
- `fors_grind_iterations=5984825`
- `fors_grind_ms=2940`
- `fors_auth_build_ms=0`
- `xmss_ht_ms=20233`
- `stateless_sign_total_ms=23174`
- verify: `valid=true`

## What The Numbers Mean

- the `full` stateless sign number is now meaningful under the chosen
  public-grind design;
- the public grind is not the dominant stateless signing cost;
- `fors_auth_build_ms` is no longer a hot spot after moving to
  signature-shaped share-derived auth material;
- the current stateless sign hot spot is `xmss_ht_ms`;
- the current `full` setup hot spot is still the top-stateless offline stage
  (`top_stateless_wots_ms`).

## Remaining Work

The next branch should focus on:

1. a dedicated stateless benchmark runner;
2. repeatable reduced and unreduced timing passes;
3. deciding whether to optimize `top_stateless_wots_ms` / `xmss_ht_ms`
   before CI;
4. CI only after the timing story is stable enough for the PoC claim.
