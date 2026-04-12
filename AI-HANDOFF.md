# AI Handoff

This file is the shortest current handoff for continuing the stateful-MPC work
from another machine.

For deeper background, also read:

- [stateful-mpc-plan.md](./stateful-mpc-plan.md)
- [TODO.md](./TODO.md)

## What Is Done

The branch now has a full end-to-end **real MPC** setup/sign/verify path for
the current stateful SHRINCS PoC:

- full stateful cache generation through libOTe;
- full top-stateless `PK.sl` generation through libOTe;
- persisted setup artifacts written by the simulator CLI;
- first signature generation from that persisted setup;
- verification with the existing verifier.

This is no longer the older partial/hybrid setup state.

## Current Result

Measured on `shrinks-dev` on 2026-04-11:

- full real setup:
  - `SHRINCS_LIBOTE_SETUP_THREADS=16`
  - about `5209 s` (`1h 26m 49s`)
- first sign on the resulting persisted setup:
  - about `1227 ms`
- verify:
  - `valid=true`

This is the first honest full real-MPC pubkey-generation and signing result on
this branch.

## Important Knobs

Unset means **full real MPC** now.

- `SHRINCS_LIBOTE_STATEFUL_Q_RANGE`
  - default: full stateful range on `SHRINCS_L` (`207`)
  - reduced value means: real MPC only for that stateful prefix, cleartext
    fallback for the rest, with mismatch checks on the exercised prefix
- `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE`
  - default: full top-stateless range (`1 << H_PRIME = 4096`)
  - reduced value means: real MPC only for that top-leaf prefix, cleartext
    fallback for the rest, with mismatch checks on the exercised prefix
- `SHRINCS_LIBOTE_SETUP_THREADS`
  - bounded leaf-level setup parallelism for both setup surfaces
  - default in code: `min(8, hardware_concurrency)`
  - full measured run used `16` on `shrinks-dev`

Reduced-range validation is for quick correctness/fault checks. It is **not**
the honest pubkey-generation benchmark mode.

## Remote Environment

- remote host: `shrinks-dev`
- remote path: `/root/shrincs-cpp`
- note: `/root/shrincs-cpp` is an `rsync` mirror, not a git checkout
- installed libOTe path:
  - `/root/shrincs-cpp/.deps/libote-silent`

Heavy work should still run on `shrinks-dev`.

## Most Relevant Commits

- `cb77bb1` `Add real MPC top stateless setup path`
- `d26d83a` `Randomize libOTe triple generation seeds`
- `d0774db` `Default libOTe setup to full stateful range`
- `acaee8d` `Trim remote libOTe bootstrap targets`

If another AI needs the exact rationale, read those commit bodies.

## Fast Validation Commands

Reference/layout checks:

```bash
./tools/remote-test.sh 'MPCKernelTest.CleartextOfflineBatchMatchesReference:MPCStatefulChainLayoutTest.*:MPCSetupTest.DeriveStatefulSetupMatchesCleartextRestore'
```

Quick reduced-range libOTe smoke:

```bash
SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1 \
SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1 \
./tools/remote-mpc-simulator-libote-smoke.sh
```

Slightly wider reduced-range libOTe smoke:

```bash
SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1 \
SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=8 \
SHRINCS_LIBOTE_SETUP_THREADS=8 \
./tools/remote-mpc-simulator-libote-smoke.sh
```

Reduced-range fault coverage:

```bash
SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1 \
SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1 \
./tools/remote-mpc-simulator-libote-faults.sh
```

## Full Run Notes

The current remote smoke/fault helper scripts are fine for reduced-range runs,
but the full setup run is long enough that manual SSH keepalives are still the
safe operator path until the scripts are hardened.

The full setup was run directly on the remote binary with:

```bash
ssh -o ServerAliveInterval=30 -o ServerAliveCountMax=240 shrinks-dev '
  set -euo pipefail
  cd /root/shrincs-cpp
  export SHRINCS_LIBOTE_SETUP_THREADS=16
  ./.build/mpc_simulator_libote/mpc_simulator_libote setup /tmp/mpc-sim-libote-full-real
'
```

Then:

```bash
ssh shrinks-dev 'cd /root/shrincs-cpp && ./.build/mpc_simulator_libote/mpc_simulator_libote inspect /tmp/mpc-sim-libote-full-real'
ssh shrinks-dev 'cd /root/shrincs-cpp && ./.build/mpc_simulator_libote/mpc_simulator_libote sign /tmp/mpc-sim-libote-full-real sid-full-real 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ssh shrinks-dev 'cd /root/shrincs-cpp && ./.build/mpc_simulator_libote/mpc_simulator_libote verify /tmp/mpc-sim-libote-full-real 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f <signature-hex>'
```

The state directory used for the measured full run was:

- `/tmp/mpc-sim-libote-full-real`

Do not assume it will remain there forever.

## What Is Still Open

The remaining work is no longer setup completeness.

The meaningful open items are:

- harden long-running remote libOTe runners so hour-scale runs do not depend on
  manual SSH keepalive options;
- decide whether performance work should come **before** CI / developer UX;
- if performance comes first, focus on setup cost, not sign cost:
  - current sign cost is already about `1227 ms`,
  - current full setup cost is about `1h 26m 49s`.

## Recommendation For The Next Machine

1. Reconfirm remote access and remote bootstrap health.
2. Run the quick reduced-range smoke/fault commands first.
3. If the goal is only to continue analysis or tooling work, do not rerun the
   full setup immediately.
4. If the goal is benchmarking or proving the result again, use the manual
   keepalive SSH path for the full run.
5. Decide explicitly whether the next branch is:
   - performance before CI,
   - or operational hardening before CI.
