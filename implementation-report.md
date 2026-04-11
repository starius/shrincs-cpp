# Implementation Report

Date: 2026-04-10

This file records the main implementation work delivered so far for the
stateful SHRINCS MPC project, together with the current conclusions.

## Scope Of Work Completed So Far

The work completed so far is for the **stateful SHRINCS path** only, with a
first-proof-of-concept focus on **2-of-2**, **dealerless**, **malicious
security with abort**, and **post-quantum-secure OT/base-OT assumptions**.

The repository now contains a **first real malicious-secure MPC backend for the
online stateful `prf_msg` kernel**. It is exposed through the shared
`SecureKernels` seam as an optional libOTe-backed backend, while the default
repo backend remains cleartext.

## Delivered Items

### 1. Cleartext-backed 2-party MPC simulator

Delivered:

- persistent local 2-party simulator for setup and stateful signing;
- disk-backed setup artifacts and per-party state;
- append-only state logs with `reserve`, `transcript`, `consume`, and `burn`
  transitions;
- transcript binding and key-id binding to reduce state-misuse risk;
- CLI tooling:
  - `mpc_simulator setup`
  - `mpc_simulator inspect`
  - `mpc_simulator sign`
  - `mpc_simulator verify`

Meaning:

- we can already exercise the intended protocol shape end to end;
- signatures produced by the simulator are standard SHRINCS stateful signatures
  verified by the existing verifier.

### 2. Narrow MPC/backend seam

Delivered:

- `SecureKernels` abstraction in `include/mpc/secure_kernels.h`;
- current cleartext simulator backend behind that seam;
- explicit separation between:
  - public digesting/grinding/tree assembly;
  - secret online `prf_msg`;
  - secret/offline chain-cache generation.

Meaning:

- the future real backend can be integrated without redoing the whole signing
  flow again.

### 3. Stateful setup/cache extraction

Delivered:

- refactors to derive stateful setup artifacts explicitly;
- public reconstruction helpers for WOTS public keys, UXMSS roots, and auth
  paths from prepared leaf material;
- precomputed-signature assembly path for stateful signing.

Meaning:

- the "sign from precomputed secret state plus public assembly" architecture is
  already implemented and tested.

### 4. Persistence and replay-oriented tooling

Delivered:

- binary persistence format for simulator state;
- key identifiers derived from `(PK.seed, PK.root)`;
- inspection path for saved setups;
- stronger operational state hygiene than ad hoc in-memory simulation.

Meaning:

- the repo now has a stable base for crash/reload/replay-oriented experiments.

### 5. Remote-heavy workflow on `shrinks-dev`

Delivered:

- remote sync helper;
- remote test helper;
- remote dependency bootstrap scripts;
- normal MPC/unit test workflow kept on the remote machine instead of this
  local box.

Meaning:

- heavy C++ builds and validation are reproducible without loading the local
  machine.

### 6. Pinned dependency sources and bootstrap path

Delivered:

- local pinned source fetch script for:
  - `libOTe`
  - `liboqs`
- remote bootstrap path that installs:
  - minimal `liboqs`
  - `libOTe` plus `cryptoTools`, `coproto`, `macoro`, and `KyberOT`

Meaning:

- the repo now has a concrete, reproducible dependency story for the first real
  backend attempt.

### 7. Standalone PQ/malicious OT smoke test

Delivered:

- `tools/mpc_ot_smoke`
- `tools/remote-ot-smoke.sh`

Validated remotely:

- `libOTe` `MR_KYBER` base OT works in this repo context;
- `KOS` OT extension works in this repo context;
- the no-Boost local-socket path is sufficient for the first integration spike.

Meaning:

- the chosen malicious/PQ OT substrate is no longer just a plan item; it has
  been built, linked, and exercised from this repository.

### 8. Explicit decomposition of stateful `prf_msg`

Delivered:

- `include/mpc/prf_msg_layout.h`
- `src/prf_msg_layout.cpp`

Captured result:

- current stateful `prf_msg` is a fixed **two-block SHA-256** kernel for the
  current 32-byte message path;
- only the first 16 bytes of block 0 are secret;
- block 1 is fully public.

Meaning:

- the first real online secret kernel is narrower than a generic variable-length
  hash evaluation problem.

### 9. First real malicious `secure_prf_msg(...)` backend spike

Delivered:

- optional `tools/mpc_prf_msg_gmw` target;
- malicious `SilentOtTriple` + `MR_KYBER` + fixed SHA-256 GMW evaluation for
  the current stateful `prf_msg`;
- remote helper path via `tools/remote-prf-gmw-smoke.sh`;
- argument forwarding so the same remote target can run:
  - standalone `prf_msg` smoke,
  - full simulator-backed stateful signing.

Meaning:

- the repo no longer has only a cleartext backend plan for online `R`;
- there is now a real malicious/PQ-backed implementation of the online secret
  kernel.

### 10. Real backend moved behind the shared `SecureKernels` seam

Delivered:

- optional core backend factory for the libOTe path;
- `src/libote_prf_msg_gmw.cpp` and
  [include/mpc/libote_prf_msg_gmw.h](/home/user/shrincs-cpp/include/mpc/libote_prf_msg_gmw.h);
- the standalone libOTe tool now uses the same backend seam as the simulator
  instead of carrying its own private backend class.

Meaning:

- the real backend is no longer isolated in a one-off tool;
- any future libOTe-enabled simulator/setup/signing binary can reuse the same
  `SecureKernels` interface already used by the cleartext path.

### 11. LibOTe-backed simulator CLI target

Delivered:

- `tools/mpc_simulator_libote`;
- `tools/remote-mpc-simulator-libote.sh`;
- the same user-facing commands as the cleartext simulator for:
  - `setup`,
  - `inspect`,
  - `sign`,
  - `verify`.

Meaning:

- the real backend now has an actual operator-facing CLI, not just backend
  smoke scaffolding;
- the default simulator stays dependency-light while the libOTe path remains
  available as an opt-in build.

### 12. Remote end-to-end stateful-sign smoke with the real online backend

Delivered:

- the optional libOTe tool can instantiate a `SecureKernels`-compatible
  backend locally and feed it into the existing simulator flow;
- remote stateful-sign smoke now succeeds end to end with the real online
  `prf_msg` backend.

Meaning:

- the current simulator layering was sufficient to exercise a standard
  SHRINCS stateful signature with a real malicious online kernel;
- the remaining work is packaging, hardening, and extending real MPC beyond the
  online `R` computation.

## Validation Completed

### Remote MPC test slices passed

Validated on `shrinks-dev`:

- simulator/state/protocol/kernel tests;
- persistence round-trip tests;
- cache/signature reconstruction tests;
- expanded slice including the new `prf_msg` layout helper.

### Remote OT smoke test passed

Validated on `shrinks-dev`:

- `base_ot=ok`
- `kos_ot=ok`

### Remote real-backend `prf_msg` smoke passed

Validated on `shrinks-dev`:

- `triple_security=malicious`
- `base_ot=MR_KYBER`
- `backend=SilentOtTriple_GMW`
- `prf_msg=ok`
- about `371-401 ms` total latency in the current single-machine remote setup

### Remote end-to-end stateful-sign smoke passed

Validated on `shrinks-dev`:

- one standard stateful signature was produced through the existing simulator
  flow with the real online backend;
- the output included:
  - `q=1`
  - transcript hash
  - standard serialized signature bytes.

### Remote late-fault wrong-share smoke passed

Validated on `shrinks-dev`:

- corrupting a selected chain-cache share after setup causes:
  - signature abort,
  - both sessions marked `burned`,
  - `q` advanced to `2`,
  - transcript hash retained in both state logs because the fault is detected
    after transcript binding.

### Remote libOTe simulator CLI smoke passed

Validated on `shrinks-dev`:

- one remote smoke now runs:
  - `setup`,
  - `inspect`,
  - `sign`,
  - `verify`
  through `mpc_simulator_libote`;
- the final verify result is `valid=true`.

This smoke also still passed after the setup refactor that moved setup onto the
new offline batch-kernel seam.

### Remote libOTe fault runner passed

Validated on `shrinks-dev`:

- duplicate-`sid` replay through `mpc_simulator_libote` fails with
  `Session id already exists` and does not consume an extra `q`;
- one-party state-log rollback fails with `Party state logs disagree on session
  history` before a new reservation is made;
- transcript-history tampering with unchanged `next_q` also fails with
  `Party state logs disagree on session history`;
- late wrong-share corruption through `mpc_simulator_libote wrong-share-burn`
  burns both sessions and retains the bound transcript hash.

### Remote libOTe benchmark runner completed

Validated on `shrinks-dev`:

- dedicated runtime-only smoke measurements now exist for:
  - standalone real `prf_msg`,
  - libOTe-backed simulator `setup`,
  - libOTe-backed simulator one-signature `sign`;
- the first two-iteration run produced:
  - `prf_msg`: `365 ms`, `337 ms`, average `351 ms`;
  - `setup`: `192 ms`, `195 ms`, average `193 ms`;
  - `sign`: `1317 ms`, `5699 ms`, average `3508 ms`.

## Main Conclusions

### 1. The project is past "notes only"

The repo now contains real protocol/state/tooling code, not just planning
documents.

### 2. The repo now has a real online MPC kernel behind the same seam as the simulator

There is now a real malicious-secure online backend for `secure_prf_msg(...)`,
validated remotely and exercised through:

- happy-path end-to-end stateful signing;
- replay/rollback/transcript-history/wrong-share fault handling in the
  operator-facing libOTe CLI.

What is still missing is:

- extending real MPC beyond online `R` to the offline chain/cache path behind
  `secure_wots_chain_batch(...)`.

### 3. `libOTe` `MR_KYBER + KOS` is the correct first backend spike

Current conclusion:

- it is the narrowest upstream-supported path meeting the present security
  requirements;
- it avoids unnecessary early `liboqs` fork work;
- it builds and runs cleanly enough to justify using it for the first real
  `secure_prf_msg(...)` attempt.

### 4. The first real backend target was correctly chosen as `secure_prf_msg(...)`

Reason:

- it is the only online secret kernel needed for stateful signing;
- it is much smaller than the offline chain-generation problem;
- it had a concrete fixed-layout decomposition in code;
- and it has now been validated with a real malicious/PQ backend.

### 5. The current `prf_msg` shape does favor a small custom protocol

Because the stateful path reduces to a fixed two-block SHA-256 layout, the next
backend step should be chosen with that exact structure in mind.

The current implemented answer is:

- a binary-GMW / Beaver-triple style evaluation built from
  `SilentOtTriple`.

What remains open is whether that should stay the long-term path after
benchmarking and hardening, or whether it should later be replaced by a
different fixed-circuit backend.

### 6. Performance instrumentation now exists, but the sign numbers are not yet stable

The repo now has a repeatable remote benchmark runner for the real backend
path, which is enough to start performance tracking.

The first result is useful but not final:

- `prf_msg` and `setup` looked stable on `shrinks-dev`;
- one-signature `sign` varied too much across two consecutive runs to treat as
  a reliable claim.

So performance work has moved from "no tooling" to "initial measurements with
methodology still needing cleanup."

### 7. The offline gap is now isolated behind one setup seam

The important structural change in the latest branch is:

- setup is no longer modeled as "derive full clear artifacts, then split cache";
- setup is now modeled as:
  - secure WOTS batch generation,
  - public assembly from opened endpoints.

That does not solve offline MPC by itself, but it means the remaining problem
is finally in the right place: one batch-oriented backend seam instead of being
intertwined with public tree assembly.

## What Is Still Missing

Not delivered yet:

- a real secure offline chain-generation backend behind
  `secure_wots_chain_batch(...)`;
- networked benchmark numbers for the real MPC kernels beyond the current
  single-machine remote timings;
- malformed / partial-log tampering coverage beyond the current
  replay/rollback/transcript-history/wrong-share checks;
- CI coverage for the remote-heavy workflow.

## Current Recommended Next Step

The next implementation step should be:

1. stabilize the new benchmark runner with larger samples, warm/cold separation,
   and network-volume reporting;
2. start the first real offline backend work behind
   `secure_wots_chain_batch(...)`, likely on the stateful-only portion first;
3. fill the remaining malformed / partial-log tampering gaps;
4. decide whether the next real-MPC branch should extend into offline
   chain-cache generation or pause for hardening/performance work first.

## Key Recent Commits

- `63ad137` `Route setup through offline batch kernel`
- `7571415` `Split setup assembly from WOTS derivation`
- `5511676` `Record offline setup closure plan`
- `d03c1a4` `Add remote libOTe benchmark runner`
- `db42a0e` `Harden libOTe simulator fault coverage`
- `2c87ad0` `Refresh MPC status after libOTe simulator CLI`
- `d290dc1` `Add libOTe-backed simulator CLI target`
- `08cdf88` `Log libOTe simulator CLI decisions`
- `a1ce9bf` `Move libOTe prf backend behind secure_kernels`
- `6a2a43b` `Log secure_kernels backend integration decisions`
- `649af65` `Add libOTe prf_msg backend spike tooling`
- `e5a88e2` `Log libOTe backend spike decisions`
- `ef02831` `Refresh MPC plan after real prf backend spike`
- `daabd21` `Add remote libOTe OT smoke test tooling`
- `8f47f1b` `Record OT smoke-test backend decisions`
- `4d09084` `Factor stateful prf_msg block layout`
- `f0a6097` `Log stateful prf_msg kernel decomposition`

## Bottom Line

The current repository state is:

- standard stateful signing flow refactored for MPC;
- cleartext-backed 2-party simulator implemented;
- persistent protocol/state layer implemented;
- remote dependency/bootstrap path implemented;
- malicious/PQ OT substrate validated;
- first real online secret kernel implemented and remotely validated;
- end-to-end stateful-sign smoke completed with that real online backend;
- setup refactored onto an offline batch-kernel seam plus public endpoint-based
  assembly;
- operator-facing replay/rollback/transcript-history/wrong-share fault coverage
  added for the libOTe CLI;
- first remote benchmark runner added for the real backend path.

The main blocker now is no longer the online kernel. The blocker is moving that
backend into the new offline setup seam, while also making the new performance
measurements and remaining tamper cases trustworthy enough to guide that next
step.
