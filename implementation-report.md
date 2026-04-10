# Implementation Report

Date: 2026-04-10

This file records the main implementation work delivered so far for the
stateful SHRINCS MPC project, together with the current conclusions.

## Scope Of Work Completed So Far

The work completed so far is for the **stateful SHRINCS path** only, with a
first-proof-of-concept focus on **2-of-2**, **dealerless**, **malicious
security with abort**, and **post-quantum-secure OT/base-OT assumptions**.

The repository does **not** yet contain a real malicious-secure MPC signing
backend. What exists today is the engineering foundation needed to reach that
point.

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

## Main Conclusions

### 1. The project is past "notes only"

The repo now contains real protocol/state/tooling code, not just planning
documents.

### 2. The project is still not real MPC yet

There is still **no** malicious-secure online signing backend in the repo.
The current secure path is:

- cleartext-backed simulator,
- plus validated OT substrate,
- plus extracted kernel layout.

That is serious progress, but it is still preparatory infrastructure rather than
the final backend.

### 3. `libOTe` `MR_KYBER + KOS` is the correct first backend spike

Current conclusion:

- it is the narrowest upstream-supported path meeting the present security
  requirements;
- it avoids unnecessary early `liboqs` fork work;
- it builds and runs cleanly enough to justify using it for the first real
  `secure_prf_msg(...)` attempt.

### 4. The first real backend target should be `secure_prf_msg(...)`

Reason:

- it is the only online secret kernel needed for stateful signing;
- it is much smaller than the offline chain-generation problem;
- it now has a concrete fixed-layout decomposition in code.

### 5. The current `prf_msg` shape may favor a smaller custom protocol

Because the stateful path reduces to a fixed two-block SHA-256 layout, the next
backend step should be chosen with that exact structure in mind.

The real design choice now is between:

- a small fixed garbled-circuit style evaluation;
- a binary-GMW / triple-based path;
- or another small custom 2PC construction.

## What Is Still Missing

Not delivered yet:

- a real malicious-secure `secure_prf_msg(...)` backend;
- a real secure offline chain-generation backend;
- networked benchmark numbers for the real MPC kernels;
- broader malicious-fault coverage beyond the current simulator/log/commitment
  checks;
- CI coverage for the remote-heavy workflow.

## Current Recommended Next Step

The next implementation step should be:

1. design and prototype the first real `secure_prf_msg(...)` backend behind
   `SecureKernels`;
2. use the fixed two-block `prf_msg` helper as the concrete kernel boundary;
3. decide whether to base that implementation on:
   - fixed SHA-256 circuit evaluation, or
   - `libOTe` triple/GMW-style evaluation.

## Key Recent Commits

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
- first real online secret kernel narrowed to a concrete fixed SHA-256 layout.

The main blocker now is no longer uncertainty about architecture or
dependencies. The blocker is implementing the first real malicious-secure
`secure_prf_msg(...)` backend.
