# Stateful MPC Plan

This document is a concrete implementation plan for a first MPC proof-of-concept
for the **stateful SHRINCS path** only.

It is intentionally narrower than the broader research note:

- standard SHRINCS **stateful** signatures only;
- **2-of-2** only for the first PoC;
- **no trusted party**, **no trusted setup**, **no dealer**;
- malicious security with abort is acceptable;
- if OT is used, the OT path must be **post-quantum secure**;
- use the current C++ codebase as the cleartext/reference implementation and
  build the MPC system around it.

The final output of the PoC should be:

- one standard SHRINCS public key;
- one standard SHRINCS stateful signature;
- verified by the existing verifier code.

## Current Status

Status legend used below:

- `DONE`: implemented and validated in the current codebase;
- `PARTIAL`: implemented in a cleartext simulator or only partly completed;
- `OPEN`: not implemented yet.

Important clarification:

- there is now a **first real malicious-secure PQ backend for the online
  stateful `prf_msg` kernel**, but it currently lives in an optional
  `libOTe`-backed build path and is exposed through the shared
  `SecureKernels` seam, while the default repo backend remains cleartext;
- what exists today is:
  - the refactored public/secret boundary,
  - a disk-backed local 2-party simulator,
  - persistent setup/signing state,
  - commitment and transcript checks,
  - a narrow `secure_kernels` interface now exercised by both the cleartext
    backend and an optional real libOTe backend,
  - pinned local dependency sources plus remote bootstrap scripts for `liboqs`
    and `libOTe`,
  - a standalone remote OT smoke test proving that the current
    `libOTe` `MR_KYBER + KOS` stack builds, links, and runs from this repo,
  - an explicit fixed-layout helper for the current stateful `prf_msg`
    kernel,
  - a standalone malicious `SilentOtTriple` + `MR_KYBER` GMW implementation of
    the current stateful `prf_msg`,
  - a reusable libOTe two-block SHA-256 GMW batch primitive under that backend,
  - a real libOTe stateful-leaf cache generator for one configurable stateful
    `q`,
  - an optional `SecureKernels` implementation backed by that real online
    kernel,
  - a hybrid optional setup path that now replaces a configurable initial
    stateful `q` range with real GMW-generated shares before the first
    signature,
  - seam-level simulator fault tests for early `secure_prf_msg(...)` failure,
  - a separate libOTe-enabled simulator CLI target using that same backend
    seam,
  - a one-shot remote smoke for the libOTe simulator CLI happy path,
  - and a remote end-to-end stateful-sign smoke using that real online backend.

So the project is past "just notes", but it is still **partial MPC**:

- real online MPC exists for `prf_msg`;
- setup and chain-cache generation are still mostly cleartext-backed, but the
  optional libOTe path now has a configurable real offline stateful range with
  the default still at `q=1`, routine widened validation completed at
  `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2`, and exploratory smoke/benchmark
  validation completed at `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=4`;
- the default repo simulator path is still cleartext-backed.

## Progress Summary

As of 2026-04-11, the implementation status is:

- `DONE`: Phase 1 refactors;
- `DONE`: Phase 2 local 2-party simulator;
- `PARTIAL`: Phase 0 target freeze;
- `PARTIAL`: Phase 3 online-kernel preparation;
- `PARTIAL`: Phase 4 offline chain-cache preparation;
- `PARTIAL`: Phase 5 dealerless setup flow in cleartext-backed form;
- `PARTIAL`: Phase 6 end-to-end stateful signing in simulator form;
- `DONE`: Phase 7 malicious-fault hardening;
- `PARTIAL`: Phase 8 performance work;
- `PARTIAL`: Phase 9 developer tooling / nix support.

The most important delivered items since the earlier plan draft are:

- validated remote `libOTe` `MR_KYBER + KOS` OT smoke testing;
- pinned local dependency source management and remote bootstrap scripts;
- explicit decomposition of the current stateful `prf_msg` call into a fixed
  two-block SHA-256 kernel;
- a reusable libOTe batch helper for fixed two-block SHA-256 evaluation with
  explicit public-word masks;
- an explicit fixed-layout helper for stateful chain-start and chain-step
  hashing;
- a libOTe stateful-leaf batch implementation now wired through a configurable
  initial stateful `q` range;
- hybrid injection of that real offline range under
  `secure_wots_chain_batch(...)` in the optional libOTe backend, with the
  default still at `q=1`, routine widened validation completed at `q<=2`, and
  exploratory smoke/benchmark validation completed at `q<=4`;
- a standalone malicious `secure_prf_msg(...)` backend based on
  `DefaultBaseOT` + `SilentOtTriple` + a fixed SHA-256 GMW evaluation;
- that backend now exposed through the shared `SecureKernels` seam via an
  optional factory;
- a separate `mpc_simulator_libote` target plus remote smoke for
  `setup -> inspect -> sign -> verify`;
- a remote end-to-end stateful-sign smoke using that real online backend.

## Validation Snapshot

Recent validation completed on `shrinks-dev`:

- remote OT smoke passed for `MR_KYBER` base OT and `KOS` extension;
- remote libOTe `prf_msg` smoke passed with malicious `SilentOtTriple` GMW;
- remote libOTe simulator CLI smoke passed for:
  - `setup`,
  - `inspect`,
  - `sign`,
  - `verify`;
- remote libOTe fault runner passed for:
  - duplicate-`sid` replay rejection,
  - rollback mismatch,
  - transcript-history mismatch,
  - late wrong-share burn;
- remote test slices covering kernel/setup/simulator/persistence are passing
  after the setup seam refactor.

Validation rerun on 2026-04-11 is now green:

- `ssh -o ConnectTimeout=5 shrinks-dev "echo ok"` succeeded;
- `./tools/remote-test.sh 'MPCPrfMsgLayoutTest.*:MPCStatefulChainLayoutTest.*:MPCSetupTest.*:MPCKernelTest.*'`
  passed after fixing the chain-layout test coverage bug;
- `./tools/remote-stateful-leaf-gmw-smoke.sh` passed with:
  - `leaf_batch=ok`,
  - `q=1`,
  - `total_ms=14940`;
- `./tools/remote-mpc-simulator-libote-smoke.sh` passed for the hybrid `q=1`
  path with real offline stateful-leaf generation plus real online `prf_msg`;
- `./tools/remote-mpc-simulator-libote-faults.sh` passed unchanged for:
  - duplicate-`sid`,
  - rollback mismatch,
  - transcript-history mismatch,
  - wrong-share burn;
- `./tools/remote-test.sh` now passes across the full default suite:
  - `35` tests from `13` suites,
  - about `335267 ms` total on `shrinks-dev`.

Current timing snapshot from the green branch on 2026-04-11:

- default hybrid range (`q<=1`):
  - `./tools/remote-mpc-libote-bench.sh 2` produced:
    - `prf_msg`: cold `280 ms`, warm avg `293 ms`, total network about
      `9.85 MB`;
    - per-`q` stateful leaf batch: cold `14993 ms`, warm avg `15554 ms`,
      total network about `57.60 MB`;
    - simulator `setup`: cold `15224 ms`, warm avg `15407 ms`;
    - simulator `sign`: cold `2710 ms`, warm avg `3512 ms`;
- widened range (`q<=2`):
  - `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2 ./tools/remote-mpc-libote-bench.sh 2`
    produced:
    - `prf_msg`: cold `281 ms`, warm avg `273 ms`, total network about
      `9.85 MB`;
    - per-`q` stateful leaf batch: cold `14916 ms`, warm avg `15013 ms`,
      total network about `57.60 MB`;
    - simulator `setup`: cold `30962 ms`, warm avg `31610 ms`, with derived
      offline leaf traffic about `115.20 MB`;
    - simulator `sign`: cold `6459 ms`, warm avg `993 ms`;
- exploratory wider range (`q<=4`):
  - `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=4 ./tools/remote-mpc-simulator-libote-smoke.sh`
    still passed;
  - `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=4 ./tools/remote-mpc-libote-bench.sh 1`
    produced:
    - `prf_msg`: cold `281 ms`, warm `284 ms`, total network about `9.85 MB`;
    - per-`q` stateful leaf batch: cold `15613 ms`, warm `15703 ms`, total
      network about `57.60 MB`;
    - simulator `setup`: cold `60990 ms`, warm `60760 ms`, with derived
      offline leaf traffic about `230.40 MB`;
    - simulator `sign`: cold `2988 ms`, warm `451 ms`;
- `q<=4` is therefore valid on the current branch, but it sits essentially on
  the one-minute setup boundary on `shrinks-dev`.
- full stateful range (`q<=207`, now the default optional libOTe path on
  `SHRINCS_L`):
  - a fresh-state remote setup completed in about `3111 s` (`51m 51s`) on
    `shrinks-dev`;
  - the resulting persisted setup passed direct `inspect`, `sign`, and
    `verify`;
  - this proves the full stateful cache can now be generated through the real
    libOTe backend, but it also shows why the remaining `PK.sl` work must use
    the remote box carefully.
- full real setup (`q<=207`, top stateless range `<=4096`,
  `SHRINCS_LIBOTE_SETUP_THREADS=16`):
  - a fresh-state remote setup completed in about `5209 s` (`1h 26m 49s`) on
    `shrinks-dev`;
  - the resulting setup passed direct `inspect`, first `sign`, and `verify`;
  - the measured first-sign runtime on that persisted setup was about
    `1227 ms`;
  - this is the first honest end-to-end pubkey-generation / signature timing
    snapshot for the full real-MPC PoC on the current branch.

Widened-range validation on 2026-04-11:

- with `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2`,
  `./tools/remote-mpc-simulator-libote-smoke.sh` still passed;
- with `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2`,
  `./tools/remote-mpc-simulator-libote-faults.sh` still passed unchanged;
- with `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=4`,
  `./tools/remote-mpc-simulator-libote-smoke.sh` also passed;
- the current takeaway is:
  - `q<=2` remains the comfortable widened validation band;
  - `q<=4` is now a validated stress point, but not yet a comfortable routine
    target because setup is effectively at the one-minute boundary.

Remote bootstrap trim on 2026-04-11:

- `./tools/remote-bootstrap-libote-silent.sh` now completes on `shrinks-dev`
  without building upstream `coproto/tests`, `coproto/frontend`,
  `tests_cryptoTools`, `frontend_cryptoTools`, or `libOTe_Tests`;
- `./tools/remote-mpc-simulator-libote-smoke.sh` still passed against that
  trimmed install;
- `./tools/remote-stateful-leaf-gmw-smoke.sh` still passed against that
  trimmed install;
- the remaining dependency follow-up is no longer the build surface itself, but
  whether to upstream / vendor that patch set and whether to trim the remaining
  `include/**/CMakeFiles` install noise.

## AI Handoff

This file is the handoff source of truth for the stateful-MPC branch.

Another AI continuing from here should assume:

- the repo head already contains the new offline-leaf branch work;
- heavy C++ builds and tests must run on `shrinks-dev`, not on the local host;
- the latest branch state is committed and the local worktree was clean at the
  time this handoff was written;
- `shrinks-dev` is reachable again as of 2026-04-11;
- the remote path `/root/shrincs-cpp` is an `rsync` mirror, not a git checkout,
  because `tools/remote-sync.sh` excludes `.git`;
- the optional libOTe backend now generates the full stateful `q=1..HSF+1`
  range by default;
- the top stateless `PK.sl` path also now has a real MPC seam and a full remote
  setup run on `shrinks-dev`;
- the first full real setup run completed in about `5209 s` with
  `SHRINCS_LIBOTE_SETUP_THREADS=16`, and the resulting setup passed direct
  `inspect`, `sign`, and `verify`;
- the older `q<=2`, `q<=4`, and stateful-only full-range runs are still useful
  historical widening data, but they are no longer the honest description of
  the current full setup path;
- the remote `libOTe` silent bootstrap is now trimmed to library-only targets,
  although it still relies on runtime patching of upstream CMake files;
- the remaining work is no longer setup completeness:
  - keep the long remote setup path durable for hour-scale runs,
  - decide whether performance work should come before CI / developer UX,
  - and decide how much of the current reduced-range validation surface should
    stay operator-facing.

Latest commits relevant to the current handoff:

- `bbf202c` `Stabilize remote libOTe benchmark reporting`
- `ae3ef22` `Close malformed log hardening gaps`
- `5a621f7` `Harden malformed state log faults`
- `127c8ba` `Widen hybrid offline q range`
- `7d46a69` `Record green remote MPC baseline`

Primary files for the current branch:

- [include/mpc/libote_sha256_gmw.h](/home/user/shrincs-cpp/include/mpc/libote_sha256_gmw.h)
- [include/mpc/libote_stateful_leaf_gmw.h](/home/user/shrincs-cpp/include/mpc/libote_stateful_leaf_gmw.h)
- [include/mpc/stateful_chain_layout.h](/home/user/shrincs-cpp/include/mpc/stateful_chain_layout.h)
- [src/libote_prf_msg_gmw.cpp](/home/user/shrincs-cpp/src/libote_prf_msg_gmw.cpp)
- [src/libote_stateful_leaf_gmw.cpp](/home/user/shrincs-cpp/src/libote_stateful_leaf_gmw.cpp)
- [src/stateful_chain_layout.cpp](/home/user/shrincs-cpp/src/stateful_chain_layout.cpp)
- [tests/tests.cpp](/home/user/shrincs-cpp/tests/tests.cpp)
- [tools/mpc_stateful_leaf_gmw/main.cpp](/home/user/shrincs-cpp/tools/mpc_stateful_leaf_gmw/main.cpp)
- [tools/remote-stateful-leaf-gmw-smoke.sh](/home/user/shrincs-cpp/tools/remote-stateful-leaf-gmw-smoke.sh)

What the new branch does:

- extracts a reusable libOTe two-block SHA-256 GMW batch primitive with
  explicit public-word masks;
- adds fixed-layout helpers for the stateful chain-start and chain-step hashes;
- implements real libOTe leaf generators for both stateful and top-stateless
  WOTS leaves;
- injects that real leaf backend into the optional libOTe
  `secure_wots_chain_batch(...)` path for the full stateful range by default,
  while still keeping `SHRINCS_LIBOTE_STATEFUL_Q_RANGE` as a reduced-range
  debugging knob;
- adds a dedicated `secure_top_xmss_leaf_batch(...)` seam for the top stateless
  `PK.sl` layer, with `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE` as a reduced-range
  debugging knob and `SHRINCS_LIBOTE_SETUP_THREADS` as the bounded setup
  parallelism knob.

Immediate continuation protocol:

1. Reconfirm the current green baseline if needed:
   - `./tools/remote-test.sh 'MPCPrfMsgLayoutTest.*:MPCStatefulChainLayoutTest.*:MPCSetupTest.*:MPCKernelTest.*'`
   - `./tools/remote-stateful-leaf-gmw-smoke.sh`
   - `./tools/remote-mpc-simulator-libote-smoke.sh`
   - `./tools/remote-mpc-simulator-libote-faults.sh`
2. Keep the full-range stateful baseline honest:
   - treat the old `q<=2` and `q<=4` numbers as historical widening data only,
   - and treat the new `3111 s` full-range setup run as the current real
     stateful baseline on `shrinks-dev`.
3. Treat the current full setup result correctly:
   - the branch now has one full real setup run at about `5209 s` with
     `SHRINCS_LIBOTE_SETUP_THREADS=16`,
   - and one first-sign timing at about `1227 ms`.
4. Keep the current fault runner green while longer setup work continues:
   - duplicate-`sid`,
   - rollback mismatch,
   - transcript-history mismatch,
   - wrong-share burn.

Acceptance criteria for the next branch:

- the new full-range stateful baseline stays green;
- the new full real setup path stays green;
- the remote validation path remains usable even when setup runs for tens of
  minutes.

## Current Conclusions

The main current conclusions are:

1. the online MPC blocker is no longer the main problem:
   - `secure_prf_msg(...)` already has a real malicious/PQ backend;
2. the remaining architectural blocker is now isolated behind
   `secure_wots_chain_batch(...)`;
3. setup is finally shaped correctly:
   - secure WOTS batch generation,
   - public assembly from opened endpoints;
4. the first real offline branch should stay hybrid for now:
   - prove one real stateful leaf under the main seam,
   - then widen the `q` range only after measuring it;
5. performance instrumentation exists, but the sign timings are still too noisy
   to treat as stable claims.

## Recent Commits

- `65938c5` `Fix libOTe leaf batch wiring`
- `5824756` `Fix chain layout test coverage`
- `72cbe95` `Add libOTe stateful leaf batch spike`
- `3b49273` `Log hybrid q1 offline backend decision`
- `b69c954` `Refresh plan after q1 offline backend work`
- `63ad137` `Route setup through offline batch kernel`
- `7571415` `Split setup assembly from WOTS derivation`
- `5511676` `Record offline setup closure plan`
- `2a3058a` `Refresh MPC status after history checks`
- `9113317` `Check session history before signing`
- `db42a0e` `Harden libOTe simulator fault coverage`
- `d03c1a4` `Add remote libOTe benchmark runner`

## Immediate Next Steps

The next concrete implementation steps are:

1. stabilize the new remote benchmark runs now that the branch is green:
   - collect larger repeated samples,
   - separate warm/cold measurements,
   - and capture network volume where practical;
2. widen the real offline backend beyond the currently validated `q<=2` range
   only if the per-leaf timings are
   acceptable:
   - next small step: a configurable `q` range,
   - not the full setup immediately;
3. fill the remaining malformed / partial-log tampering gaps around the
   real backend path;
4. decide whether the next real-MPC branch should stop after hardening the
   hybrid path or continue into wider offline chain-cache generation.

## Concrete Next Branch

The immediate coding branch should be:

1. keep the now-green hybrid `q=1` branch as the baseline;
2. widen the real offline backend beyond the currently validated `q<=2` range;
3. keep public endpoint opening preserved;
4. keep the top stateless `PK.sl` path cleartext-backed temporarily;
5. benchmark whether one full `SHRINCS_L` stateful setup remains practical as
   that widened range starts doing real work.

Why this is the right next branch:

- the architectural seam work is already in place;
- the hybrid `q=1` milestone is now validated end to end;
- the same path is also validated with a widened offline range at
  `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2`;
- the remaining risk has shifted from basic correctness to:
  - performance stability,
  - range widening,
  - and remaining tamper hardening;
- the smallest meaningful next increment is a wider stateful `q` range, not a
  new architectural refactor.

In other words, the next implementation target is **not** "full offline MPC in
one shot". It is:

- keep the hybrid `q=1` path green as the control case;
- then widen real offline MPC for the stateful WOTS batch only,
- with the top stateless layer still derived outside that backend.

That narrowing is now reflected in the code shape:

- `secure_wots_chain_batch(...)` feeds the stateful batch and its public
  endpoint material;
- the top stateless leaves are derived outside that seam in cleartext for now.

## Plan To Close The Offline Setup Gap

The main remaining gap is that setup still computes the full clear
`stateful_chain_cache` first and only then splits it into party shares.

That is the wrong shape for the real MPC end state.

The closing plan should be:

1. split setup into two phases:
   - secure WOTS/PRF chain generation,
   - public assembly from opened WOTS endpoints;
2. extend the `SecureKernels` seam with one offline batch kernel, roughly
   `secure_wots_chain_batch(...)`, that:
   - consumes the two parties' secret shares,
   - produces XOR shares of the stateful chain cache,
   - and opens only the WOTS chain endpoints plus any temporary public
     commitment material needed by the current simulator path;
3. keep Merkle/XMSS/UXMSS tree work public:
   - build stateful leaves from the opened stateful WOTS endpoints,
   - derive `sf`,
   - build the stateful auth cache,
   - build the top stateless leaves from opened top-layer WOTS endpoints,
   - derive `sl`,
   - derive final `PK.root`;
4. keep the current public commitment check as an intermediate step, but treat
   it as provisional:
   - today the simulator checks public SHA3-256 commitments to the combined
     released chain values,
   - later this should likely become a more MPC-native share authentication
     mechanism rather than "open digest of every secret chain value";
5. batch and parallelize aggressively:
   - q ranges,
   - WOTS chain ranges,
   - triple pre-generation,
   - remote-only heavy execution on `shrinks-dev`.

Important consequence:

- closing the setup gap does **not** require MPC for the Merkle/tree logic;
- it requires MPC only for the secret WOTS/PRF chain generation.

That is why the next implementation branch should focus on:

- introducing the offline batch-kernel seam,
- refactoring setup into "secure generation" plus "public assembly",
- and only then deciding how much of that batch kernel to implement with a real
  malicious/PQ backend in this repo.

## Scope And Non-Goals

### In scope

- dealerless shared generation of `SK.seed`, `SK.prf`, and `PK.seed`;
- dealerless derivation of `PK.sf`, `PK.sl`, and `PK.root`;
- offline precomputation for future stateful signatures;
- online 2-party stateful signing;
- crash-safe shared management of the state counter `q`;
- malicious security with abort;
- PQ-secure OT or OT-free design.

### Out of scope for v0

- stateless signing;
- `t-of-n` with `t < n`;
- key aggregation across independent public keys;
- hardware-wallet integration;
- production deployment hardening;
- changing the SHRINCS scheme or signature format.

## Main Recommendation

For the first PoC, do **not** try to move the whole signature algorithm into a
general MPC framework or DSL.

Instead:

1. keep all public work in the current C++ code;
2. refactor the current code so that the secret-dependent parts are explicit;
3. implement only those secret-dependent parts in a small **2-party malicious
   boolean-MPC backend**;
4. keep the online secret work as small as possible;
5. precompute everything else offline.

Concretely, the MPC boundary should be:

- dealerless generation of the shared secrets `SK.seed` and `SK.prf`;
- offline derivation of the WOTS chain cache;
- offline derivation of the stateless top root `PK.sl`;
- online derivation of `R = prf_msg(...)`.

Everything else should stay public:

- `H_msg`;
- `wots_grind`;
- base-`w` conversion;
- message-digit selection;
- auth-path assembly;
- final signature serialization;
- verification.

This is the right shape for the stateful path because the current code already
has the property that once `R` is known, the rest of stateful signing is public.

## Important Code-Level Observation

The current repository is slightly simpler than the written spec in one crucial
place:

- [`src/hash.cpp`](/home/user/shrincs-cpp/src/hash.cpp) implements `prf_msg`
  as a SHA-256-based keyed hash/expander, not as literal HMAC-SHA-256.

For the first PoC, I recommend **freezing the current repo semantics** and
MPCing exactly the function implemented in the code today.

Reasons:

- the PoC is supposed to build on this codebase;
- the existing verifier and tests stay directly useful;
- the online secret kernel becomes smaller than spec-HMAC would be;
- we avoid a simultaneous "MPC port + cryptographic cleanup" project.

This should be called out explicitly in the PoC README so there is no ambiguity.

If later you want strict spec alignment, do that as a separate follow-up phase.

## Recommended Parameter Set For The First PoC

For the first full dealerless keygen + stateful signing PoC, I recommend
starting with **`SHRINCS_L`**, not `SHRINCS_B`.

Reason:

- a standard stateful signature still prepends `PK.sl`;
- therefore a no-modification PoC must compute the stateless top root during
  setup, even if stateless signing is out of scope;
- this makes setup cost the main bottleneck.

Using the current code structure, the rough secret setup work is:

- `SHRINCS_L`:
  - about `1.11e6` secret WOTS/PRF hash calls for full key generation;
  - about `0.81 MiB` for the full stateful chain-value cache.
- `SHRINCS_B`:
  - about `1.74e7` secret WOTS/PRF hash calls for full key generation;
  - about `9.94 MiB` for the full stateful chain-value cache.

So `SHRINCS_L` is the realistic v0 target if the requirement
"public key generation within 1 minute" is taken seriously.

Trade-off:

- `SHRINCS_L` has much worse **public** stateful grinding than `SHRINCS_B`;
- but the online **secret** work remains tiny in both cases;
- for a PoC, the setup bottleneck matters more.

After the PoC works end-to-end, benchmark `SHRINCS_B` as an optimization branch.

## High-Level Architecture

The PoC should have four layers.

### 1. Cleartext SHRINCS core

This is the existing code, refactored but still conventional C++:

- address handling;
- public SHA-256 work;
- public digesting and grinding;
- public Merkle tree construction;
- public verification;
- signature byte layout.

This layer remains the reference oracle.

### 2. MPC kernel layer

This layer provides only a handful of secret operations:

- shared generation of `SK.seed` and `SK.prf`;
- `secure_prf_msg(...)` for online `R`;
- `secure_wots_chain_batch(...)` for offline precomputation;
- `secure_top_xmss_leaf_batch(...)` for `PK.sl`.

This layer should be deliberately narrow.

### 3. Protocol/state layer

This handles:

- session ids;
- commitments;
- state reservation and burning of `q`;
- message binding;
- persistent logs;
- storage and lookup of precomputed shares.

This is where most of the malicious-security engineering will live.

### 4. Tooling/runtime layer

This provides:

- two-party local runner;
- benchmark harness;
- setup tool;
- signing tool;
- cache inspection and replay tools;
- dev-shell / flake support.

## Exact Secret/Public Split

### Secret offline work

Offline setup must do the following jointly:

1. Generate shared `SK.seed`.
2. Generate shared `SK.prf`.
3. Generate public `PK.seed`.
4. For every **stateful** leaf `q`:
   - derive every WOTS chain start;
   - hash each chain forward through all `W` positions;
   - store secret shares of every intermediate chain value needed for later
     signatures.
5. For every top-layer **stateless** XMSS leaf needed for `PK.sl`:
   - derive the corresponding WOTS chains;
   - hash them to endpoints.

### Public offline work

Once the right public values are opened, the rest should be public:

- compute stateful WOTS public keys from fully opened chain endpoints;
- build the entire UXMSS tree publicly;
- derive and store all stateful authentication paths publicly;
- compute the top stateless XMSS tree publicly;
- derive `PK.sf`, `PK.sl`, and `PK.root` publicly.

### Secret online work

Online signing should do only:

1. reserve the next `q`;
2. jointly compute `R = prf_msg(SK.prf, ...)`;
3. release the secret-shared precomputed chain values for the selected
   positions.

### Public online work

Everything after `R` should be public:

1. compute `digest = H_msg(...)`;
2. run `wots_grind(...)`;
3. obtain the base-`w` digits;
4. pick the precomputed chain values for those digits;
5. assemble the standard WOTS+C signature;
6. append the already cached public auth path;
7. prepend `PK.sl`;
8. verify locally using the existing verifier.

## The Key Optimization: Open Only Public-Key Material

The setup should **not** keep the entire Merkle-tree construction inside MPC.

Instead:

- keep chain starts and intermediate chain values secret-shared;
- but open the **full-depth chain endpoints** needed to form WOTS public keys.

Why this is safe:

- a full-depth WOTS chain endpoint is public-key material;
- revealing it does not reveal the secret chain start;
- it is strictly less dangerous than revealing any earlier chain value.

This gives a major simplification:

- the MPC engine only computes chains;
- WOTS public-key compression can run in cleartext;
- Merkle trees and auth paths can run in cleartext;
- setup becomes much more practical.

For the stateful cache, never open:

- the chain start;
- any nonterminal chain value;
- any future signature value before it is actually used.

## Protocol Model

### Parties

Two parties `P0` and `P1`.

### Sharing

Use simple XOR sharing for v0:

- `SK.seed = seed_0 XOR seed_1`
- `SK.prf = prf_0 XOR prf_1`

This is enough for 2-of-2 and keeps byte-oriented SHA-256 work natural.

### Malicious model

Static malicious adversary, security with abort.

Acceptable for v0:

- a malicious party can stop progress;
- a malicious party must not be able to forge signatures or recover the whole
  secret key from the protocol.

### No trusted setup

The setup must be dealerless:

1. each party samples local random shares;
2. each party commits to them;
3. both parties open;
4. combined values define `SK.seed`, `SK.prf`, and `PK.seed`.

The commitment step matters so neither side can adapt its share after seeing the
other side's opening.

## Backend Recommendation

### Primary recommendation

Use a **custom minimal C++ 2PC backend** with:

- malicious OT extension from [`libOTe`](https://github.com/osu-crypto/libOTe);
- PQ-secure base OT using the `MR_KYBER` path in libOTe, or a small fork that
  swaps this out for `ML-KEM` via `liboqs`;
- the existing repo as the cleartext/public execution engine.

Why this is the best fit:

- the current code is C++;
- the secret kernels are narrow and fixed;
- the online secret function is tiny;
- we do not need a general MPC VM;
- it gives the cleanest path to a genuine PQ-OT story.

### Why not make MP-SPDZ the primary path

[`MP-SPDZ`](https://github.com/data61/MP-SPDZ) is strong and very useful as a
research reference, but it is not the best primary implementation path here:

- its default binary-OT path is classical `SoftSpokenOT`/`SimpleOT`;
- integrating this specific C++ codebase into MP-SPDZ would be awkward;
- the resulting system would be much less "current-code-on-top" than desired.

It is still a good comparison target and a debugging scaffold, but not the main
PoC path.

### Why not make MOTION the primary path

[`MOTION`](https://github.com/encryptogroup/MOTION) is attractive because it is
C++ and already ships SHA-256 examples, but its public README does not present a
ready malicious-security path and explicitly frames the code as experimental.

So I would not put it on the critical path for a PoC with your stated
requirements.

## Post-Quantum OT Plan

The OT story must be explicit, not hand-waved.

### Requirement

If the backend uses OT, then:

- base OT must rely on PQ hardness;
- extension/correlation checks must not quietly fall back to a non-PQ public-key
  primitive;
- symmetric components must be reviewed with quantum security in mind.

### Concrete plan

1. Start from `libOTe`.
2. Use malicious OT extension from libOTe.
3. Enable the PQ base-OT path:
   - first preference: a clean `ML-KEM`-backed base OT;
   - second preference: libOTe's `MR_KYBER` path if it is maintained enough for
     the PoC.
4. Audit the symmetric defaults:
   - avoid accidentally accepting only AES-128-level security assumptions;
   - prefer SHA-256/SHA3-256 or AES-256-class settings where configurable.

### Practical note

[`liboqs`](https://github.com/open-quantum-safe/liboqs) is suitable for
research/prototyping and can supply `ML-KEM` and `ML-DSA`, but it explicitly
warns that it is not positioned as production-hardened high-security software.

That is acceptable for this PoC, but it should be written down clearly.

## What Must Change In The Current C++ Code

The goal is not a rewrite. The goal is to split the code at the right seam.

### Refactor 1: split stateful signing into public and secret halves `DONE`

Refactor [`src/wots_c.cpp`](/home/user/shrincs-cpp/src/wots_c.cpp) so that:

- one function computes the public stateful target:
  - given `(message, R, PK.seed, PK.root, q)`,
  - return `(digest, ctr, msg_digits)`;
- another function assembles a WOTS signature from:
  - `R`,
  - `ctr`,
  - the selected chain values.

Current code:

- `WOTS_C::wots_prepare_signature_inputs(...)`
- `WOTS_C::wots_signature_from_parts(...)`

### Refactor 2: separate chain precomputation from signature assembly `DONE`

Add a public API such as:

- `wots_public_key_from_endpoints(...)`
- `wots_signature_from_chain_values(...)`

and a secret/offline API such as:

- `derive_stateful_chain_cache(...)`

Current code:

- `WOTS_C::wots_public_key_from_endpoints(...)`
- `WOTS_C::wots_signature_from_parts(...)`
- `WOTS_C::wots_chain_cache(...)`
- `MPC::derive_stateful_setup_artifacts(...)`

### Refactor 3: make UXMSS tree building accept public leaf material `DONE`

Refactor [`src/uxmss.cpp`](/home/user/shrincs-cpp/src/uxmss.cpp) so that:

- the tree can be built from already derived public WOTS leaf keys;
- auth paths can be precomputed and cached once;
- online signing only looks up the correct cached auth path.

Current code:

- `UXMSS::uxmss_root_from_leaves(...)`
- `UXMSS::uxmss_auth_path_from_leaves(...)`

### Refactor 4: make top stateless root derivation accept public leaf material `DONE`

Refactor [`src/xmss.cpp`](/home/user/shrincs-cpp/src/xmss.cpp) so that:

- the top stateless root `PK.sl` can be built publicly from top-layer public WOTS
  leaf keys;
- no stateless-signing code is touched.

Current code:

- `XMSS::xmss_root_from_leaves(...)`
- `XMSS::xmss_auth_path_from_leaves(...)`

### Refactor 5: add a stateful signing API from precomputed cache `DONE`

Add a new internal path in [`src/shrincs.cpp`](/home/user/shrincs-cpp/src/shrincs.cpp):

- `shrincs_sign_stateful_from_cache(...)`

Inputs:

- `message`
- public `PK`
- reserved `q`
- public `R`
- released chain values for that `q`
- cached public auth path for that `q`

Output:

- one standard stateful signature byte string.

This API is the bridge from MPC to normal SHRINCS.

Current code:

- `SHRINCS::shrincs_sign_stateful_from_precomputed(...)`

## Concrete Setup Protocol

### Phase S1: dealerless seed generation

Each party samples:

- `seed_share_i` for `SK.seed`;
- `prf_share_i` for `SK.prf`;
- `pk_seed_share_i` for public `PK.seed`.

Then:

1. commit to all three values using SHA3-256;
2. exchange commitments;
3. open all three values;
4. derive:
   - `SK.seed = seed_share_0 XOR seed_share_1`
   - `SK.prf = prf_share_0 XOR prf_share_1`
   - `PK.seed = pk_seed_share_0 XOR pk_seed_share_1` and open it publicly.

### Phase S2: stateful chain-cache generation

For every stateful leaf `q` and chain `i`:

1. jointly derive the chain start from shared `SK.seed`;
2. jointly hash forward through all `W` positions;
3. keep every nonterminal chain value secret-shared;
4. open the final chain endpoint publicly.

Local cleartext code then:

1. compresses the public endpoints into the public WOTS leaf key;
2. builds the UXMSS tree publicly;
3. stores the public auth path for every `q`.

### Phase S3: top stateless root generation

For every top-layer stateless XMSS leaf:

1. jointly derive the WOTS chains;
2. hash them to full-depth endpoints;
3. open the endpoints publicly;
4. locally compress to a WOTS public key.

Then compute the top stateless XMSS root publicly to obtain `PK.sl`.

### Phase S4: final public key assembly

After `PK.sf` and `PK.sl` are public:

1. compute `PK.root` publicly;
2. persist the public key;
3. persist each party's cache share and state log.

## Concrete Online Signing Protocol

### Step O1: reserve `q`

Both parties maintain an append-only state log.

To sign:

1. coordinator proposes a fresh session id `sid`;
2. both parties agree on the next unused `q`;
3. both parties append `reserved(sid, q, H(message))` to durable storage;
4. only after both acknowledgements does signing continue.

### Step O2: jointly compute `R`

Run the online MPC kernel:

- input:
  - shared `SK.prf`;
  - public `PK.seed`;
  - public `opt_rand` for v0, set to `PK.seed` to match current code;
  - public message digest.
- output:
  - public `R`.

For the Bitcoin-like PoC, fix the message input to **32 bytes**. This keeps the
online secret kernel fixed-size and small.

### Step O3: public digest and grinding

After `R` is opened:

1. each party locally computes `digest = H_msg(...)`;
2. each party locally computes `ctr = wots_grind(...)`;
3. each party derives the target WOTS digits;
4. both compare a transcript hash over:
   - `sid`
   - `message`
   - `q`
   - `R`
   - `digest`
   - `ctr`
   - target digits

If anything differs, abort before any chain shares are released.

### Step O4: release the exact required chain values

For each chain `i`, both parties release only the share of:

- `cache[q][i][msg_digit_i]`

Then:

1. reconstruct the public chain value;
2. verify it matches the precomputed commitment for that `(q, i, msg_digit_i)`;
3. assemble the standard WOTS signature;
4. append the cached public auth path;
5. prepend `PK.sl`.

### Step O5: finalize state

If reconstruction succeeded:

- append `consumed(sid, q)` to both logs.

If anything failed after any chain share may have been released:

- append `burned(sid, q)` to both logs;
- never reuse `q`.

## Malicious-Security Hardening Plan

For v0, the target is **malicious security with abort**, not robustness.

### Must-have protections

- commit-then-open for setup randomness;
- transcript binding for `(sid, q, message, R, ctr, digits)`;
- commitments for precomputed cache entries;
- explicit verification before releasing any chain share;
- durable reservation and burn logs for `q`;
- deterministic session ids to prevent cross-session confusion.

### Nice-to-have protections after v0 works

- authenticated share metadata per cache block;
- per-session challenge/response to prevent stale-message replay;
- stronger audit tooling over the cache and logs;
- optional identifiable-abort diagnostics.

## Planned Dependencies

### Recommended core dependencies

- `cmake`
- `ninja`
- `pkg-config`
- `clang` or `gcc`
- `python3`
- `openssl`
- `gtest`

### Recommended MPC/PQ dependencies

- [`libOTe`](https://github.com/osu-crypto/libOTe)
  - malicious OT extension;
  - `coproto` networking;
  - PQ base-OT path via `MR_KYBER`, or a small fork to use `ML-KEM`.
- [`liboqs`](https://github.com/open-quantum-safe/liboqs)
  - for `ML-KEM` / `ML-DSA` if needed;
  - also useful for transport/auth experiments.
- `boost`
  - optional;
  - not needed by the current no-Boost `coproto::LocalAsyncSocket` smoke path.
- `libsodium`
  - optional;
  - useful for alternate libOTe base-OT paths, but not needed by the current
    `MR_KYBER` build.

### Dependencies I would avoid on the critical path

- `MP-SPDZ` as a main build/runtime dependency;
- `MOTION` as a main build/runtime dependency;
- large protocol compilers or DSLs.

They can be useful references, but they are not the cleanest route to this PoC.

## Nix / Flake Plan

This project should be easy to put under `flake.nix`.

### Recommended dev-shell contents

- toolchain:
  - `clang` or `gcc`
  - `cmake`
  - `ninja`
  - `pkg-config`
  - `python3`
  - `git`
- local build/test:
  - `openssl.dev`
  - `gtest`
  - optional: `boost`
  - optional: `libsodium`
- PQ/MPC:
  - `liboqs` if packaged in the pinned nixpkgs;
  - otherwise as a flake input or vendored source;
  - `libOTe` most likely as a flake input or vendored source.

### Practical recommendation

Because `libOTe` is not something I would assume is conveniently packaged in the
exact form we need, the easiest path is:

1. keep the main repo as-is;
2. add `libOTe` and optionally `liboqs` as pinned flake inputs;
3. build them from source inside the workspace;
4. expose them in `nix develop`.

`liboqs` already ships its own `flake.nix`, which is a good sign for smooth nix
integration.

## Suggested Directory Layout

I would keep the current source tree and add a narrow MPC subtree:

```text
include/
  mpc/
    protocol.h
    state_store.h
    secure_kernels.h
src/
  mpc/
    protocol.cpp
    state_store.cpp
    secure_kernels.cpp
    libote_backend.cpp
    setup.cpp
    sign_stateful.cpp
circuits/
  sha256/
tools/
  mpc_setup.cpp
  mpc_sign_stateful.cpp
  mpc_replay.cpp
tests/
  mpc_tests.cpp
  mpc_fault_tests.cpp
```

## Development Phases

The project should be built in phases with explicit decision gates.

### Phase 0: Freeze The Exact Target `PARTIAL`

Deliverables:

- choose `SHRINCS_L` for the first full PoC;
- freeze repo semantics, especially current `prf_msg`;
- constrain message input to 32 bytes for v0;
- write golden vectors for:
  - `prf_msg`
  - one stateful WOTS leaf
  - one UXMSS auth path
  - one full stateful signature

Current status:

- `DONE`: `SHRINCS_L` chosen for the current work;
- `DONE`: current repo `prf_msg` semantics explicitly frozen for the PoC;
- `DONE`: the local simulator path constrains messages to 32 bytes;
- `DONE`: the current stateful `prf_msg` kernel shape is now captured explicitly
  in code as a fixed two-block layout helper;
- `PARTIAL`: direct comparison tests exist for `prf_msg`, stateful setup artifacts,
  auth paths, and full signatures, but this is not yet a standalone golden-vector set.

Decision gate:

- if the code/spec mismatch is uncomfortable, resolve it **before** MPC.

### Phase 1: Refactor The Current Code For MPC Boundaries `DONE`

Deliverables:

- split stateful signing into:
  - public target preparation,
  - signature assembly from chain values;
- add APIs to build UXMSS and top XMSS roots from public leaf material;
- add a cleartext "from-cache" signer path;
- ensure the existing verifier still validates output unchanged.

Decision gate:

- if the refactor cannot produce a clean "from-cache" stateful signer, stop and
  fix the layering before touching MPC.

Current status:

- completed and validated by remote tests on `shrinks-dev`.

### Phase 2: Single-Machine Two-Party Simulator `DONE`

Deliverables:

- one binary that runs both parties locally;
- XOR-share utilities;
- deterministic setup/signing transcript format;
- persistent state-log format.

Current status:

- `DONE`: `bin/mpc_simulator` supports `setup` and `sign`;
- `DONE`: XOR-share utilities are implemented in the cleartext simulator backend;
- `DONE`: deterministic transcript hashing is implemented;
- `DONE`: persistent state-log format is implemented and tested.

Decision gate:

- local dual-process replay must be deterministic.

### Phase 3: Implement The Online Secret Kernel First `PARTIAL`

Deliverables:

- `secure_prf_msg(...)` using the chosen malicious 2PC backend;
- direct comparison against cleartext `prf_msg`;
- benchmark for local and LAN settings.

Why first:

- it is the only online secret kernel needed for stateful signing;
- it is the smallest and most informative MPC component.

Decision gate:

- if online `prf_msg` is already too slow, the backend choice is wrong.

Current status:

- `DONE`: the `secure_kernels` seam exists;
- `DONE`: cleartext `secure_prf_msg(...)` oracle exists behind that seam;
- `DONE`: direct comparison test against cleartext `prf_msg` exists;
- `DONE`: the current stateful `prf_msg` call shape is decomposed explicitly in
  code into one partly-secret block and one fully public block;
- `DONE`: a standalone remote OT smoke test validates `libOTe`
  `MR_KYBER + KOS` as a reproducible malicious/PQ OT substrate on `shrinks-dev`;
- `DONE`: a standalone malicious 2PC `secure_prf_msg(...)` backend now exists
  in the optional libOTe target;
- `DONE`: that backend uses real `DefaultBaseOT`/`MR_KYBER` seeding plus
  malicious `SilentOtTriple` expansion;
- `DONE`: the real backend is now exposed through the shared
  `SecureKernels` seam via an optional factory;
- `DONE`: remote standalone validation succeeded with
  `prf_msg=ok` and about `371-401 ms` total latency on `shrinks-dev`;
- `OPEN`: the default `mpc_simulator` CLI still uses the cleartext backend;
- `OPEN`: no multi-host/LAN benchmark yet.

### Phase 4: Implement Stateful Chain Precomputation `PARTIAL`

Deliverables:

- `secure_wots_chain_batch(...)`;
- persistent cache format:
  - indexed by `(q, chain, step)`;
- public opening of full-depth endpoints only;
- local reconstruction of WOTS public keys and UXMSS auth paths.

Decision gate:

- cache generation must reproduce the same public stateful root as cleartext
  setup.

Current status:

- `DONE`: cleartext stateful chain-cache generation exists;
- `DONE`: a dedicated `secure_wots_chain_batch(...)` seam now exists in
  `SecureKernels`;
- `DONE`: that seam is now narrowed to the stateful batch only, with the top
  stateless layer derived outside it for now;
- `DONE`: persistent cache/share format exists for the simulator;
- `DONE`: public reconstruction of WOTS leaves and UXMSS auth paths exists;
- `DONE`: setup is now refactored into:
  - secure WOTS batch generation,
  - public assembly from opened endpoints;
- `DONE`: cache-entry commitment verification exists for released chain values;
- `PARTIAL`: fixed-layout helpers now exist for the stateful chain-start and
  chain-step hashes, plus a direct reference test against the current
  cleartext WOTS chain cache;
- `DONE`: the optional libOTe path now has a real stateful-leaf backend for
  the full stateful range, while still retaining a reduced-range debugging knob
  through `SHRINCS_LIBOTE_STATEFUL_Q_RANGE`;
- `DONE`: that real backend now sits under the main
  `secure_wots_chain_batch(...)` seam and has been remotely validated at the
  full `q=1..HSF+1` range through a fresh setup plus direct `inspect`, `sign`,
  and `verify`;
- `DONE`: a standalone libOTe stateful-leaf smoke tool and remote runner now
  exist for validating the new per-leaf backend directly;
- `DONE`: full real secure offline chain-generation for the full stateful range
  is now implemented.

### Phase 5: Implement Dealerless Full Setup `PARTIAL`

Deliverables:

- commit/open DKG for `SK.seed`, `SK.prf`, `PK.seed`;
- stateful cache generation;
- top stateless root generation for `PK.sl`;
- final `PK.root`;
- output:
  - public key file
  - per-party share directory
  - public auth-path cache
  - persistent state log

Decision gate:

- full dealerless setup on `SHRINCS_L` must be benchmarked against the
  1-minute target.

Current status:

- `DONE`: dealerless commit/open and XOR combination are implemented in the simulator;
- `DONE`: stateful cache generation, top stateless root generation, and final `PK.root`
  assembly are implemented in the simulator path;
- `DONE`: full setup no longer depends on deriving clear public artifacts first
  and only then splitting the stateful cache;
- `DONE`: the first offline seam is narrowed so the future real backend can
  target the stateful batch without owning the top stateless layer yet;
- `DONE`: per-party share directories and persistent state logs are written by the simulator CLI;
- `PARTIAL`: this now goes through the right offline batch seam, and the
  optional libOTe backend replaces the full stateful range and the top
  stateless `PK.sl` leaves with real MPC results before persistence;
- `DONE`: fresh-state setup is now validated remotely with a full real-MPC
  setup and a valid first `inspect` / `sign` / `verify` cycle on the resulting
  persisted setup;
- `PARTIAL`: initial setup timing on `shrinks-dev` now includes:
  - about `15517 ms` average at the old hybrid `q=1` path over three runs,
  - about `30503 ms` average at `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2` over two
    runs,
  - about `3111 s` for one full-range stateful setup run,
  - about `5209 s` for one full real setup run at
    `SHRINCS_LIBOTE_SETUP_THREADS=16`,
  with the first-sign runtime on that full setup at about `1227 ms`;
- `OPEN`: the current full real setup path is far above the old one-minute
  target, so the remaining question is now performance, not completeness.

### Phase 6: Implement End-to-End Stateful Signing `PARTIAL`

Deliverables:

- `reserve q`;
- online `R` computation;
- public digest and grinding;
- release and reconstruct selected chain values;
- assemble standard stateful signature;
- verify using the existing verifier.

Decision gate:

- one end-to-end signature must succeed with no code-path special cases.

Current status:

- `DONE`: end-to-end signing works through the local simulator and CLI;
- `DONE`: `reserve q`, transcript binding, chain-value reconstruction, signature assembly,
  and verification are implemented;
- `DONE`: an optional remote libOTe target now completes a full simulator-backed
  stateful sign with the real online `R` backend and produces a standard
  SHRINCS signature;
- `DONE`: the real online backend can now be injected through the same
  `simulate_local_setup(...)` / `simulate_local_stateful_sign(...)` seam used by
  the cleartext backend;
- `DONE`: a separate `mpc_simulator_libote` target now exposes the real backend
  through a normal `setup` / `inspect` / `sign` / `verify` CLI;
- `DONE`: with the new hybrid setup path, the first fresh-state signature
  (`q=1`) is now remotely validated as exercising both:
  - the real offline stateful-leaf backend,
  - and the real online `prf_msg` backend
  through the same simulator seam;
- `DONE`: that hybrid path remains remotely validated when the offline setup
  range is widened to `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=2`;
- `DONE`: the same hybrid path now also has exploratory smoke/benchmark
  validation at `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=4`, even though that wider
  setup range already sits near the current one-minute setup boundary;
- `OPEN`: the default `mpc_simulator` CLI still uses the cleartext backend.

### Phase 7: Malicious-Fault Hardening `DONE`

Deliverables:

- wrong-share tests;
- stale-session tests;
- rollback/replay tests;
- "burn `q` on uncertainty" tests;
- cache-commitment verification.

Decision gate:

- cheating must cause abort, not silent signature corruption.

Current status:

- `DONE`: cache-commitment verification for released chain values;
- `DONE`: transcript binding in the state log;
- `DONE`: burn/consume log transitions;
- `DONE`: explicit seam-level test coverage now exists for early
  `secure_prf_msg(...)` failure, showing that `q` is burned before any
  transcript hash is bound;
- `DONE`: remote wrong-share smoke now validates the late-failure case, where
  a burned session keeps its transcript hash because corruption is detected
  after transcript binding;
- `DONE`: remote libOTe simulator smoke now validates the happy path
  `setup -> inspect -> sign -> verify`;
- `DONE`: local simulator tests now cover duplicate-`sid` replay rejection
  without burning an extra `q`;
- `DONE`: local simulator tests now cover a one-party state-log rollback
  mismatch, showing that signing aborts before any new reservation is made;
- `DONE`: `mpc_simulator_libote` now exposes `wrong-share-burn` directly;
- `DONE`: a dedicated remote fault runner now validates:
  - duplicate-`sid` rejection,
  - rollback mismatch,
  - transcript-history mismatch,
  - malformed transcript-line rejection,
  - malformed reservation-line rejection,
  - malformed terminal-line rejection,
  - repeated key-metadata rejection,
  - and late wrong-share burn
  through the real libOTe simulator CLI;
- `DONE`: simulator signing now compares full prior session history across the
  two party logs before starting a new sign;
- `DONE`: local simulator tests now cover transcript-history tampering with
  unchanged `next_q`;
- `DONE`: local simulator tests now cover malformed transcript lines and
  malformed reservation lines, malformed terminal lines, and repeated key
  metadata, and assert that signing aborts before any new reservation is
  appended;
- `DONE`: current v0 malicious-fault hardening coverage now spans commitments,
  transcript binding, replay, rollback, malformed log parsing, duplicate key
  metadata, and early/late fault separation across local tests and the remote
  libOTe fault runner.

### Phase 8: Performance Pass `PARTIAL`

Deliverables:

- setup batching;
- thread-pool parallelism over leaves/chains;
- share-store layout optimization;
- benchmark report for:
  - setup time
  - sign time
  - network volume
  - memory per party

Decision gate:

- if `SHRINCS_L` setup/signing fits the target, keep going;
- if online public grinding dominates, benchmark `SHRINCS_B`;
- if even `SHRINCS_L` setup is far above target, reevaluate backend before any
  further feature work.

Current status:

- `DONE`: remote timing now exists for the standalone real `secure_prf_msg`
  backend on `shrinks-dev`:
  - current two-warm-run measurements report about `273-293 ms` warm total time
    with about `9.85 MB` total network volume for one 32-byte stateful
    `prf_msg`;
- `DONE`: the libOTe simulator CLI happy path is remotely reproducible through
  one smoke script;
- `DONE`: a dedicated remote benchmark runner now exists for:
  - standalone `prf_msg`,
  - standalone stateful leaf batches,
  - libOTe-backed simulator `setup`,
  - and one-signature stateful `sign`;
- `DONE`: the remote benchmark runner now separates:
  - one cold run,
  - `N` warm runs,
  - and real libOTe network-byte counters for `prf_msg` and per-`q`
    stateful-leaf batches;
- `PARTIAL`: current two-warm-run snapshots on `shrinks-dev` are:
  - default hybrid range (`q<=1`):
    - `prf_msg`: cold `280 ms`, warm avg `293 ms`, total network about
      `9.85 MB`;
    - per-`q` stateful leaf batch: cold `14993 ms`, warm avg `15554 ms`, total
      network about `57.60 MB`;
    - simulator `setup`: cold `15224 ms`, warm avg `15407 ms`;
    - simulator `sign`: cold `2710 ms`, warm avg `3512 ms`;
  - widened range (`q<=2`):
    - `prf_msg`: cold `281 ms`, warm avg `273 ms`, total network about
      `9.85 MB`;
    - per-`q` stateful leaf batch: cold `14916 ms`, warm avg `15013 ms`, total
      network about `57.60 MB`;
    - simulator `setup`: cold `30962 ms`, warm avg `31610 ms`, with derived
      offline leaf traffic about `115.20 MB`;
    - simulator `sign`: cold `6459 ms`, warm avg `993 ms`;
- `PARTIAL`: the validated `q<=1` and `q<=2` setup runs currently stay below
  the one-minute target on `shrinks-dev`, but exploratory `q<=4` setup lands at
  about `60760 ms` warm there and the sign numbers are still noisy;
- `OPEN`: there is still no multi-host/LAN benchmark or per-party memory
  report.

### Phase 9: Nix Packaging And Developer UX `PARTIAL`

Deliverables:

- `flake.nix`;
- `nix develop` shell with all core dependencies;
- one or two top-level commands:
  - setup
  - sign
- CI job for local two-party simulation.

Current status:

- `DONE`: `flake.nix`;
- `DONE`: remote helper scripts for sync/test on `shrinks-dev`;
- `DONE`: remote helper scripts for dependency bootstrap and OT smoke testing;
- `DONE`: `mpc_simulator` provides top-level `setup` and `sign` commands;
- `DONE`: `mpc_simulator_libote` provides libOTe-backed `setup`, `inspect`,
  `sign`, `verify`, and `wrong-share-burn` commands;
- `DONE`: `mpc_stateful_leaf_gmw` now provides a standalone libOTe-backed
  stateful-leaf smoke target;
- `DONE`: a one-shot remote smoke script exists for the libOTe simulator CLI;
- `DONE`: a one-shot remote smoke script now exists for the standalone
  libOTe stateful-leaf tool;
- `DONE`: a dedicated remote fault runner exists for the libOTe simulator CLI;
- `DONE`: a dedicated remote benchmark runner exists for the libOTe-backed
  tools;
- `DONE`: the remote `libOTe` silent bootstrap now skips upstream tests /
  frontends and still supports the libOTe simulator and standalone stateful-leaf
  smoke paths;
- `OPEN`: no CI job yet.

## Performance Targets

These are the right targets for the first PoC.

### Hard targets

- dealerless public-key generation:
  - target: under 1 minute on one developer machine for `SHRINCS_L`;
- stateful signing:
  - target: comfortably under 1 minute;
- verification:
  - already trivial compared with setup/signing.

### Soft targets

- local two-process signing:
  - target: under 5 seconds;
- localhost setup:
  - target: under 30 seconds;
- LAN signing:
  - target: under 15 seconds.

These soft targets are ambitious but useful.

## What I Would Build First

If starting immediately, I would do the work in this exact order:

1. refactor current stateful signing into public prep + from-cache assembly;
2. add golden vectors and deterministic replay;
3. implement the online `secure_prf_msg` kernel;
4. implement offline stateful chain-cache generation;
5. implement full dealerless setup including `PK.sl`;
6. wire up the end-to-end stateful signer;
7. harden state handling and malicious abort behavior;
8. package everything under `flake.nix`.

## The Biggest Risks

### Risk 1: setup time, not signing time

Because the signature format must remain standard, setup still needs `PK.sl`.
That may dominate total cost even though stateless signing is out of scope.

### Risk 2: PQ-OT integration friction

There is a real chance that the cleanest malicious 2PC code path and the
cleanest PQ-OT code path do not line up perfectly in one library stack.

That is why I prefer a small custom backend over a giant framework here.

### Risk 3: state handling bugs

This PoC is only as good as the `q` reservation/burn logic.
If `q` can be reused under crash or ambiguity, the cryptography does not matter.

### Risk 4: code/spec drift

If the PoC is built against the current repo semantics while the spec evolves in
parallel, the project can become confused. Freeze the semantics early.

## Bottom Line

There is a credible no-dealer path to a **2-of-2 malicious-secure stateful
SHRINCS MPC PoC** without changing the signature scheme.

The right shape is:

- use the current C++ code as the public/reference path;
- MPC only the narrow secret kernels;
- generate the key dealerlessly;
- precompute all stateful chain values offline;
- compute only `R` online;
- keep state management explicit and conservative;
- use a C++ boolean 2PC backend with PQ-secure OT, most likely centered on
  `libOTe` plus a PQ base-OT path.

That is the plan I would execute.
