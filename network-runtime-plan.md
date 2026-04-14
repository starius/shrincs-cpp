# Real-Network Runtime Plan

## Goal

Move the current libOTe simulator path from one-process local sockets to a real
two-machine runtime for the stateful flows we already trust, while keeping this
repo as the only source of truth.

The first milestone is:

- `SHRINCS_L` `stateful_only` over a real network transport;
- `SHRINCS_B` `stateful_only` over the same transport, with `Q_cap = 16`.

The transport should use TLS with pinned certificates so the repo exercises a
real authenticated channel instead of in-process loopback sockets.

## Scope

In scope for this branch:

- make the flake-based workflow build and run on both supported Linux
  architectures;
- remove hidden architecture assumptions from the local build and tool scripts;
- replace the current hardcoded local-socket transport in the libOTe-backed
  stateful path with a real network transport;
- use TLS with certificate pinning for that transport;
- add tools to run the two parties on different machines;
- validate correctness and measure setup/sign timings for the two target tracks;
- record the new measurements in `TODO.md`.

Out of scope for this branch:

- stateless `full` mode over the network;
- CI integration;
- performance optimization beyond what is required to make the distributed path
  work correctly and measurably.

## Constraints

- do not turn the remote machine into the source of truth; this repo stays
  canonical and other machines are build/run targets only;
- do not record machine names, host-specific paths, or local operational notes
  in repo files or commit messages;
- keep the supported workflow flake-based;
- preserve the existing local-simulator path so regression tests can still run
  without a second machine.

## Work Plan

### 1. Cross-platform flake and build audit

Objective:

- make `nix develop` provide everything needed on both supported Linux
  architectures without relying on host-installed compilers or libraries.

Tasks:

1. audit `flake.nix`, CMake files, and shell scripts for architecture-specific
   assumptions;
2. remove x86-only or path-shape assumptions where they exist;
3. verify that the flake shell exposes the required compiler, OpenSSL, and
   auxiliary tools on both architectures;
4. keep the current x86_64 path green while enabling the arm64 build.

Exit criteria:

- the supported build/test/smoke commands work from `nix develop` on both
  architectures for the stateful libOTe tools.

### 2. Transport seam for libOTe-backed sessions

Objective:

- stop hardcoding local in-process sockets in the libOTe stateful path.

Tasks:

1. identify every place where the stateful libOTe path directly creates local
   socket pairs;
2. extract a transport abstraction that can back the existing local mode and a
   new real-network mode;
3. keep the current local transport implementation for regression and quick
   single-machine work.

Design rule:

- the transport seam should be narrow and sit below the existing MPC kernel
  API, so setup/sign logic does not fork into separate code paths.

Exit criteria:

- the local path still passes after the transport abstraction lands.

### 3. TLS transport with pinned certificates

Objective:

- run the two parties over authenticated encrypted channels rather than raw TCP
  or local loopback pairs.

Tasks:

1. define a small TLS socket wrapper suitable for the libOTe party sessions;
2. add certificate loading and peer-certificate pin validation;
3. decide how pins are configured in the tools:
   - likely via explicit file paths for local cert, local key, and expected
     peer cert or peer pin;
4. make connection setup fail closed on certificate mismatch.

Design rule:

- keep the certificate model intentionally simple for the PoC:
  mutual TLS with explicit pins is preferred over a general CA workflow.

Exit criteria:

- the two stateful parties can complete a TLS-backed libOTe exchange only when
  the pinned peer certificate matches.

### 4. Distributed tool entry points

Objective:

- make the repo runnable as two cooperating processes on two machines.

Tasks:

1. add or adapt tool commands so one side can run as party 0 and the other as
   party 1 over the network;
2. support at least the stateful setup and stateful sign flows needed for:
   - `SHRINCS_L` `stateful_only`
   - `SHRINCS_B` `stateful_only` with `Q_cap = 16`
3. keep the CLI surface explicit about party identity, listen/connect
   endpoints, and cert/pin inputs;
4. document the supported flake-based run shape in `MPC-RUNNING.md`.

Design rule:

- prefer a small number of explicit commands over a sprawling orchestration
  layer.

Exit criteria:

- the two-machine setup/sign flow can be launched entirely from repo tools.

### 5. Correctness validation matrix

Objective:

- prove the new distributed stateful path matches the existing local behavior.

Tasks:

1. rerun focused correctness tests locally for regressions introduced by the
   transport refactor;
2. on two real machines, validate:
   - `SHRINCS_L` `stateful_only` setup -> sign -> verify
   - `SHRINCS_B` `stateful_only` `Q_cap = 16` setup -> sign -> verify
3. include at least one negative TLS-pin case to show the transport fails
   closed.

Exit criteria:

- both target tracks complete successfully over the real network and verify;
- the TLS pin mismatch case fails before an MPC session runs.

### 6. Performance measurements

Objective:

- record the first real-network baseline for the two target tracks.

Tracks to measure:

- `SHRINCS_L` `stateful_only`
- `SHRINCS_B` `stateful_only`, `Q_cap = 16`

Metrics to record:

- setup time;
- sign-only time from a prepared setup;
- verify result;
- any available network-byte counters if the transport seam still exposes them.

Deliverable:

- add a new timing table in `TODO.md` for the real-network runs, separate from
  the existing local-simulator timing summary.

## Execution Order

Recommended step order:

1. flake and build portability fixes;
2. transport seam;
3. TLS transport;
4. distributed CLI/tools;
5. `SHRINCS_L` distributed validation and timing;
6. `SHRINCS_B` distributed validation and timing at `Q_cap = 16`;
7. doc refresh.

## Completion Criteria

This plan is complete when all of the following are true:

- the flake-based toolchain works on both target Linux architectures;
- the libOTe-backed `stateful_only` flow can run as two real processes on two
  real machines over TLS with pinned certs;
- `SHRINCS_L` `stateful_only` completes setup/sign/verify over the network;
- `SHRINCS_B` `stateful_only` with `Q_cap = 16` completes setup/sign/verify
  over the network;
- `TODO.md` contains a dedicated real-network timing table for those two
  tracks;
- `MPC-RUNNING.md` documents the supported flake-based distributed workflow.
