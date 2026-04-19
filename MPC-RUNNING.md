# MPC Running

This file documents the supported build and run flow for the libOTe-backed
MPC tooling in this repository.

It is separate from `README.md`, which stays focused on the non-MPC library
workflow.

## Supported Environment

The supported entry point is the repository flake shell:

```bash
nix develop
```

or one-shot commands through it:

```bash
nix develop -c <command>
```

Use the flake shell for every MPC step:

- fetching pinned sources;
- bootstrapping the local libOTe install;
- building MPC tools;
- running smokes, setup, signing, verification, and benches.

Do not mix host compilers or host OpenSSL with this flow. The flake shell
pins the compiler toolchain, exports `CC` and `CXX`, and exports the
OpenSSL variables consumed by the local CMake builds.

## Parameter Set Selector

The MPC tooling now accepts one shared selector:

```bash
export SHRINCS_PARAMSET=L   # default
export SHRINCS_PARAMSET=B
```

Use the same selector across tests, smokes, setup, signing, and benches.
The wrappers rebuild the matching parameter-set binary automatically.

## Base-OT Profile Selector

The libOTe wrappers also accept a base-OT profile selector:

```bash
export SHRINCS_LIBOTE_BASE_OT_PROFILE=mr_kyber
export SHRINCS_LIBOTE_BASE_OT_PROFILE=mr
```

Default behavior:

- on `x86_64` / `amd64`, the default is `mr_kyber`;
- on other architectures, the default is the portable `mr` profile.

Use `mr` when you need one flake-based workflow that builds on both supported
Linux architectures. The portable `mr` profile disables the x86 SIMD-dependent
libOTe / cryptoTools configuration and installs into profile-suffixed prefixes:

- `.deps/libote-silent-mr`
- `.deps/libote-mr`

You can also control CPU acceleration separately from the base-OT protocol:

```bash
export SHRINCS_LIBOTE_CPU_ACCEL_PROFILE=auto
export SHRINCS_LIBOTE_CPU_ACCEL_PROFILE=portable
export SHRINCS_LIBOTE_CPU_ACCEL_PROFILE=x86
export SHRINCS_LIBOTE_CPU_ACCEL_PROFILE=arm
```

Default behavior:

- `auto` keeps one shared wire protocol choice while enabling the host-local
  acceleration path when available;
- `portable` disables the ISA-specific fast paths;
- `x86` and `arm` force the corresponding host-local acceleration profile and
  fail on the wrong architecture.

The install prefixes include the CPU-acceleration suffix only when it is set
away from `auto`, for example:

- `.deps/libote-silent-mr-portable`
- `.deps/libote-mr-arm`

## First-Time Setup

From the repo root, inside `nix develop`:

```bash
./tools/fetch-mpc-sources.sh
./tools/bootstrap-libote-silent.sh
```

This produces:

- pinned sources in `.sources/libOTe` and `.sources/liboqs`;
- the local silent libOTe install in `.deps/libote-silent` or
  `.deps/libote-silent-mr`, depending on the active base-OT profile.

## Preferred Commands

These wrappers rebuild the needed binary in `Release` and then run it:

- `./tools/prf-gmw-smoke.sh`
- `./tools/stateful-leaf-gmw-smoke.sh`
- `./tools/mpc-stateful-oneshot.sh`
- `./tools/mpc-simulator-libote.sh`
- `./tools/mpc-simulator-libote-network.sh`
- `./tools/mpc-simulator-libote-smoke.sh`
- `./tools/mpc-simulator-libote-faults.sh`
- `./tools/mpc-libote-bench.sh`
- `./tools/mpc-libote-tls-certs.sh`
- `./tools/mpc-libote-triple-worker.sh`
- `./tools/run-tests.sh`

Examples:

```bash
./tools/prf-gmw-smoke.sh prf-smoke
./tools/stateful-leaf-gmw-smoke.sh leaf-smoke 1
./tools/mpc-simulator-libote.sh inspect /tmp/mpc-sim
./tools/run-tests.sh

SHRINCS_PARAMSET=B ./tools/prf-gmw-smoke.sh prf-smoke
SHRINCS_PARAMSET=B ./tools/mpc-simulator-libote.sh inspect /tmp/mpc-sim-b
```

## One-Shot EMP Two-Signer Runtime

`mpc_stateful_oneshot` is the bounded split-key two-signer tool for the
current one-shot `stateful_only` experiments.

Build it through the wrapper:

```bash
export SHRINCS_PARAMSET=B
./tools/mpc-stateful-oneshot.sh --help
```

That rebuilds the matching binary and prints the CLI usage:

```text
mpc_stateful_oneshot setup --party-index <0|1> [--backend gmw|emp-ag2pc] \
  --public-dir <dir> --private-dir <dir> --bind <host:port> --peer <host:port> \
  --cert <path> --key <path> --peer-cert <path> --max-stateful-q <n>
mpc_stateful_oneshot sign --party-index <0|1> [--backend gmw|emp-ag2pc] \
  --public-dir <dir> --private-dir <dir> --bind <host:port> --peer <host:port> \
  --cert <path> --key <path> --peer-cert <path> --message-hex <hex> --q <n>
```

Notes:

- use `--backend emp-ag2pc` for the low-round malicious backend path;
- the sign command expects a `32`-byte message, so `--message-hex` must be
  `64` hex characters;
- the current `emp-ag2pc` path is available on `x86_64` / `amd64` builds.

Generate a pinned cert set once:

```bash
./tools/mpc-libote-tls-certs.sh /tmp/mpc-stateful-oneshot-certs
```

The measured bounded `SHRINCS_B` runs below were reproduced on one `x86_64`
host over loopback TLS with the exact same command shape. To reproduce the
same setup/sign flow locally, open two shells in the same repo.

Common environment:

```bash
export SHRINCS_PARAMSET=B
BIN="$PWD/.build/mpc_stateful_oneshot-b/mpc_stateful_oneshot"
CERTDIR=/tmp/mpc-stateful-oneshot-certs
MSG=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

### Reproduce `max_stateful_q=1`

Shell 1 setup:

```bash
rm -rf /tmp/shrincs-b-q1-party0-public /tmp/shrincs-b-q1-party0-private
mkdir -p /tmp/shrincs-b-q1-party0-public /tmp/shrincs-b-q1-party0-private

"$BIN" setup \
  --party-index 0 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q1-party0-public \
  --private-dir /tmp/shrincs-b-q1-party0-private \
  --bind 127.0.0.1:49200 \
  --peer 127.0.0.1:49201 \
  --cert "$CERTDIR/coordinator.crt" \
  --key "$CERTDIR/coordinator.key" \
  --peer-cert "$CERTDIR/worker.crt" \
  --max-stateful-q 1
```

Shell 2 setup:

```bash
rm -rf /tmp/shrincs-b-q1-party1-public /tmp/shrincs-b-q1-party1-private
mkdir -p /tmp/shrincs-b-q1-party1-public /tmp/shrincs-b-q1-party1-private

"$BIN" setup \
  --party-index 1 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q1-party1-public \
  --private-dir /tmp/shrincs-b-q1-party1-private \
  --bind 127.0.0.1:49201 \
  --peer 127.0.0.1:49200 \
  --cert "$CERTDIR/worker.crt" \
  --key "$CERTDIR/worker.key" \
  --peer-cert "$CERTDIR/coordinator.crt" \
  --max-stateful-q 1
```

After both setup commands finish, run sign at `q=1`.

Shell 1:

```bash
"$BIN" sign \
  --party-index 0 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q1-party0-public \
  --private-dir /tmp/shrincs-b-q1-party0-private \
  --bind 127.0.0.1:49210 \
  --peer 127.0.0.1:49211 \
  --cert "$CERTDIR/coordinator.crt" \
  --key "$CERTDIR/coordinator.key" \
  --peer-cert "$CERTDIR/worker.crt" \
  --message-hex "$MSG" \
  --q 1
```

Shell 2:

```bash
"$BIN" sign \
  --party-index 1 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q1-party1-public \
  --private-dir /tmp/shrincs-b-q1-party1-private \
  --bind 127.0.0.1:49211 \
  --peer 127.0.0.1:49210 \
  --cert "$CERTDIR/worker.crt" \
  --key "$CERTDIR/worker.key" \
  --peer-cert "$CERTDIR/coordinator.crt" \
  --message-hex "$MSG" \
  --q 1
```

### Reproduce `max_stateful_q=2`

Repeat the same pattern with a fresh setup directory pair and
`--max-stateful-q 2`.

Shell 1 setup:

```bash
rm -rf /tmp/shrincs-b-q2-party0-public /tmp/shrincs-b-q2-party0-private
mkdir -p /tmp/shrincs-b-q2-party0-public /tmp/shrincs-b-q2-party0-private

"$BIN" setup \
  --party-index 0 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q2-party0-public \
  --private-dir /tmp/shrincs-b-q2-party0-private \
  --bind 127.0.0.1:49500 \
  --peer 127.0.0.1:49501 \
  --cert "$CERTDIR/coordinator.crt" \
  --key "$CERTDIR/coordinator.key" \
  --peer-cert "$CERTDIR/worker.crt" \
  --max-stateful-q 2
```

Shell 2 setup:

```bash
rm -rf /tmp/shrincs-b-q2-party1-public /tmp/shrincs-b-q2-party1-private
mkdir -p /tmp/shrincs-b-q2-party1-public /tmp/shrincs-b-q2-party1-private

"$BIN" setup \
  --party-index 1 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q2-party1-public \
  --private-dir /tmp/shrincs-b-q2-party1-private \
  --bind 127.0.0.1:49501 \
  --peer 127.0.0.1:49500 \
  --cert "$CERTDIR/worker.crt" \
  --key "$CERTDIR/worker.key" \
  --peer-cert "$CERTDIR/coordinator.crt" \
  --max-stateful-q 2
```

Then sign at `q=1`.

Shell 1:

```bash
"$BIN" sign \
  --party-index 0 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q2-party0-public \
  --private-dir /tmp/shrincs-b-q2-party0-private \
  --bind 127.0.0.1:49510 \
  --peer 127.0.0.1:49511 \
  --cert "$CERTDIR/coordinator.crt" \
  --key "$CERTDIR/coordinator.key" \
  --peer-cert "$CERTDIR/worker.crt" \
  --message-hex "$MSG" \
  --q 1
```

Shell 2:

```bash
"$BIN" sign \
  --party-index 1 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q2-party1-public \
  --private-dir /tmp/shrincs-b-q2-party1-private \
  --bind 127.0.0.1:49511 \
  --peer 127.0.0.1:49510 \
  --cert "$CERTDIR/worker.crt" \
  --key "$CERTDIR/worker.key" \
  --peer-cert "$CERTDIR/coordinator.crt" \
  --message-hex "$MSG" \
  --q 1
```

Then sign at `q=2`.

Shell 1:

```bash
"$BIN" sign \
  --party-index 0 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q2-party0-public \
  --private-dir /tmp/shrincs-b-q2-party0-private \
  --bind 127.0.0.1:49520 \
  --peer 127.0.0.1:49521 \
  --cert "$CERTDIR/coordinator.crt" \
  --key "$CERTDIR/coordinator.key" \
  --peer-cert "$CERTDIR/worker.crt" \
  --message-hex "$MSG" \
  --q 2
```

Shell 2:

```bash
"$BIN" sign \
  --party-index 1 \
  --backend emp-ag2pc \
  --public-dir /tmp/shrincs-b-q2-party1-public \
  --private-dir /tmp/shrincs-b-q2-party1-private \
  --bind 127.0.0.1:49521 \
  --peer 127.0.0.1:49520 \
  --cert "$CERTDIR/worker.crt" \
  --key "$CERTDIR/worker.key" \
  --peer-cert "$CERTDIR/coordinator.crt" \
  --message-hex "$MSG" \
  --q 2
```

## Real-Network Stateful Runtime

The supported real-network slice is the stateful libOTe-backed simulator path
with the Beaver-triple role moved to a separate TLS-backed worker process.

This is:

- a real two-process transport over two machines;
- authenticated with mutual TLS and explicit pinned peer certificates;
- still under the current simulator / secure-kernel seam, not yet a fully split
  standalone two-party runtime for the whole protocol.

Generate pinned certificates:

```bash
./tools/mpc-libote-tls-certs.sh /tmp/mpc-libote-certs
```

Start a worker:

```bash
./tools/mpc-libote-triple-worker.sh serve \
  0.0.0.0:4446 \
  /tmp/mpc-libote-certs/worker.crt \
  /tmp/mpc-libote-certs/worker.key \
  /tmp/mpc-libote-certs/coordinator.crt
```

Run the coordinator against that worker:

```bash
./tools/mpc-simulator-libote-network.sh \
  127.0.0.1:4446 \
  /tmp/mpc-libote-certs/coordinator.crt \
  /tmp/mpc-libote-certs/coordinator.key \
  /tmp/mpc-libote-certs/worker.crt \
  setup /tmp/mpc-network-stateful stateful_only
```

The network wrapper is a thin layer over `mpc-simulator-libote.sh`; after the
environment is set, the CLI is unchanged.

You can pass a comma-separated address list to
`SHRINCS_LIBOTE_REMOTE_ADDR` or the network wrapper's first argument to shard
coordinator threads across multiple worker processes.

The TLS-backed worker transport also accepts:

```bash
export SHRINCS_LIBOTE_TLS_IO_THREADS=16
```

Unset means:

- use `std::thread::hardware_concurrency()` for the dedicated TLS Asio runtime;
- keep the runtime local to this transport path instead of sharing
  `coproto::global_io_context()`.

## Manual Build Outputs

The main MPC binaries are built under `.build/`:

- `.build/mpc_simulator_libote-l/mpc_simulator_libote`
- `.build/mpc_simulator_libote-b/mpc_simulator_libote`
- `.build/mpc_stateful_oneshot-l/mpc_stateful_oneshot`
- `.build/mpc_stateful_oneshot-b/mpc_stateful_oneshot`
- `.build/mpc_stateful_leaf_gmw-l/mpc_stateful_leaf_gmw`
- `.build/mpc_stateful_leaf_gmw-b/mpc_stateful_leaf_gmw`
- `.build/mpc_prf_msg_gmw-l/mpc_prf_msg_gmw`
- `.build/mpc_prf_msg_gmw-b/mpc_prf_msg_gmw`

If you need to rebuild them manually, stay inside `nix develop` and run:

```bash
export SHRINCS_PARAMSET=L   # or B

cmake -S tools/mpc_simulator_libote \
  -B .build/mpc_simulator_libote-${SHRINCS_PARAMSET,,} \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DSHRINCS_PARAMSET="$SHRINCS_PARAMSET" \
  -DCMAKE_PREFIX_PATH="$PWD/.deps/libote-silent"
cmake --build .build/mpc_simulator_libote-${SHRINCS_PARAMSET,,}

cmake -S tools/mpc_stateful_leaf_gmw \
  -B .build/mpc_stateful_leaf_gmw-${SHRINCS_PARAMSET,,} \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DSHRINCS_PARAMSET="$SHRINCS_PARAMSET" \
  -DCMAKE_PREFIX_PATH="$PWD/.deps/libote-silent"
cmake --build .build/mpc_stateful_leaf_gmw-${SHRINCS_PARAMSET,,}

cmake -S tools/mpc_prf_msg_gmw \
  -B .build/mpc_prf_msg_gmw-${SHRINCS_PARAMSET,,} \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DSHRINCS_PARAMSET="$SHRINCS_PARAMSET" \
  -DCMAKE_PREFIX_PATH="$PWD/.deps/libote-silent"
cmake --build .build/mpc_prf_msg_gmw-${SHRINCS_PARAMSET,,}
```

The wrapper scripts above are the preferred path.

## Main CLI

`mpc_simulator_libote` supports:

```bash
mpc_simulator_libote setup <directory> [stateful_only|full] [max_stateful_q]
mpc_simulator_libote setup <directory> [max_stateful_q]
mpc_simulator_libote inspect <directory>
mpc_simulator_libote sign <directory> <sid> <message-hex>
mpc_simulator_libote sign-stateless <directory> <sid> <message-hex>
mpc_simulator_libote verify <directory> <message-hex> <signature-hex>
mpc_simulator_libote wrong-share-burn <directory> <sid> <message-hex>
```

The `setup` mode defaults to `stateful_only`.

`max_stateful_q` is optional and defaults to `HSF + 1`. When provided, setup
persists it, `inspect` reports it, and stateful signing refuses
`q > max_stateful_q`.

Example:

```bash
./tools/mpc-simulator-libote.sh setup /tmp/mpc-sim-b stateful_only 16
```

## Useful Environment Knobs

- `SHRINCS_LIBOTE_SETUP_THREADS`
- `SHRINCS_LIBOTE_STATEFUL_Q_RANGE`
- `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE`

Unset means the current full-range path for that stage.

## Quick Stateful Smoke

Inside `nix develop`:

```bash
export SHRINCS_PARAMSET=L

./tools/mpc-simulator-libote.sh setup /tmp/mpc-stateful
./tools/mpc-simulator-libote.sh inspect /tmp/mpc-stateful
./tools/mpc-simulator-libote.sh sign \
  /tmp/mpc-stateful \
  sid-1 \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Reduced `full` Mode Smoke

Inside `nix develop`:

```bash
export SHRINCS_PARAMSET=L
export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1
export SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1

./tools/mpc-simulator-libote.sh setup /tmp/mpc-full-reduced full
./tools/mpc-simulator-libote.sh inspect /tmp/mpc-full-reduced
./tools/mpc-simulator-libote.sh sign-stateless \
  /tmp/mpc-full-reduced \
  sid-stateless-1 \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

This exercises the current backend-owned stateless signer with reduced setup
coverage.

## Full Setup / Pubkey Generation

Inside `nix develop`:

```bash
export SHRINCS_PARAMSET=L
export SHRINCS_LIBOTE_SETUP_THREADS=16
./tools/mpc-simulator-libote.sh setup /tmp/mpc-sim-full full
```

This is the long-running full setup and public-key-generation path.

## Inspect, Sign, Verify

Inspect:

```bash
./tools/mpc-simulator-libote.sh inspect /tmp/mpc-sim-full
```

Stateful sign:

```bash
./tools/mpc-simulator-libote.sh sign \
  /tmp/mpc-sim-full \
  sid-1 \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

Stateless sign from a `full` setup:

```bash
./tools/mpc-simulator-libote.sh sign-stateless \
  /tmp/mpc-sim-full \
  sid-stateless-1 \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

With no range env vars set, this is the current full-range backend-owned
stateless signing path.

The `sign-stateless` output now includes a layer-by-layer timing breakdown,
including:

- `fors_kernel_us`
- `fors_pk_from_sig_us`
- `xmss_layer0_*`
- `xmss_layer1_*`

In particular, the corrected signer exposes:

- `xmss_layer0_subtree_build_ms`
- `xmss_layer1_subtree_build_ms`

for the honest lower-subtree rebuild cost inside each XMSS layer.

At current parameters:

- `SHRINCS_L` full-range corrected `sign-stateless` is a slow fallback run
  measured in tens of minutes, dominated by
  `xmss_layer0_subtree_build_ms`;
- `SHRINCS_B` full-range corrected `sign-stateless` is currently an
  hours-scale run on a 16-core host, so use reduced setup ranges first to
  validate the path and treat unreduced `B` runs as long jobs.

An interrupted `sign-stateless` run leaves a reserved stateless session in the
directory's `party*.stateless.log` files. Later stateless signs against that
same directory will be rejected until those stateless logs are reset or a fresh
copy of the setup directory is used.
copy of the setup directory is used.

Verify:

```bash
./tools/mpc-simulator-libote.sh verify \
  /tmp/mpc-sim-full \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  <signature-hex>
```

## Fault Check

```bash
./tools/mpc-simulator-libote.sh wrong-share-burn \
  /tmp/mpc-sim-full \
  sid-bad \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Measurement Flow

Low-noise micro-bench commands:

```bash
./tools/prf-gmw-smoke.sh prf-smoke
./tools/stateful-leaf-gmw-smoke.sh leaf-smoke 1
```

One reduced benchmark pass:

```bash
export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1
export SHRINCS_LIBOTE_SETUP_THREADS=16
./tools/mpc-libote-bench.sh 1
```

The bench output includes:

- `prf_msg` phase timings and traffic;
- one offline stateful leaf batch timing split;
- setup wall-clock timings.

`./tools/mpc-libote-bench.sh` currently measures the stateful sign path only.
For the current backend-owned `full`-mode stateless timings, run the explicit
flows below.

Reduced `full`:

```bash
export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1
export SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1
export SHRINCS_LIBOTE_SETUP_THREADS=16

./tools/mpc-simulator-libote.sh setup /tmp/mpc-full-reduced full
./tools/mpc-simulator-libote.sh sign-stateless \
  /tmp/mpc-full-reduced \
  sid-stateless \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
./tools/mpc-simulator-libote.sh inspect /tmp/mpc-full-reduced
```

Unreduced `full`:

```bash
unset SHRINCS_LIBOTE_STATEFUL_Q_RANGE
unset SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE
export SHRINCS_LIBOTE_SETUP_THREADS=16

./tools/mpc-simulator-libote.sh setup /tmp/mpc-full full
./tools/mpc-simulator-libote.sh sign-stateless \
  /tmp/mpc-full \
  sid-stateless \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
./tools/mpc-simulator-libote.sh inspect /tmp/mpc-full
```
