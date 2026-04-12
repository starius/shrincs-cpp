# MPC Running

This file is for the libOTe-backed MPC tooling in this repository. It is
separate from [README.md](/root/shrincs-cpp/README.md), which documents the
non-MPC library workflow.

## Current Build Outputs

The main locally built MPC binaries are:

- [mpc_simulator_libote](/root/shrincs-cpp/.build/mpc_simulator_libote/mpc_simulator_libote)
- [mpc_stateful_leaf_gmw](/root/shrincs-cpp/.build/mpc_stateful_leaf_gmw/mpc_stateful_leaf_gmw)
- [mpc_prf_msg_gmw](/root/shrincs-cpp/.build/mpc_prf_msg_gmw/mpc_prf_msg_gmw)

The pinned dependency trees used by those binaries are:

- libOTe sources: `/root/shrincs-cpp/.sources/libOTe`
- liboqs sources: `/root/shrincs-cpp/.sources/liboqs`
- local silent libOTe install: `/root/shrincs-cpp/.deps/libote-silent`

## Build Steps

If the pinned sources are missing:

```bash
cd /root/shrincs-cpp
./tools/fetch-mpc-sources.sh
```

If the local silent libOTe install is missing:

```bash
cd /root/shrincs-cpp
./tools/bootstrap-libote-silent.sh
```

To build the main MPC binaries:

```bash
cd /root/shrincs-cpp

cmake -S tools/mpc_simulator_libote \
  -B .build/mpc_simulator_libote \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH='/root/shrincs-cpp/.deps/libote-silent'
cmake --build .build/mpc_simulator_libote

cmake -S tools/mpc_stateful_leaf_gmw \
  -B .build/mpc_stateful_leaf_gmw \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH='/root/shrincs-cpp/.deps/libote-silent'
cmake --build .build/mpc_stateful_leaf_gmw

cmake -S tools/mpc_prf_msg_gmw \
  -B .build/mpc_prf_msg_gmw \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH='/root/shrincs-cpp/.deps/libote-silent'
cmake --build .build/mpc_prf_msg_gmw
```

## Main CLI

The primary operator-facing binary is:

- [mpc_simulator_libote](/root/shrincs-cpp/.build/mpc_simulator_libote/mpc_simulator_libote)

Its supported commands are:

```bash
mpc_simulator_libote setup <directory>
mpc_simulator_libote inspect <directory>
mpc_simulator_libote sign <directory> <sid> <message-hex>
mpc_simulator_libote verify <directory> <message-hex> <signature-hex>
mpc_simulator_libote wrong-share-burn <directory> <sid> <message-hex>
```

## Useful Environment Knobs

- `SHRINCS_LIBOTE_SETUP_THREADS`
- `SHRINCS_LIBOTE_STATEFUL_Q_RANGE`
- `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE`

Unset means the current full real-MPC setup path.

## Quick Reduced-Range Smoke

```bash
cd /root/shrincs-cpp
export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1
export SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1

./.build/mpc_simulator_libote/mpc_simulator_libote setup /tmp/mpc-sim-test
./.build/mpc_simulator_libote/mpc_simulator_libote inspect /tmp/mpc-sim-test
```

## Full Setup / Pubkey Generation

```bash
cd /root/shrincs-cpp
export SHRINCS_LIBOTE_SETUP_THREADS=16

./.build/mpc_simulator_libote/mpc_simulator_libote setup /tmp/mpc-sim-full
```

This is the long-running command that performs the full setup and public-key
generation path.

## Inspect, Sign, Verify

Inspect a saved setup:

```bash
./.build/mpc_simulator_libote/mpc_simulator_libote inspect /tmp/mpc-sim-full
```

Sign a 32-byte message encoded as hex:

```bash
./.build/mpc_simulator_libote/mpc_simulator_libote sign \
  /tmp/mpc-sim-full \
  sid-1 \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

Verify a produced signature:

```bash
./.build/mpc_simulator_libote/mpc_simulator_libote verify \
  /tmp/mpc-sim-full \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  <signature-hex>
```

## Fault Check

```bash
./.build/mpc_simulator_libote/mpc_simulator_libote wrong-share-burn \
  /tmp/mpc-sim-full \
  sid-bad \
  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
```

## Helper Binaries

PRF smoke:

```bash
cd /root/shrincs-cpp
./.build/mpc_prf_msg_gmw/mpc_prf_msg_gmw prf-smoke
```

This prints the online `prf_msg` split for one MPC SHA batch:

- `base_ot_ms`: `DefaultBaseOT` setup time
- `triple_ot_expand_ms`: silent triple expansion time after base OTs are set
- `triple_materialize_ms`: local conversion and triple-correlation checks
- `triple_generation_ms`: total triple-generation block time
- `circuit_eval_ms`: GMW SHA circuit evaluation time
- matching byte counters for base OT, triple OT, and total traffic

Stateful leaf smoke:

```bash
cd /root/shrincs-cpp
./.build/mpc_stateful_leaf_gmw/mpc_stateful_leaf_gmw leaf-smoke 1
```

This prints the offline WOTS leaf split for one stateful leaf `q=1`:

- `step1_*`, `step2_*`, `step3_*`: per-hash-step timings and byte counters
- aggregate `base_ot_ms`, `triple_ot_expand_ms`,
  `triple_materialize_ms`, `triple_generation_ms`, `circuit_eval_ms`
- aggregate traffic over all three leaf steps

## Measurement Flow

To rebuild the measurement binaries in `Release` and run the low-noise
timing commands:

```bash
cd /root/shrincs-cpp

cmake -S tools/mpc_prf_msg_gmw \
  -B .build/mpc_prf_msg_gmw \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH='/root/shrincs-cpp/.deps/libote-silent'
cmake --build .build/mpc_prf_msg_gmw

cmake -S tools/mpc_stateful_leaf_gmw \
  -B .build/mpc_stateful_leaf_gmw \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH='/root/shrincs-cpp/.deps/libote-silent'
cmake --build .build/mpc_stateful_leaf_gmw

./.build/mpc_prf_msg_gmw/mpc_prf_msg_gmw prf-smoke
./.build/mpc_stateful_leaf_gmw/mpc_stateful_leaf_gmw leaf-smoke 1
```

To rebuild all measurement tools and collect one reduced benchmark pass:

```bash
cd /root/shrincs-cpp
export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1
export SHRINCS_LIBOTE_SETUP_THREADS=16
./tools/mpc-libote-bench.sh 1
```

The benchmark output includes the same phase split for `prf_msg` and one
offline stateful leaf batch, plus reduced setup/sign wall-clock timings.
