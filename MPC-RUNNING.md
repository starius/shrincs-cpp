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

Stateful leaf smoke:

```bash
cd /root/shrincs-cpp
./.build/mpc_stateful_leaf_gmw/mpc_stateful_leaf_gmw leaf-smoke 1
```
