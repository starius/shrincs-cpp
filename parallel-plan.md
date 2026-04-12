# Parallelization Plan

## Current State

Pubkey generation is not fully sequential, but it is not fully parallel either.

- The cleartext/reference setup path is mostly sequential:
  - [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:134)
  - [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:219)
  - [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:255)
- The optional libOTe setup path already has coarse parallelism across:
  - stateful `q` values in [src/libote_prf_msg_gmw.cpp](/root/shrincs-cpp/src/libote_prf_msg_gmw.cpp:791)
  - top-stateless leaf indices in [src/libote_prf_msg_gmw.cpp](/root/shrincs-cpp/src/libote_prf_msg_gmw.cpp:832)
  - worker-count control in [src/libote_prf_msg_gmw.cpp](/root/shrincs-cpp/src/libote_prf_msg_gmw.cpp:593)

The main hard limit is inside each WOTS chain: chain steps are inherently sequential because step `k+1` depends on step `k`.

- Cleartext chain cache: [src/wots_c.cpp](/root/shrincs-cpp/src/wots_c.cpp:115)
- libOTe chain cache: [src/libote_stateful_leaf_gmw.cpp](/root/shrincs-cpp/src/libote_stateful_leaf_gmw.cpp:73)

The tree/root code is also currently recursive and serial:

- XMSS: [src/xmss.cpp](/root/shrincs-cpp/src/xmss.cpp:5)
- UXMSS: [src/uxmss.cpp](/root/shrincs-cpp/src/uxmss.cpp:5)

## Approach

1. Instrument setup before changing parallel structure.

- Add coarse timers around:
  - stateful cache generation
  - top-stateless leaf generation
  - stateful leaf derivation from endpoints
  - `sf` root construction
  - stateful auth-cache generation
  - `sl` root construction
  - final public-key root hash

2. Parallelize the cleartext outer loops first.

- In [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:134), parallelize the outer `q` loop in `derive_stateful_setup_public_material(...)`.
- In [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:219), parallelize the outer top-leaf `idx` loop in `derive_top_stateless_leaves(...)`.
- Use thread-local `adrs` buffers and hash contexts.
- Keep output writes disjoint by assigning each worker fixed slices.

3. Parallelize final assembly work next.

- In [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:283), parallelize stateful leaf derivation from endpoints over `q`.
- In [src/stateful_setup.cpp](/root/shrincs-cpp/src/stateful_setup.cpp:299), parallelize auth-path generation over `q`.
- These are good early targets because each `q` writes into a non-overlapping region.

4. Rewrite tree reductions level-by-level.

- Replace the recursive `*_root_from_leaves()` implementations in:
  - [src/xmss.cpp](/root/shrincs-cpp/src/xmss.cpp:32)
  - [src/uxmss.cpp](/root/shrincs-cpp/src/uxmss.cpp:36)
- Use iterative bottom-up reductions instead.
- At each tree level, hash sibling pairs in parallel, then move to the next level.
- This is the cleanest way to parallelize `sl` and `sf` root construction.

5. Do not try to parallelize chain steps within one chain.

- That recurrence is real and should stay sequential.
- The practical parallel units are:
  - different chains
  - different `q` values
  - different top-leaf indices
  - different tree nodes at the same height

6. Improve libOTe batching before adding more threads there.

- The current libOTe path already runs separate leaf jobs in parallel, but each leaf still carries its own round structure:
  - [src/libote_stateful_leaf_gmw.cpp](/root/shrincs-cpp/src/libote_stateful_leaf_gmw.cpp:73)
- The higher-value next step is to batch multiple leaves into larger per-step libOTe jobs so OT/triple setup is amortized across more work.
- That should come before simply increasing thread count further.

7. Validate against the current setup behavior.

- Treat the current setup output as the oracle.
- Compare for bit-for-bit equality:
  - public material
  - `sf`
  - `sl`
  - final public key
  - full setup artifacts where applicable
- Test with thread counts `1`, `2`, `4`, `8`, and `16`.

## Recommended Order

1. Add instrumentation.
2. Parallelize cleartext outer loops.
3. Parallelize assembly/auth-path loops.
4. Rewrite tree reductions level-by-level.
5. Re-measure.
6. Redesign libOTe batching if setup is still dominated by per-leaf OT overhead.
