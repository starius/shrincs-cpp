# Full Stateless MPC Plan

## Objective

Finish the `full` mode so that both:

- setup
- stateless signing

use real MPC for all secret-dependent work.

## Explicit Non-Goal

Do **not** put the FORS grind loop inside MPC.

That optimization is already the chosen design:

- commit to fresh per-signature shares;
- reveal them;
- derive `public_prf`;
- run the `ctr` search publicly and deterministically;
- only the remaining secret-dependent stateless signing work goes through MPC.

The target is therefore:

- public grind;
- MPC-backed FORS signing material;
- MPC-backed XMSS/WOTS signing material.

## Current Status

### Already Done

- `full` setup can build the stateful and top-stateless public structure through
  the libOTe setup kernels.
- the active `full` semantics now use the verifier-compatible
  share-start/share-seed model.
- reduced `full` setup plus `sign-stateless` verify successfully.

### Still Not Done

The current `sign-stateless` path is still a local simulator path in
[src/simulator.cpp](./src/simulator.cpp):

- it has both stateless shares in one process;
- it derives FORS secret-side material locally from those shares;
- it derives XMSS/WOTS secret-side material locally from those shares.

So setup is on the right track, but stateless signing is not yet fully MPC.

## Design Boundary

The correct boundary is:

### Public outside MPC

- revealed-share commit/reveal
- `public_prf` derivation
- deterministic first-valid-`ctr` search
- digest parsing
- verifier-style recomputation of public roots from revealed signature material

### MPC inside kernels

- FORS selected secret leaves
- FORS authentication nodes
- WOTS signature chain values
- any XMSS authentication nodes that still depend on secret-derived trees

## Plan

### 1. Add stateless-signing kernel seams

Extend [include/mpc/secure_kernels.h](./include/mpc/secure_kernels.h) with
dedicated stateless-signing entry points.

Minimum useful seams:

- `secure_fors_sign(...)`
- `secure_stateless_xmss_sign_layer(...)`

The interface should be narrow and return only signature-visible outputs.

## 2. Keep the outputs signature-shaped

Do not return full secret trees or caches from the new stateless kernels.

Preferred outputs:

- FORS signature bytes for the selected indices
- one XMSS layer signature block at a time:
  - WOTS signature
  - authentication path

This keeps the kernel boundary aligned with what the final signature reveals
anyway.

### 3. Reconstruct public next-layer roots locally

After each kernel call, derive the next public message/root outside MPC using
existing public helpers:

- `FORS_C::fors_pk_from_sig(...)`
- `XMSS::xmss_pk_from_sig(...)`

This avoids pushing public recomputation into the MPC kernels and avoids
materializing whole trees just to advance to the next layer.

### 4. Implement a cleartext stateless kernel backend first

Before touching libOTe, add cleartext implementations of the new stateless
kernels inside [src/secure_kernels.cpp](./src/secure_kernels.cpp).

Purpose:

- preserve a simple correctness oracle;
- let the simulator tests move to the new seam first;
- keep libOTe work focused on the MPC backend rather than mixed seam/debug
  work.

### 5. Rewire `simulate_local_stateless_sign(...)`

Add a kernel-backed overload, for example:

- `simulate_local_stateless_sign(..., SecureKernels&)`

Then move the active signing flow to:

1. public commit/reveal and `public_prf` grind
2. kernel-backed FORS signature generation
3. public reconstruction of the FORS public key
4. per-layer kernel-backed XMSS signature generation
5. public reconstruction of the next XMSS root

The current share-local secret derivation path should stop being the active
path once this is wired.

### 6. Make the libOTe CLI use the kernel-backed signer

Right now [tools/mpc_simulator_libote/main.cpp](./tools/mpc_simulator_libote/main.cpp)
still calls the share-local stateless signer.

Change it so the libOTe CLI:

- constructs the libOTe kernels;
- calls the kernel-backed stateless signer path;
- measures the resulting MPC-backed sign flow.

### 7. Implement libOTe FORS signing kernels

This is the first real missing MPC signing block.

The libOTe FORS kernel should:

- accept the two stateless share seeds;
- derive the selected secret leaves under share semantics;
- derive the needed auth nodes;
- reveal only the FORS signature bytes.

The public grind result (`R`, digest, indices, `ctr`) stays outside MPC.

### 8. Implement libOTe XMSS/WOTS signing kernels

For each hypertree layer, the libOTe XMSS kernel should:

- derive the selected WOTS starts from the stateless share seeds;
- produce the WOTS signature values;
- derive the needed auth path for the selected leaf;
- reveal only the XMSS signature block for that layer.

For the top layer, reuse the already-built public top-stateless structure where
possible. For lower layers, keep the secret-dependent tree work inside the MPC
kernel.

### 9. Update tests around the new seam

Add or update tests for:

- kernel-backed `full` stateless sign/verify success
- cleartext and libOTe kernel agreement on public outputs
- rejection behavior and transcript binding still working
- `sign-stateless` no longer depending on the direct share-local path in the
  libOTe CLI

### 10. Re-measure after the new path is active

Once the kernel-backed stateless signer is live, measure:

- reduced `full` setup
- reduced `full` `sign-stateless`
- full-range `stateful_only` baseline
- broader `full` runs if practical

Important metrics:

- `fors_grind_ms`
- `fors_auth_build_ms`
- `xmss_ht_ms`
- `stateless_sign_total_ms`

At that point the `full` sign number will finally mean “fully MPC stateless
sign,” under the chosen public-grind design.

## Success Criteria

This plan is done when all of the following are true:

- `full` setup is run without reduced-range shortcuts;
- `sign-stateless` uses secure kernels for all secret-dependent stateless work;
- the grind loop remains outside MPC;
- the libOTe CLI path verifies successfully end to end;
- the reported `full` stateless signing time is a real MPC-backed number.
