# Full Stateless MPC Plan

This plan is complete as of 2026-04-13.

## Objective

Finish the `full` mode so that both:

- setup
- stateless signing

use backend-owned MPC/secrets-share kernels for all secret-dependent work,
while keeping the `public_prf` grind outside MPC.

## Chosen Boundary

### Public outside MPC

- revealed-share commit/reveal
- `public_prf` derivation
- deterministic first-valid-`ctr` search
- digest parsing
- verifier-style recomputation of public roots from revealed signature material

### Secret-dependent work inside kernels

- FORS selected secret leaves
- FORS authentication nodes
- WOTS signature chain values
- lower-layer XMSS authentication nodes
- top-layer XMSS authentication against the setup-built public top tree

## What Landed

### 1. Stateless-signing kernel seams

The active stateless signer now goes through:

- `secure_fors_sign(...)`
- `secure_stateless_xmss_sign_layer(...)`

in [include/mpc/secure_kernels.h](./include/mpc/secure_kernels.h).

### 2. Signature-shaped outputs

The stateless kernels return only signature-visible outputs:

- FORS signature bytes
- one XMSS layer signature block at a time

The active path no longer tries to materialize or persist whole stateless
secret trees for signing.

### 3. Public recomputation between layers

The signer now advances layers publicly with:

- `FORS_C::fors_pk_from_sig(...)`
- `XMSS::xmss_pk_from_sig(...)`

inside [src/simulator.cpp](./src/simulator.cpp).

### 4. Backend-owned `full` signer

The active `sign-stateless` flow is now:

1. public commit/reveal and `public_prf` grind
2. kernel-backed FORS signature generation
3. public FORS root reconstruction
4. per-layer kernel-backed XMSS signing
5. public next-root reconstruction

### 5. Share-shaped auth material instead of public caches

The discarded design was a setup-time public FORS auth cache.

That was the wrong direction because `A=22` makes a full FORS cache
impractical.

The working design is:

- derive FORS auth material directly from the two stateless share seeds as
  signature-shaped public outputs;
- derive lower-XMSS auth material the same way;
- keep the top XMSS auth path tied to the setup-built public top tree.

### 6. No remaining cleartext fallback in the active libOTe signer

The final cleanup was removing the last libOTe
`secure_fors_sign(...) -> cleartext kernel` delegation.

The active `full` libOTe signer no longer depends on that fallback.

## Validation

Focused simulator correctness slice passed:

- `MPCSetupTest.*`
- `MPCSimulatorTest.SetupAndStatefulSignProduceStandardSignatures`
- `MPCSimulatorTest.FullSetupAndStatelessSignProduceStandardSignatures`
- `MPCPersistenceTest.SaveLoadSimulatorSetupRoundTrip`

libOTe validation passed for:

- reduced `full` setup/sign/verify
- unreduced `full` setup/sign/verify

## Current Measurements

### Reduced `full`

With:

- `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1`
- `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1`
- `SHRINCS_LIBOTE_SETUP_THREADS=16`

Results:

- `setup_total_ms=17778`
- `fors_grind_ms=1823`
- `fors_auth_build_ms=0`
- `xmss_ht_ms=17943`
- `stateless_sign_total_ms=19767`
- `valid=true`

### Unreduced `full`

With:

- `SHRINCS_LIBOTE_SETUP_THREADS=16`
- no range shortcuts

Results:

- `stateful_wots_ms=147247`
- `top_stateless_wots_ms=2851537`
- `setup_total_ms=2998797`
- `fors_grind_ms=2940`
- `fors_auth_build_ms=0`
- `xmss_ht_ms=20233`
- `stateless_sign_total_ms=23174`
- `valid=true`

## Outcome

This plan is done:

- `full` setup has been run without reduced-range shortcuts;
- `sign-stateless` uses secure kernels for all secret-dependent stateless work;
- the grind loop remains outside MPC;
- the libOTe CLI path verifies successfully end to end;
- the reported `full` stateless signing time is now a real backend-owned number
  under the chosen public-grind design.

## Continue In

The next continuation file is
[full-mode-followup-plan.md](./full-mode-followup-plan.md).
