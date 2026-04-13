# Full Mode Follow-Up Plan

## Current Status

The stateless-side WOTS-start XOR conversion is now complete.

`full` mode now does all of the following under the chosen verifier-compatible
share-start/share-seed model:

- top-stateless setup derives `PK.sl` from the share-start path;
- stateless FORS secret-side material derives from the two stateless share
  seeds;
- stateless XMSS secret-side material derives from the same share-start path;
- the active `full` path no longer uses `combined.stateless_sk_seed` as the
  semantic source of truth.

The focused simulator correctness slice is green, and reduced libOTe
`full`-mode setup plus `sign-stateless` now pass with verification.

## Objective

The next branch should stop being about correctness conversion and become about
measurement and cost.

The immediate goal is:

- produce a defensible PoC timing story for `stateful_only` versus `full`;
- understand where `full` mode is still expensive;
- decide whether any more protocol work is needed before CI.

## Remaining Work

### 1. Measure full-range `full` if practical

Run at least one wider libOTe `full` setup/sign pass beyond the current
reduced-range validation if the runtime is still practical.

Minimum useful output:

- `setup_total_ms`
- `top_stateless_wots_ms`
- `fors_grind_ms`
- `fors_auth_build_ms`
- `xmss_ht_ms`
- `stateless_sign_total_ms`

### 2. Add a dedicated stateless benchmark path

`tools/mpc-libote-bench.sh` currently benchmarks the stateful sign path only.

Add a dedicated runner or script flow for `full` mode that captures:

- reduced `setup full`
- reduced `sign-stateless`
- verification
- inspect output

without requiring ad hoc manual command sequences.

### 3. Optimize the current hot spot only if needed

The current reduced `full` measurements show that `fors_auth_build_ms` is still
the dominant stateless cost, not the public grind loop.

If the full-range `full` run is too slow, optimize in this order:

1. `fors_auth_build_ms`
2. top-stateless offline setup cost
3. only then smaller setup/sign plumbing overheads

### 4. Delay CI until the timing story is settled

Once the `full` timing story is stable enough for the PoC claim, then decide
how much CI and developer-UX work is worth doing.

Until then:

- keep the repo runnable entirely under `nix develop`;
- keep the quick reduced-range validation knobs;
- treat CI as follow-on work, not the current branch goal.

## Success Criteria

This follow-up plan is done when:

- the branch has at least one current `stateful_only` baseline timing;
- the branch has at least one current reduced `full` timing;
- if practical, the branch has one broader `full` timing;
- the dominant remaining stateless cost is identified clearly enough to guide
  the next optimization branch;
- the repo can explain the current PoC honestly without relying on stale plan
  text.
