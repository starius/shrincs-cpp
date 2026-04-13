# Full Mode Follow-Up Plan

## Current Status

The correctness-conversion branch is done.

`full` mode now does all of the following under the chosen verifier-compatible
share-start/share-seed model:

- setup builds the stateful cache through the libOTe setup kernels;
- setup builds the top-stateless public layer through the libOTe setup kernels;
- `sign-stateless` uses backend-owned secret-side kernels end to end;
- the public-coin `public_prf` grind stays outside MPC by design.

Current measured reference points:

- `stateful_only` baseline:
  - `setup_total_ms=150091`
  - first stateful sign wall-clock about `91 ms`
- reduced `full`:
  - `setup_total_ms=17778`
  - `stateless_sign_total_ms=20477`
  - `valid=true`
- unreduced `full`:
  - `setup_total_ms=2998797`
  - `stateless_sign_total_ms=20939`
  - `valid=true`

Instrumented stateless-sign runs now show the shape of that sign cost:

- FORS is negligible once the share-derived signature-shaped auth design is in
  place;
- the dominant sign cost is the pair of selected XMSS/WOTS leaf kernels, one
  per layer;
- each layer is roughly:
  - `~40-60 ms` of `prf_msg`
  - `~8.6-8.9 s` of selected-leaf kernel work
  - about `0.1 s` of leaf-kernel circuit eval inside that total.

## Objective

The next branch should stop being about correctness and become about
measurement and cost.

The immediate goal is:

- produce a defensible PoC timing story for `stateful_only` versus `full`;
- package the current measurement flow so it is not ad hoc;
- decide whether any optimization work is needed before CI.

## Remaining Work

### 1. Add a dedicated stateless benchmark path

`tools/mpc-libote-bench.sh` still measures the stateful sign path only.

Add a dedicated runner or script flow for `full` mode that captures:

- reduced `setup full`
- reduced `sign-stateless`
- verification
- unreduced `setup full`
- unreduced `sign-stateless`
- verification

without requiring manual command sequences.

### 2. Make the timing story repeatable

Run enough reduced and unreduced passes to separate:

- cold versus warm behavior;
- setup versus sign costs;
- stable costs versus one-off rebuild noise.

Minimum useful metrics:

- `stateful_wots_ms`
- `top_stateless_wots_ms`
- `fors_grind_ms`
- `xmss_ht_ms`
- `stateless_sign_total_ms`
- end-to-end wall-clock

### 3. Optimize only if the PoC story needs it

The current dominant costs are:

1. `top_stateless_wots_ms` for unreduced `full` setup
2. the two selected XMSS/WOTS leaf kernels inside `xmss_ht_ms`

`fors_auth_build_ms` is no longer a hot spot after moving to
signature-shaped share-derived auth material.

If the PoC can already make its point with the current numbers, prefer moving
to measurement packaging instead of more protocol work.

### 4. Delay CI until the timing story is settled

Once the `full` timing story is stable enough for the PoC claim, then decide
how much CI and developer-UX work is worth doing.

Until then:

- keep the repo runnable entirely under `nix develop`;
- keep the reduced-range validation knobs;
- treat CI as follow-on work, not the current branch goal.

## Success Criteria

This follow-up plan is done when:

- the branch has a repeatable `stateful_only` baseline timing;
- the branch has a repeatable reduced `full` timing;
- the branch has a repeatable unreduced `full` timing;
- the repo has a non-ad-hoc stateless benchmark path;
- it is clear whether performance work or CI is the next better investment.
