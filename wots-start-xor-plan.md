# WOTS Start XOR Plan

## Current Decision

The design choice is now fixed:

- preserve verifier compatibility;
- do not preserve exact internal `sk_seed` semantics for the stateless layer;
- extend the same WOTS-start XOR boundary already used by the stateful setup
  path to the `full` stateless-capable path.

In other words, `full` should become "full" in the PoC sense by using the
share-start model consistently across setup and signing, not by recovering the
old combined-seed semantics internally.

## Why This Is The Right Target

The current branch already uses WOTS-start XOR semantics successfully on the
stateful side:

- each party derives its local WOTS chain-start share;
- the effective chain start is the XOR of the two shares;
- MPC advances the shared hash chain from that point;
- the public tree material is built from the opened endpoints.

That change is not verifier-visible. It moved the secret-sharing boundary to
the place that actually matters operationally.

The remaining mismatch is only in `full` mode:

- top-stateless setup still derives the top leaves from recombined
  `combined.stateless_sk_seed`;
- stateless signing still uses `combined.stateless_sk_seed` for FORS and XMSS
  secret-side work.

That was a temporary coherence fix after the first stateless implementation,
but it is no longer the chosen design direction.

## Current Status

### Already Done

The following parts of the original WOTS-start XOR refactor are already in the
tree:

- explicit WOTS-start share material in the protocol types;
- deterministic local start-share derivation helpers;
- cleartext/reference paths that can build from direct chain starts;
- stateful setup using direct shared starts;
- libOTe stateful leaf generation starting from shared starts instead of a
  seed-derived start round.

### Not Done Yet

The following pieces still use the temporary combined-seed semantics:

- `full`-mode top-stateless setup / `PK.sl`;
- `full`-mode stateless secret-side signing path;
- the associated tests and measurements for the share-start stateless path.

That is the remaining work needed to make `full` actually follow the chosen
WOTS-start XOR design.

## Goal

Make `full` mode internally consistent with the stateful path by switching the
entire stateless side from combined-seed semantics to WOTS-start XOR semantics,
while keeping:

- signature format unchanged;
- public key format unchanged;
- verifier behavior unchanged;
- the public-coin `public_prf` FORS grind design unchanged.

## Scope

This remaining plan applies to the stateless-capable `full` path only:

- top-stateless WOTS leaf generation for `PK.sl`;
- stateless FORS secret-side leaf generation;
- stateless XMSS secret-side signing and root derivation.

It does not change:

- online `prf_msg`;
- verifier logic;
- stateful signing interfaces;
- the public `R`, digest, FORS index, or XMSS verification rules.

## Key Consequence

After this decision, the current combined-seed stateless helper path is no
longer a target behavior to preserve.

That means:

- the current `derive_top_stateless_leaves(...)` path is transitional;
- any remaining `combined.stateless_sk_seed` use in the `full` stateless signer
  should be treated as refactor debt to remove;
- correctness should be judged by public-key and signature verification, not by
  equivalence to the old seed-derived internal state.

## Remaining Implementation Plan

### 1. Make the decision explicit in the code comments and tests

Add one short clarifying comment near the current temporary `full`-mode
top-stateless path and update any plan/docs/tests that still imply the final
goal is exact `sk_seed` semantic recovery.

Outcome:

- the codebase no longer points future work toward the wrong target.

### 2. Promote the share-start top-stateless path to the `full`-mode source of truth

Replace the current `full`-mode setup path that calls:

- `derive_top_stateless_leaves(combined.stateless_sk_seed, pk_seed)`

with the share-start path:

- derive party-local top-stateless chain-start shares;
- XOR them into the effective starts;
- hash from those starts to top-stateless endpoints;
- build public top leaves and `PK.sl` from those endpoints.

This can reuse the existing chain-start machinery already in:

- `derive_wots_start_share_batch(...)`
- `derive_top_stateless_leaves_from_share_seeds(...)`
- `secure_top_xmss_leaf_batch(...)`

But the semantic source of truth must become the share-start path, not the
combined-seed path.

### 3. Make stateless FORS signing consume the same secret boundary

The stateless signer currently calls:

- `FORS_C::fors_sign_from_parts(combined.stateless_sk_seed, ...)`

That must be refactored so the FORS secret-side work is generated from the
chosen share-start/XOR semantics instead of recombining one stateless seed.

Required outcome:

- the FORS auth material remains verifier-compatible;
- the stateless secret-side derivation uses the same boundary as setup.

### 4. Make stateless XMSS signing use share-start semantics too

The stateless signer currently still calls:

- `XMSS::xmss_sign(combined.stateless_sk_seed, ...)`
- `XMSS::xmss_root(combined.stateless_sk_seed, ...)`

Those calls must be replaced by helpers that operate from the derived shared
top-stateless starts / leaves rather than from a recombined seed.

This is the most important coherence step:

- setup must build `PK.sl` from the same stateless internal semantics that the
  signer uses when producing the hypertree XMSS signatures.

### 5. Refactor the stateless secret-side helpers around direct starts

Introduce direct-start or direct-leaf helpers for the stateless side so that
the signer no longer depends on the seed-based convenience functions.

Likely shape:

- FORS helper(s) that build secret-side auth material from direct shares or
  direct starts;
- XMSS helper(s) that sign / treehash from direct starts or direct leaves;
- keep the existing seed-based helpers for cleartext reference code where
  useful, but stop using them as the `full`-mode source of truth.

### 6. Keep persistence minimal

Do not add durable persisted stateless secret caches unless they are truly
needed.

Preferred direction:

- setup persists the public stateless artifacts already needed for `PK.sl`;
- stateless signing derives its required secret-side material on demand from
  the party shares already stored in the setup state.

The PoC goal is coherence and demonstrability first, not maximal stateless
signing speed.

### 7. Update tests to assert public behavior, not old internal semantics

Add or update tests for:

- `full` setup produces a valid `PK.sl` under the share-start path;
- `sign-stateless` still verifies from a `full` setup;
- mode persistence/enforcement still works;
- the old temporary combined-seed path is no longer used by the active `full`
  flow.

The tests should treat verifier success and internal path consistency as the
correctness target.

### 8. Measure both reduced and full paths again

After the stateless side is converted:

- re-run reduced `full` setup;
- re-run reduced `sign-stateless`;
- re-run at least one full-range `stateful_only` baseline for comparison;
- if practical, run one full-range `full` setup/sign pass too.

Record:

- `top_stateless_wots_ms`
- `setup_total_ms`
- `fors_grind_ms`
- `fors_auth_build_ms`
- `xmss_ht_ms`
- `stateless_sign_total_ms`

## Execution Order

Recommended order:

1. switch `full`-mode top-stateless setup to the share-start source of truth;
2. refactor stateless XMSS helpers away from combined-seed calls;
3. refactor stateless FORS secret-side helpers away from combined-seed calls;
4. wire the `full` stateless signer to those new helpers;
5. update tests;
6. re-measure reduced flows;
7. run one broader validation pass.

## Main Risk

The main risk is no longer conceptual. The direction is chosen.

The main risk is internal consistency across three places:

- top-stateless setup;
- stateless FORS secret-side generation;
- stateless XMSS secret-side generation.

If one of those still silently uses `combined.stateless_sk_seed` while the
others move to share-start semantics, `full` mode will become internally
incoherent.

## Success Criteria

This plan is successful if all of the following are true:

- `full` mode no longer depends on `combined.stateless_sk_seed` for its active
  top-stateless setup or stateless signing path;
- `full` setup builds `PK.sl` from the share-start/XOR semantics;
- `sign-stateless` remains verifier-compatible and passes verification;
- the active `full` path uses the same stateless internal semantics in setup
  and signing;
- the resulting behavior is documented as the PoC's intended design.
