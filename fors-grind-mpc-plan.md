# FORS Grind Plan

## Objective

Add a full stateless-capable mode without putting the FORS grind loop inside
MPC.

The design direction is fixed:

- keep the current `prf_msg(...)` formula;
- replace secret `sk_prf` in the stateless grind loop with a jointly derived
  per-signature public replacement;
- keep the current stateless verifier format unchanged.

This plan is for two concrete outcomes:

1. implement and measure the new mode locally;
2. prepare the material for a public issue proposing the change.

## Target Modes

The repo should support two explicit modes.

### `stateful_only`

This is the current fast mode:

- setup builds the stateful cache and derives dummy `sl`;
- stateful signing works as it does now;
- no real stateless setup/signing path is required.

### `full`

This is the new mode to implement:

- setup builds the real top-stateless layer and real `PK.sl`;
- stateless signing is enabled;
- the stateless FORS grind uses the jointly derived per-signature public
  replacement for `sk_prf`;
- stateful signing continues to work.

The chosen mode must be:

- explicit in configuration;
- persisted with setup artifacts;
- shown by `inspect`;
- enforced so a `stateful_only` setup cannot be used for `full` signing.

## Current Problem

The current stateless FORS path does:

1. for trial counter `ctr`, compute candidate `R` with
   `prf_msg(sk_prf, pk_seed, opt_rand, message, true, ctr, ...)`;
2. hash `(R, pk_seed, pk_root, message)` into the FORS digest;
3. parse `K` indices of `A` bits each;
4. accept only if `indices[K - 1] == 0`;
5. otherwise increment `ctr` and repeat.

Code references:

- [src/fors_c.cpp](/root/shrincs-cpp/src/fors_c.cpp)
- [src/shrincs.cpp](/root/shrincs-cpp/src/shrincs.cpp)
- [src/hash.cpp](/root/shrincs-cpp/src/hash.cpp)

Important facts:

- `ctr` affects only candidate `R`;
- one trial costs one `prf_msg(...)` evaluation plus public digest/parse/check;
- acceptance probability is `2^-A = 2^-22`;
- expected trial count is about `2^22 = 4,194,304`.

That is incompatible with an MPC design where each trial would require secret
work.

## Chosen Design

For stateless signing in `full` mode:

1. each signer samples a fresh per-signature secret component;
2. each signer commits to its component;
3. both reveal;
4. derive:
   `public_prf = flip_bit(H_tagged("shrincs-fors-public-prf/v1",`
   `share_a XOR share_b))`;
5. run the current `prf_msg(...)` formula unchanged except that `public_prf`
   replaces secret `sk_prf`;
6. both run the same deterministic first-valid-`ctr` search;
7. both bind the resulting values into the inter-signer transcript;
8. continue with the existing public FORS/XMSS signing flow.

The bit flip is only a convention so the derived value is not literally the
raw tagged hash output. It is not the main security property. The main
property is commit-reveal on fresh per-signature inputs.

## Safety Requirements

This plan assumes the following rules and treats them as mandatory.

### 1. Fresh per-signature inputs

The revealed inputs must be fresh for every stateless signing session.

Reason:

- reusing one long-lived revealed replacement for `sk_prf` would make the
  candidate stream predictable for every future message;
- fresh per-signature values limit exposure to one session.

### 2. Commit-reveal before use

Both parties must commit before either reveal is accepted.

Reason:

- this prevents straightforward last-mover bias of the derived `public_prf`.

### 3. First-valid-`ctr`

Both parties must stop at the first valid `ctr`.

Reason:

- once the candidate stream is public, allowing continued search would create
  unnecessary biasing freedom.

### 4. Transcript binding

The inter-signer transcript must bind:

- both commitments;
- both revealed inputs;
- derived `public_prf`;
- accepted `ctr`;
- accepted `R`;
- resulting digest;
- parsed FORS indices.

Reason:

- both signers need one deterministic agreement point before finalizing the
  signature or state.

### 5. Burn on post-reveal abort

If a session aborts after reveal or after any stateless secret material may
have been released, burn that session.

Reason:

- this matches the existing conservative handling of bad post-reservation
  sessions.

## Verifier-Compatibility Basis

The current stateless verifier does not check that `R` came from secret
`sk_prf`. It recomputes the digest from the supplied `R`, `pk_seed`,
`pk_root`, and message, then verifies the FORS/XMSS material under that
digest.

That means this design stays verifier-compatible if:

- the signature still carries the usual `R`;
- the digest rule stays unchanged;
- the rest of the stateless signature stays unchanged.

This plan does not rely on any verifier-visible format change.

## Implementation Plan

### Phase 1: add full-mode configuration

Introduce an explicit setup/signing mode, for example:

- `stateful_only`
- `full`

Wire it through:

- simulator setup;
- persistence;
- inspect output;
- CLI entry points;
- any helper scripts that need to select a mode.

The mode must be stored in persisted setup state.

### Phase 2: restore real top-stateless setup behind `full`

When mode is `full`:

- call the real top-stateless leaf path;
- assemble real `PK.sl`;
- persist the real top-stateless public artifacts;
- keep the current fast dummy-`sl` path only for `stateful_only`.

This should reuse the existing real top-stateless code that is still present
in the tree.

### Phase 3: factor stateless FORS grind into a mode-specific helper

Split the current stateless signing path so the grind logic is isolated.

Target helpers:

- current internal helper for secret-`sk_prf` grind behavior;
- new helper for the jointly derived `public_prf` behavior.

The rest of stateless signing should stay shared:

- digest parsing;
- FORS signing;
- hypertree XMSS signing;
- verification.

### Phase 4: implement revealed-share `public_prf`

Add a deterministic helper that:

1. accepts `share_a`, `share_b`;
2. XORs them;
3. hashes with domain separation;
4. flips one fixed bit;
5. returns the `N`-byte `public_prf`.

Add transcript helpers for:

- commitments;
- reveals;
- derived `public_prf`.

### Phase 5: implement deterministic public grind

In `full` mode stateless signing:

1. sample fresh per-signature shares;
2. commit and reveal;
3. derive `public_prf`;
4. run the current `prf_msg(...)` candidate generation with `public_prf`;
5. search deterministically for the first valid `ctr`;
6. bind the accepted result into the inter-signer transcript;
7. continue with existing FORS/XMSS signing.

No MPC call should remain inside the `ctr` loop.

### Phase 6: tests

Add tests for:

- deterministic equality of the two-party derived `public_prf`;
- commit/reveal mismatch rejection;
- transcript mismatch rejection;
- first-valid-`ctr` determinism;
- stateless sign/verify success in `full` mode;
- setup mode persistence and enforcement;
- rejection when trying stateless signing from a `stateful_only` setup.

### Phase 7: tooling

Update the local CLI/tools so the mode is easy to run explicitly.

At minimum:

- `setup` must accept or read the mode;
- `inspect` must report the mode;
- the run instructions should document both modes;
- the benchmark flow should be able to measure both modes separately.

## Measurement Plan

We need numbers for both setup and stateless signing.

### Setup metrics

Measure separately for `stateful_only` and `full`:

- `sample_secret_shares_ms`
- `commitment_check_ms`
- `stateful_wots_ms`
- `top_stateless_wots_ms`
- `public_sl_ms` or equivalent dummy-`sl` metric
- `public_assembly_ms`
- `setup_total_ms`

Expected comparison:

- `stateful_only` stays close to the current fast baseline;
- `full` adds back the real top-stateless setup cost.

### Stateless-sign metrics

For `full` mode, add:

- `grind_commit_reveal_ms`
- `public_prf_derivation_ms`
- `fors_grind_iterations`
- `fors_grind_ms`
- `fors_auth_build_ms`
- `xmss_ht_ms`
- `stateless_sign_total_ms`

Also record:

- accepted `ctr`;
- whether first-valid-`ctr` agreement succeeded immediately;
- transcript hash or equivalent agreement identifier.

### MPC relevance estimate

Report the old and new secret work story explicitly.

Old stateless design estimate:

- about `2^22` candidate trials;
- one secret `prf_msg`-style derivation per trial.

New design estimate:

- zero MPC calls in the grind loop;
- only public work in the `ctr` search;
- secret work shifts to one commit-reveal round for the fresh per-signature
  shares, plus whatever stateless secret material remains outside the grind.

### Benchmark matrix

Run and report:

1. reduced `full` setup;
2. full `full` setup;
3. repeated `full` stateless signing on a fixed message set;
4. existing `stateful_only` setup/sign as the baseline comparator.

The public issue should cite:

- setup overhead of enabling `full`;
- stateless signing time with the new grind;
- the avoided secret-work estimate from moving the grind loop out of MPC.

## Deliverables

### Local

- configurable `stateful_only` and `full` modes;
- real top-stateless setup in `full`;
- stateless signing in `full` using the jointly derived `public_prf`;
- benchmark numbers for setup and stateless signing.

### Public issue

The issue should present:

1. the current stateless grind bottleneck;
2. why it is hostile to MPC;
3. the revealed-share replacement for `sk_prf`;
4. the safety conditions above;
5. the measured setup and stateless-sign numbers.

## Next Task Order

1. add mode configuration and persistence;
2. restore real top-stateless setup for `full`;
3. instrument stateless signing;
4. implement the revealed-share `public_prf` path;
5. benchmark `stateful_only` versus `full`;
6. write the public issue from the measured results.
