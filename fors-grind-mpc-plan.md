# FORS Grind MPC-Friendly Plan

## Goal

Make the stateless signing path practical for MPC by removing the secret
dependency from the FORS grind loop, so the expensive grind can run outside
MPC.

This work has two deliverables:

1. a local prototype with measurements;
2. a public issue that justifies the change and reports the numbers.

## Current Behavior

The current stateless signer does this:

1. for a trial counter `ctr`, compute a candidate `R` inside
   `fors_grind(...)` by calling `prf_msg(sk_prf, ..., ctr)`;
2. hash `(R, pk_seed, pk_root, message)` to a 32-byte FORS digest;
3. parse `K` FORS indices of `A` bits each;
4. accept only digests with `indices[K - 1] == 0`;
5. repeat over `ctr` until that happens.

Code references:

- `src/fors_c.cpp`: `fors_grind(...)`, `fors_sign(...)`
- `src/shrincs.cpp`: `shrincs_sign_stateless(...)`
- `src/shrincs.cpp`: `shrincs_verify_stateless(...)`
- `include/constants.h`: `A=22`, `K=6`,
  `FORS_SIGN_LEN = R_LEN + (K - 1) * (A + 1) * N`

Important consequence:

- `ctr` is used only in step 1, when generating the candidate `R`;
- once `R` is fixed for that `ctr`, steps 2 to 4 are ordinary public digest
  and checking work for that candidate;
- one trial therefore costs:
  - one `prf_msg(...)` evaluation;
  - one public hash of `(R, pk_seed, pk_root, message)`;
  - one `fors_msg_to_indices(...)` parse and the `indices[K - 1] == 0`
    check;
- the acceptance event is `indices[K - 1] == 0`;
- that is a `2^-A = 2^-22` event;
- expected grind count is about `2^22 = 4,194,304` trials.

That is already expensive in cleartext and completely unrealistic if the
`prf_msg(...)` call in every trial requires secret MPC work.

## Fresh Safety Analysis

### What the verifier actually checks

The verifier does **not** check that `R` came from `prf_msg(sk_prf, ...)`.

It only:

1. reads `R` from the signature;
2. recomputes the FORS digest from `R`, `pk_seed`, `pk_root`, and the
   message;
3. checks that `indices[K - 1] == 0`;
4. verifies the FORS and XMSS material under that digest.

So verifier compatibility does **not** require `R` to be secret-derived.
It only requires the signature to contain an `R` that yields an acceptable
digest.

### Why a public grind is plausible

The current signer already searches over a large family of candidate `R`
values and stops at the first one that satisfies the public predicate.

Replacing the candidate source:

- from `prf_msg(sk_prf, ..., ctr)`; to
- `Hash(public_seed, ctr, ...)`

does not obviously give the signer new biasing power over the digest shape.
The signer already has search power; the important property is that the
candidate stream remains pseudorandom-looking and jointly agreed.

### Main safety requirements

For a public-grind design, the following requirements matter:

1. Both parties must agree on the same public candidate stream.
2. One party must not be able to bias that stream after seeing the other
   party's contribution.
3. The stream must be domain-separated from the rest of the protocol.
4. The signer must commit to the first valid `ctr` it finds, not continue
   searching for some specially structured digest.
5. Transcript binding must include the public grind seed, `ctr`, `R`,
   digest, and parsed indices.

### What does not seem necessary

The verifier does not need proof that `R` was secret-derived.

That means the immediate experimental target can be verifier-compatible
without changing the current stateless verifier.

## Recommended Experimental Design

### Variant A: public-coin grind, verifier-compatible

This is the first thing to try locally.

Design:

1. Each party samples a short `grind_share`.
2. They commit and reveal those shares.
3. Derive a public session seed:
   `rho = H("shrincs-fors-grind-seed/v1" || pk_seed || pk_root || sid ||
   grind_share_0 XOR grind_share_1)`.
4. For `ctr = 0, 1, 2, ...` derive:
   `R = H("shrincs-fors-grind-r/v1" || rho || message || ctr)`.
5. Run the existing public digest and acceptance test.
6. Stop at the first valid `ctr`.
7. Sign with the existing FORS/XMSS code under that digest.

Properties:

- `ctr` again only selects the candidate `R`;
- each trial is then fully public:
  - one public candidate-`R` derivation;
  - one public digest hash;
  - one public parse/check step;
- no MPC in the grind loop;
- no verifier change;
- no signature-size change;
- same public acceptance rule as today.

This is the most important local experiment because it preserves current
signature bytes and current verifier logic.

### Variant B: remove the grind entirely by signing all `K` FORS trees

This is the fallback if Variant A is still too slow.

Design:

- remove the `indices[K - 1] == 0` restriction;
- sign all `K` trees, not `K - 1`;
- change `FORS_SIGN_LEN` accordingly;
- compute `R` once, with no grind loop at all.

Properties:

- simplest signing algorithm;
- strongest performance win;
- easiest to explain cryptographically;
- but changes signature length and verifier format.

This is likely the stronger upstream proposal if the community is willing to
accept a format change. Variant A should still be tried first because it is
much closer to current verifier semantics.

## Risks To Evaluate

### Risk 1: public-grind bias by one party

Mitigation:

- use commit-then-reveal for the public grind seed;
- bind both shares into the transcript;
- use the first valid `ctr`.

### Risk 2: public-grind remains too slow

Expected success probability is still `2^-22`, so Variant A may remain heavy
even after leaving MPC.

Mitigation:

- measure actual wall time and iteration count;
- if this still dominates, move to Variant B.

### Risk 3: proof/argument drift from the current scheme story

Even if verifier compatibility holds, the security argument changes because
`R` is no longer derived from `sk_prf`.

Mitigation:

- treat Variant A as an experimental mode first;
- describe it honestly in the public issue as a design tradeoff;
- compare it against the simpler "full K FORS trees, no grind" alternative.

## Work Plan

### Phase 1: instrument current stateless signing

Add measurements for:

- `fors_grind_iterations`
- `fors_grind_ms`
- `fors_auth_build_ms`
- `xmss_ht_ms`
- total stateless sign time

Also log:

- accepted `ctr`
- whether the last-index-zero condition succeeded
- average and median over repeated runs

This gives the baseline for the public issue.

### Phase 2: add a stateless FORS mode switch

Introduce an explicit stateless FORS mode, for example:

- `secret_prf_grind`
- `public_coin_grind`
- optionally later: `full_fors_no_grind`

Keep the default on current semantics until measurements are complete.

For the local experiment, the mode can first live entirely in the cleartext
stateless signer and bench tools. It does not need to be wired into the full
MPC simulator immediately.

### Phase 3: implement Variant A locally

Implement:

- public grind-seed derivation;
- public candidate `R` derivation;
- transcript binding for the seed, `ctr`, `R`, digest, and indices;
- stateless sign/verify regression tests.

Success criteria:

- produced signatures still verify under the existing stateless verifier;
- sign output is deterministic for a fixed test seed;
- no secret-dependent work remains in the grind loop.

### Phase 4: measure Variant A

Measure:

- cleartext stateless sign time before/after;
- grind-loop iterations before/after;
- verify time before/after;
- estimated MPC work avoided.

For the MPC-relevance argument, explicitly compare:

- one current `secure_prf_msg` cost;
- expected `2^22` repetitions under the old stateless design;
- zero MPC calls in the new public-grind loop.

### Phase 5: decide whether Variant B is needed

If Variant A is still too slow in pure public code, implement and measure
Variant B as a second local branch.

Decision rule:

- if Variant A is already comfortably fast enough, keep the smaller change;
- if Variant A still dominates stateless signing, prefer Variant B for the
  public issue.

### Phase 6: draft the public issue

The issue should include:

1. current algorithm summary;
2. why the current FORS grind is hostile to MPC;
3. verifier-compatibility facts about `R`;
4. safety analysis of the proposed change;
5. performance numbers from the local prototype;
6. a concrete proposed change:
   - first choice: public-coin grind with first-valid-`ctr`;
   - fallback choice: full `K`-tree FORS with no grind.

## Recommended Order For The Next Task

1. instrument the current stateless sign path;
2. implement `public_coin_grind`;
3. measure it;
4. only if it is still too slow, implement `full_fors_no_grind`;
5. then draft the public issue with numbers.
