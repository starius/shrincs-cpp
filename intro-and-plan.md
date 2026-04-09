# Threshold / MPC Research Notes For SHRINCS

## Executive Summary

My current view is:

- A true MuSig2/FROST analogue for current SHRINCS is unlikely.
  - MuSig2/FROST exploit algebraic linearity. Current SHRINCS does not have that structure.
  - The realistic hash-based analogues are either:
    - threshold signing for one shared public key via MPC/secret sharing, or
    - proof/aggregation based constructions that are much less compact and much less MuSig-like.
- A threshold signer for the **stateful SHRINCS path** looks feasible and is the best near-term target.
  - The key observation is that for stateful WOTS+C, the expensive `H_grind` loop is public once `R` is known.
  - Online secret computation can therefore be reduced to a threshold computation of `PRF_msg(SK.prf, ...)`, plus release/reconstruction of precomputed secret-shared chain values.
- A threshold signer for the **stateless SHRINCS fallback** is the main blocker.
  - FORS+C grinding requires repeated evaluations of `PRF_msg_ctr(SK.prf, ..., ctr, m)`.
  - With `a = 22`, this is about `2^22` secret PRF evaluations on average. That is the hardest part of the whole design.
- If the requirement "`public key` and `signature` on consumer hardware within 1 minute" is strict, then the current SHRINCS-B / SHRINCS-L parameter sets are a poor fit for a full dealerless threshold design.
  - The setup / public-key computation cost is dominated by secret evaluation of many SHA-256 based WOTS chains.
  - A threshold **stateful-only** design is realistic.
  - A threshold **full SHRINCS including stateless fallback** likely needs either:
    - relaxed setup latency,
    - a new parameter set, or
    - a new MPC-oriented hash/signature variant.

## Inputs Reviewed

- Local paper: [`2203.pdf`](/home/user/shrincs-cpp/2203.pdf)
  - "Hash-based Signature Schemes for Bitcoin", Revision `2025-12-05`
- Local paper: [`2290.pdf`](/home/user/shrincs-cpp/2290.pdf)
  - "Towards Practical Multi-Party Hash Chains using Arithmetization-Oriented Primitives"
- Local spec:
  - [`main.tex`](/home/user/shrincs-simplicity-verifier/docs/shrincs_spec/main.tex)
  - [`content/5-functions-and-addresses.tex`](/home/user/shrincs-simplicity-verifier/docs/shrincs_spec/content/5-functions-and-addresses.tex)
  - [`content/6-wots+c.tex`](/home/user/shrincs-simplicity-verifier/docs/shrincs_spec/content/6-wots+c.tex)
  - [`content/8-uxmss.tex`](/home/user/shrincs-simplicity-verifier/docs/shrincs_spec/content/8-uxmss.tex)
  - [`content/9-fors.tex`](/home/user/shrincs-simplicity-verifier/docs/shrincs_spec/content/9-fors.tex)
  - [`content/10-shrincs.tex`](/home/user/shrincs-simplicity-verifier/docs/shrincs_spec/content/10-shrincs.tex)
- MPC landscape list:
  - [`/home/user/awesome-mpc/readme.md`](/home/user/awesome-mpc/readme.md)
- Additional web references:
  - Distributed and Threshold Hash-Based Signatures: https://eprint.iacr.org/2022/241.pdf
  - Hash-Based Multi-Signatures for Post-Quantum Ethereum: https://eprint.iacr.org/2025/055.pdf
  - Threshold and Multi-Signature Schemes from Linear Hash Functions: https://link.springer.com/book/10.1007/978-3-031-30589-4?page=2
  - Round-Optimal Oblivious Transfer and MPC from Computational CSIDH: https://eprint.iacr.org/2022/1511
  - A Simple Post-Quantum Oblivious Transfer: https://eprint.iacr.org/2024/1116.pdf

Environment note:

- I attempted to build the local benchmark harness, but this environment is missing OpenSSL development headers.
- Therefore the performance conclusions below come from the spec, the cited papers, and direct cost calculations, not from fresh native timings on this machine.

## Facts That Drive The Design

### 1. Current SHRINCS is SHA-256 / HMAC-SHA-256 based

From the spec:

- `Tw`, `PRF`, `H_msg`, `H_grind`, and `H_msg_fors` are SHA-256 based.
- `PRF_msg` and `PRF_msg_ctr` are HMAC-SHA-256 based.

This matters because:

- current SHRINCS is not naturally aligned with arithmetic secret-sharing MPC;
- the favorable MPC results in `2290.pdf` are for AO hashes such as Poseidon2, not for SHA-256;
- for current SHRINCS, boolean / mixed / garbled-circuit style MPC is the more natural backend.

### 2. The stateful path is much more threshold-friendly than the stateless path

This is the most important technical point.

For **stateful WOTS+C signing**:

1. `R = PRF_msg(SK.prf, PK.seed, opt_rand, m)` is secret-key computation.
2. `digest = H_msg(ADRS, R, PK.seed, PK.root, m)` is public once `R` is known.
3. `ctr` search in `H_grind(...)` is public once `digest` is known.
4. The selected WOTS chain positions are public once `ctr` is known.
5. The authentication path depends only on `q` and the public tree.

Implication:

- online secret work can be reduced to one threshold HMAC plus release of precomputed secret-shared chain values.
- This is much closer to a FROST-like operational experience than I initially expected.

For **stateless FORS+C signing**:

1. The signer searches over `ctr`.
2. Each trial computes `R = PRF_msg_ctr(SK.prf, PK.seed, opt_rand, ctr, m)`.
3. Therefore each trial needs a secret-key PRF evaluation.

Implication:

- the expected secret online work is about `2^22` HMAC evaluations.
- this is the main reason the stateless fallback is not a good first threshold target.

### 3. Current parameter choices strongly affect threshold feasibility

The current spec choices are optimized for single-signer tradeoffs, not threshold signing.

#### WOTS+C grinding cost

I computed the exact probability of hitting the target sum:

- SHRINCS-B (`w = 256`, `l = 16`, `S_wn = 2040`)
  - success probability per trial: about `0.0013369`
  - expected trials: about `748`
- SHRINCS-L (`w = 4`, `l = 64`, `S_wn = 140`)
  - success probability per trial: about `1.61e-7`
  - expected trials: about `6.22e6`

Important nuance:

- for the **stateful path**, this grinding is public, not MPC-secret;
- for the **stateless FORS+C path**, the expensive secret part remains.

Threshold conclusion:

- `SHRINCS-B` is the better current choice if we want minimal stateful signature size.
- `SHRINCS-L` is not automatically disqualified for threshold stateful signing, because its huge grinding cost is public, but it is still operationally awkward.
- If we are willing to define an `MPC` parameter set, `S_wn` should be moved much closer to the mean, because threshold signing cares far more about signer latency than verifier hashing.

For example, with `w = 4`, `l = 64`:

- target sum `96` gives about `22.5` expected trials,
- target sum `100` gives about `24.8`,
- target sum `104` gives about `33.4`,
- target sum `140` gives about `6.22e6`.

### 4. Key generation / public-key computation is a serious bottleneck

Using the spec formulas, the rough number of secret `Tw/PRF` calls for naive full keygen is:

- SHRINCS-B:
  - one WOTS public key: `l * w + 1 = 4097`
  - stateful root: about `651,581`
  - top stateless root: about `16,785,407`
  - full keygen total: about `17,436,989`
- SHRINCS-L:
  - one WOTS public key: `257`
  - stateful root: about `53,405`
  - top stateless root: about `1,056,767`
  - full keygen total: about `1,110,173`

This is why I do **not** think current full dealerless threshold keygen for SHRINCS-B is likely to meet a strict 1-minute setup target with general malicious SHA-256 MPC.

### 5. Stateful precomputation storage is small enough to be practical

If we precompute and secret-share all stateful WOTS chain values:

- SHRINCS-B:
  - `(hsf + 1) * l * w * n = 159 * 16 * 256 * 16`
  - about `10,420,224` bytes
  - about `9.94 MiB`
- SHRINCS-L:
  - `207 * 64 * 4 * 16`
  - about `847,872` bytes
  - about `0.81 MiB`

This is small enough that a threshold-stateful design can store all future chain intermediates per key.

That is a major positive result.

## What Seems Feasible

## A. Best Near-Term Target: Threshold Stateful SHRINCS

This is the design I would pursue first.

### High-level idea

- Run a one-time setup to create a shared SHRINCS key.
- Precompute and distribute secret shares of all **stateful** WOTS chain intermediates.
- Make the stateful UXMSS authentication data public or locally cached.
- During signing, do only:
  - threshold `PRF_msg`,
  - public digest / public grinding,
  - release and reconstruct the precomputed chain values for the chosen `q`.

### Why this is attractive

- It gives a **single standard SHRINCS stateful signature** under one public key.
- It supports natural `t-of-n` thresholding using Shamir shares.
- The online protocol can be short and simple.
- The online MPC footprint is small.

### Why this is not MuSig2

- parties are not aggregating independent public keys;
- parties are co-owning one derived SHRINCS key and jointly producing one standard signature.

This is a threshold signer, not a MuSig-style key aggregation protocol.

### FROST-like operational analogue

Operationally, a threshold stateful signer can still feel FROST-like:

1. coordinator reserves the next unused `q`;
2. active signers run one threshold HMAC to derive `R`;
3. everyone computes `digest` and `ctr` publicly;
4. signers release shares for the required chain positions for that `q`;
5. coordinator reconstructs the standard signature.

That is the closest realistic analogue to FROST for current SHRINCS.

## B. Practical but Less Attractive Baseline: Dealer / CRV Style Stateful Thresholding

The Kelsey-Lang-Lucks approach is very relevant:

- strong fit for stateful HBS;
- standard-verifier output;
- low online work;
- but requires a trusted dealer / large public correction string.

For current SHRINCS stateful lifetimes, the storage blow-up is much less scary than for large XMSS/LMS instances.

I do **not** recommend this as the main goal, but I do recommend keeping it as a fallback baseline:

- if dealerless preprocessing proves too slow,
- or if you need an earlier demonstration of threshold SHRINCS behavior.

## C. Full Threshold SHRINCS Including Stateless Fallback

This is the hard target.

Main blocker:

- FORS+C grinding is tied to secret `PRF_msg_ctr`, so the stateless path needs millions of secret PRF evaluations online on average.

My view:

- do not try to solve this in phase 1;
- treat it as a separate research problem;
- most likely it will require changing the stateless component or the parameter set.

## D. Exact MuSig2-Like Multi-Key Aggregation

I do not think this is the right primary goal.

Reasons:

- current SHRINCS lacks the linear algebraic structure that MuSig2/FROST exploit;
- recent work on hash-based multisignatures does not recover a MuSig2-like design, it moves toward other constructions;
- the linear-hash-functions literature reinforces that efficient threshold/multisignature designs come from the right algebraic structure.

Conclusion:

- target **threshold ownership of one SHRINCS public key**, not key aggregation of many independent SHRINCS public keys.

## MPC Backend Fit

## For Current SHRINCS

Current SHRINCS is SHA-256 centric, so the natural backend is:

- boolean / mixed circuit MPC;
- malicious security with abort is acceptable initially;
- threshold HMAC is the only online secret primitive that really matters for the stateful path.

Frameworks worth using as research vehicles:

- MP-SPDZ
- EMP / malicious 2PC style tools
- MOTION
- SCALE-MAMBA

But there is an important caveat:

- many practical MPC stacks use classical OT / AES-based components out of the box.
- that is fine for benchmarking and architecture work, but **not enough** for your final security target.

## For A Future MPC-Oriented Variant

If you eventually define a new SHRINCS-like scheme using Poseidon2 or another AO primitive:

- arithmetic secret-sharing MPC becomes the right backend;
- the `2290.pdf` results become directly relevant;
- the design space gets much better for malicious-secure threshold signing.

This is the clean-slate path, not the compatibility-preserving path.

## Post-Quantum Security Requirement

Your requirement was:

- malicious security assumptions;
- MPC, and OT if used, must be post-quantum secure.

My current interpretation:

- honest-majority information-theoretic protocols are preferable if they fit the threshold policy;
- if dishonest-majority / 2PC / OT-based subprotocols are used, the OT stack must be replaced by a PQ-secure one.

Important warning:

- popular practical frameworks are not usually PQ-secure end to end out of the box.
- `2290.pdf` explicitly notes that even "information-theoretic" protocol implementations in MP-SPDZ still rely on computational components such as AES-based PRNGs.

So the final engineering target should be:

- **research and benchmark** with existing MPC frameworks first;
- then **replace the base OT / PRG / correlation generation path** with PQ-secure components before calling the system final.

The web references above show that PQ-secure OT exists, including malicious-secure directions, but plugging that into the practical MPC stack is a nontrivial work package.

## Recommended Execution Plan

## Phase 1: Freeze The Real Goal

Decide explicitly that phase 1 is:

- **threshold SHRINCS stateful signing only**
- one shared public key
- standard stateful SHRINCS signature output
- `t-of-n` threshold ownership
- malicious security with abort
- stateless fallback out of scope for thresholding

Without that scope freeze, the project will sprawl.

## Phase 2: Formalize The Protocol Model

Write a short protocol note that fixes:

- threshold policy: `t-of-n`
- corruption model: static malicious adversary
- liveness model: security with abort or robustness goal
- whether honest majority is assumed
- whether setup may exceed 1 minute
- whether the existing SHRINCS wire format must remain unchanged

This document should come before any implementation work.

## Phase 3: Build A Cost Model

Before coding MPC, produce a small cost spreadsheet / script with:

- threshold stateful setup cost
- threshold stateful online signing cost
- memory footprint per signer
- network bytes per signing round
- effect of parameter changes:
  - `w`
  - `S_wn`
  - `hsf`
  - `hsl`
  - stateless signature budget

This is where the go/no-go decision should be made for:

- current SHRINCS-B,
- current SHRINCS-L,
- one or two threshold-oriented parameter sets.

## Phase 4: Design Dealerless Setup / Preprocessing

Design a malicious-secure setup that outputs:

- secret-shared `SK.seed`
- secret-shared `SK.prf`
- public `PK.seed`
- public `PK.root`
- per-party shares of all stateful WOTS chain intermediates
- public or cached UXMSS auth data for each `q`

The setup should also produce:

- commitments / consistency data for stored precomputed shares
- a signed manifest for which `q` values exist and how they are indexed

This is the hardest part of the phase-1 scheme.

## Phase 5: Design The Online Threshold Stateful Signing Protocol

Target protocol:

1. Reserve the next `q` using a crash-safe monotone state machine.
2. Run threshold `PRF_msg` to compute `R`.
3. Compute `digest` and `ctr` publicly.
4. Each signer verifies the public transcript locally.
5. Each signer releases only the shares needed for `(message, q, ctr)`.
6. Coordinator reconstructs the standard SHRINCS signature.
7. If anything fails after reservation, burn `q`.

This is where the FROST-like user experience should come from.

## Phase 6: State Management And Abort Handling

This deserves its own design note.

Requirements:

- no `q` reuse under crash / restart / partial failure;
- if a session reaches the "shares may have been released" point, the reserved `q` must be considered consumed;
- each signer must be able to verify:
  - the session id,
  - the message,
  - the reserved `q`,
  - the derived public `digest`,
  - the selected chain positions.

If this part is weak, the cryptography will not save the system.

## Phase 7: Parameter Revisit

I strongly recommend defining at least one threshold-oriented parameter set.

Goals:

- reduce setup cost;
- reduce public grinding latency;
- keep signatures still reasonable for Bitcoin-like environments.

Likely directions:

- lower `S_wn` toward the mean;
- consider a smaller stateless lifetime budget;
- consider whether the top stateless tree is too expensive relative to its practical use;
- consider whether FORS+C must be changed if threshold stateless fallback ever becomes a goal.

## Phase 8: Backend Work

Two-track approach:

- Track A, near-term:
  - use existing MPC framework(s) as research scaffolding;
  - benchmark one threshold HMAC online and the setup/preprocessing offline.
- Track B, final-security:
  - replace OT / correlation generation / PRG assumptions with PQ-secure ones;
  - audit exactly which parts remain classical.

Do not start with Track B. It is too early.

## Phase 9: Only Then Decide About Full Stateless Thresholding

After phase-1 success or failure, revisit:

- whether to thresholdize the stateless fallback;
- whether to redesign FORS+C grinding;
- whether to move to an AO-hash / LeanSig-like construction instead.

My guess today:

- if phase 1 succeeds, the next useful move is probably **not** threshold stateless SHRINCS as currently written;
- the next useful move is probably a threshold-oriented redesign of the fallback path.

## Recommended Decision Right Now

If I had to choose one path today, it would be:

- **Primary plan**
  - build a malicious-secure `t-of-n` threshold signer for the **stateful SHRINCS path only**
  - use dealerless setup if possible, dealer-based preprocessing only as a fallback baseline
  - keep standard SHRINCS stateful signature format
  - accept that stateless fallback is not thresholdized in v1

- **Secondary research plan**
  - define an `MPC` parameter set for SHRINCS
  - rework `S_wn` and possibly the stateless lifetime / fallback path

- **Do not target first**
  - exact MuSig2-like key aggregation for independent SHRINCS keys
  - full threshold stateless fallback under current FORS+C design

## Items That Deserve Human Attention

- Is a setup / DKG time above 1 minute acceptable if signing stays below 1 minute?
- Must the threshold construction preserve the current public key and signature format exactly?
- Is thresholdizing only the stateful path acceptable for the first milestone?
- Is honest-majority security acceptable, or must the design tolerate dishonest majority?
- Are you open to a threshold-oriented SHRINCS parameter set, or do you want strict compatibility with current B/L?

## Bottom Line

There is a credible path to a useful SHRINCS threshold signer, but it is **not** "MuSig2 for SHRINCS".

The credible path is:

- one shared SHRINCS key,
- threshold ownership via secret sharing,
- heavy one-time preprocessing of the **stateful** path,
- tiny online secret work,
- strict state management,
- and no thresholdized stateless fallback in phase 1.

That is the plan I would execute first.
