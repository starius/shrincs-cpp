# EMP-ag2pc Stateful SHRINCS-L `Q_cap=16` Plan

## Goal

Extend the current bounded `EMP-ag2pc` `SHRINCS_L stateful_only` runtime from
`max_stateful_q=1` to `max_stateful_q=16`, while keeping the same deployment
shape:

- two one-shot signers;
- pinned-cert TLS transport;
- split public/private persistence;
- signer-local watermark state;
- verifier-compatible SHRINCS signatures.

The target is specifically:

- `SHRINCS_PARAMSET=L`
- `mode=stateful_only`
- `max_stateful_q=16`

This is not a full-range widening plan. It is a bounded throughput step.

## Why This Is Plausible

The current `q=1` bounded setup does not saturate the 16-core x86 host.

Measured rerun facts for the current bounded `EMP-ag2pc` setup:

- `setup_total_ms` about `270 s`;
- `stateful_wots_ms` about `132 s`;
- average total host CPU busy only about `6.25%`;
- average combined signer CPU only about `110%` of one core;
- peak combined signer CPU about `394%` of one core.

So the present `q=1` path is not already using all available cores. That makes
larger fixed-step batches across multiple `q` values a real scaling candidate.

What this does **not** mean:

- `Q_cap=16` will be as fast as `Q_cap=1`;
- perfect `16x` parallel scaling should be assumed;
- one giant batch of all jobs is automatically optimal.

The widening must be measured honestly.

## Current Starting Point

What already exists:

- a real bounded two-signer `SHRINCS_L stateful_only` runtime at
  `max_stateful_q=1`;
- low-round `EMP-ag2pc` `prf_msg` under the one-shot TLS shell;
- bounded `q=1` stateful cache recombination matching the cleartext reference;
- bounded public auth cache matching the cleartext reference;
- end-to-end setup/sign/verify for `q=1`.

What is still broken before widening can be trusted:

- the saved shared public setup is still not reference-faithful at `q=1`;
- current mismatches remain in:
  - `public_sl`
  - the saved share-commitment vector
  - the derived public key

So the widening should build on a corrected `q=1` public-artifact baseline, not
on the currently mismatched one.

## Key Design Decision

Do not scale by running sixteen unrelated full setups.

That would generate sixteen different setup bundles and public keys. The correct
scaling axis is:

- keep one setup session;
- keep one common share seed / public setup context;
- batch work across independent `(q, chain)` jobs at the same WOTS step.

The natural batching unit is therefore:

- fixed `step`
- batched over many `(q, chain)` jobs

not:

- one full WOTS at a time
- one whole setup per `q`

## Expected Work Shape

For `SHRINCS_L`:

- `L = 64`
- `W = 4`
- `W - 1 = 3`

So for `Q_cap=16`, the maximum semantic job count per fixed WOTS step is:

- `16 * 64 = 1024` SHA jobs

That does **not** imply the largest sensible practical batch is `1024`.
Practical limits will come from:

- EMP circuit size;
- garbling payload size;
- memory / RSS;
- setup cost per batch;
- duplicated per-batch overhead if batches are too small.

The first widening should therefore treat batch size as an explicit tuning
parameter, not as a hidden constant.

## Phase 1: Fix The `q=1` Public-Artifact Baseline

Before widening, make the existing `q=1` setup fully reference-faithful.

### Tasks

- fix the one-shot `public_sl` path so it matches the cleartext reference;
- fix the saved share-commitment vector so it matches the cleartext reference;
- ensure the saved public key matches the cleartext reference exactly;
- keep the already-correct bounded cache and public auth cache behavior.

### Deliverable

- a bounded `q=1` setup where the current compare tool reports:
  - `combined_cache_match=true`
  - `public_auth_cache_match=true`
  - `public_sl_match=true`
  - `public_chain_commitments_match=true`
  - `public_pk_match=true`

### Stop Criteria

- do not widen to `Q_cap=16` on top of a still-mismatched `q=1` setup.

## Phase 2: Generalize The EMP Stateful Cache Builder To `Q_cap<=16`

Once the baseline is reference-faithful, widen the EMP cache builder from the
special `q=1` case to bounded `q=1..16`.

### Tasks

- remove the current hard stop at `max_stateful_q != 1`;
- generalize the cache builder to:
  - derive start shares for `q=1..max_stateful_q`;
  - keep `step` as the outer loop;
  - batch jobs across all active `(q, chain)` pairs for that step;
- preserve the existing cache layout and offsets.

### Deliverable

- one backend-owned bounded stateful cache builder for `SHRINCS_L` that accepts
  `1 <= max_stateful_q <= 16`.

### Success Criteria

- at `max_stateful_q=1`, output stays byte-identical to the corrected baseline;
- at `max_stateful_q=16`, the recombined cache matches the cleartext reference
  for all provisioned `q`.

## Phase 3: Add Explicit Batch-Size Control And Sweep It

Do not assume one huge `(q, chain)` batch is best.

### Tasks

- reuse `SHRINCS_ONESHOT_HASH_BATCH_JOBS` as the bounded setup batch knob;
- ensure the widened EMP path actually honors that knob;
- benchmark at least:
  - `128`
  - `256`
  - `512`
  - full `1024` if memory remains sane
- record:
  - setup wall time;
  - `stateful_wots_ms`;
  - peak RSS;
  - host CPU usage;
  - whether the run remains stable.

### Deliverable

- one measured chosen batch size for the `Q_cap=16` path.

### Success Criteria

- the chosen batch size is justified by measurements, not guessed;
- the host remains stable and does not thrash badly.

### Stop Criteria

- if `1024`-job batches are clearly too large, keep the best smaller batch and
  continue; do not force one-monolith batching.

## Phase 4: Finish Reference-Faithful `Q_cap=16` Setup

Once the widened cache is correct and the batch size is chosen, finish the
whole shared public setup path for `max_stateful_q=16`.

### Tasks

- compute the bounded share commitments for `q=1..16` from the EMP-derived
  cache shares;
- keep placeholder behavior for `q>16`;
- derive and persist the bounded public artifacts:
  - auth cache
  - `public_sl`
  - public key
- persist `max_stateful_q=16` and fresh `watermark_q=0`.

### Deliverable

- one complete shared/public + signer/private setup bundle for
  `SHRINCS_L stateful_only max_stateful_q=16`.

### Success Criteria

- inspect shows:
  - `mode=stateful_only`
  - `max_stateful_q=16`
- compare against the cleartext bounded reference reports full equality for the
  provisioned range.

## Phase 5: Widen The Real Sign Path To `q=1..16`

The online sign path should remain mostly unchanged, but it must work against
the widened bounded setup.

### Tasks

- keep low-round `EMP-ag2pc` `prf_msg` as the online secret kernel;
- use the bounded persisted cache for any `q` in `1..16`;
- keep watermark and pending-session rules intact;
- verify that rejected requests still behave correctly for:
  - reused `q`
  - `q > 16`

### Deliverable

- one real sign flow for explicit `q` in the bounded range `1..16`.

### Success Criteria

- fresh sign at `q=1` succeeds;
- fresh sign at a higher bounded value, such as `q=16`, also succeeds;
- both signers print the same signature;
- normal verification accepts it before output;
- reuse and out-of-range requests are rejected.

## Phase 6: Measure And Decide Whether The Widening Is Worth Keeping

This step should end with a clear outcome, not just “it runs”.

### Measure

1. `setup_total_ms` for `Q_cap=16`
2. `stateful_wots_ms`
3. `public_sl_ms`
4. sign wall time at:
   - `q=1`
   - `q=16`
5. host CPU and RSS during setup
6. any strong batch-size sensitivity

### Compare Against

- bounded `Q_cap=1` EMP setup/sign
- existing libOTe / `mr_kyber` `stateful_only` baselines where useful

### Success Criteria

- `Q_cap=16` setup is materially better than naïvely running sixteen unrelated
  bounded setups;
- sign latency remains in the same practical class as the current bounded sign
  path;
- the widened bounded runtime remains verifier-compatible and reference-faithful.

### Stop Criteria

- if the widened EMP path loses its practical advantage and becomes obviously
  worse than the security-aligned libOTe baseline for the bounded target, stop
  and record that rather than forcing it.

## Out Of Scope

This plan does not cover:

- `SHRINCS_B`
- full-range `max_stateful_q = HSF + 1`
- stateless mode
- replacing `EMP-ag2pc` OT internals with PQ OT
- malicious/PQ completion of the low-round backend

Those remain separate tracks.
