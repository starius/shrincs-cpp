# PQ And Malicious Low-Round Backend Plan

## Goal

Turn the low-round `prf_msg` direction into a backend that can honestly target:

- split-key two-signer execution;
- low-round online latency;
- post-quantum-friendly OT / correlation generation;
- malicious security with abort.

This plan is intentionally staged. The current low-round reference spike proved
the latency shape, but it does **not** yet satisfy the repo's final security
target.

## Current State

What we have:

- a working two-machine low-round `prf_msg` reference spike;
- pinned-cert TLS transport;
- exact current `prf_msg` semantics;
- measured end-to-end runtime around `1.2 s` on the original classical run;
- a completed PQ-friendly OT splice for the same spike using a pinned-TLS
  libOTe `MR_KYBER + KOS` bridge;
- measured end-to-end runtime around `1.7 .. 1.8 s` on the real x86-to-x86
  link with the PQ-friendly OT path active.

What is still missing:

- the garbling engine is still a reference engine without authenticated
  garbling, circuit commitment, or another equivalent malicious compiler;
- so the current low-round spike is **not** yet a PQ malicious-with-abort
  backend.

## Core Design Principle

Do not fake the security target by relabeling the current spike.

The work must be split into two real backend milestones:

1. `PQ low-round reference`
2. `PQ malicious low-round backend`

The first milestone is allowed to remain non-final on malicious garbling as
long as it keeps the low-round latency win and isolates the OT seam cleanly.

Status now:

1. `PQ low-round reference`
   - complete
2. `PQ malicious low-round backend`
   - blocked in the current low-round engine

## Architecture Direction

Keep the current one-shot operator model and backend seam narrow.

The intended kernel contract remains:

- `distributed_prf_msg(local_share, pk_seed, message, session_ctx) -> r`

The live session should keep:

- pinned-cert TLS;
- explicit backend identity;
- explicit kernel identity;
- explicit transcript binding to key id, message, and kernel/backend choice.

Do not widen the backend target beyond `prf_msg` until this contract is honest.

## Phase 1: Separate The OT Layer Cleanly

First isolate the low-round spike from the upstream engine's built-in classical
OT choice.

### Required changes

- define a tiny local OT adapter interface around the label-transfer behavior
  that the spike actually needs;
- keep the rest of the spike tool unchanged;
- make the spike print the chosen OT backend separately from the garbling
  backend.

### Deliverable

- one explicit repo seam where the classical OT path can be replaced without
  rewriting the whole spike.

### Success criteria

- the current reference spike still runs unchanged under the adapter;
- no part of the spike should directly instantiate `ot.NewCO(...)` outside the
  adapter.

## Phase 2: Add A PQ-Friendly OT Backend

Replace the classical base OT path on the low-round spike with a PQ-friendly
OT / correlation source.

### Preferred route

Use the repo's existing libOTe stack as the PQ OT source:

- `MR_KYBER` for base OT;
- `KOS` or an equivalent supported malicious OT extension where needed.

### Practical shape

There are two plausible implementation strategies:

1. `Bridge strategy`
   - keep the current low-round garbling engine;
   - adapt the evaluator's label-choice OT to a local libOTe-backed adapter;
   - make the label-transfer API consume and produce the same 128-bit label
     shape that the current garbling engine expects.

2. `Backend splice strategy`
   - keep the spike's kernel/session shell;
   - replace both the classical OT path and the label-transfer layer together
     inside a local fork of the low-round engine.

The `bridge strategy` is the preferred first attempt because it keeps the spike
small and directly answers whether a PQ OT swap is technically clean.

### Deliverable

- a low-round `prf_msg` spike that reports:
  - `pq_friendly_ot=true`
  - `malicious_ot=<true/false according to the actual adapter>`
  - `authenticated_garbled_gc=false`

### Success criteria

- both parties still produce the same `r`;
- runtime remains in the same rough low-second regime;
- the classical OT path is no longer active in the spike;
- the tool can honestly claim PQ-friendly OT.

Recorded outcome:

- complete for the bounded spike;
- the chosen-message libOTe bridge was validated in isolation before the full
  `prf_msg` rerun;
- the spike now reports:
  - `pq_friendly_ot=true`
  - `malicious_ot=true`
  - `authenticated_garbled_gc=false`
  - `security_target_pq_malicious_abort=false`

### Stop criteria

- if the OT bridge forces a major rewrite of the low-round engine;
- if runtime regresses into the multi-second-to-minute range;
- if the label/API mismatch becomes too invasive.

If Phase 2 fails, stop and reassess the low-round engine choice itself.

## Phase 3: Rebind The Security Claim

Once the PQ OT replacement exists, make the spike's reported claim exact.

Expected intermediate state:

- `pq_friendly_ot=true`
- `malicious_ot=true` if the libOTe-backed adapter really provides it
- `authenticated_garbled_gc=false`
- `security_target_pq_malicious_abort=false`

This is an important intermediate milestone: it proves that low-round latency
and PQ OT can coexist even before malicious garbling is solved.

## Phase 4: Add Real Malicious Garbling

After PQ OT is in place, replace the reference garbling engine with a backend
that has a real malicious-with-abort story.

### Non-goals

Do not claim that malicious OT alone solves this.

The missing piece is on the garbling side:

- authenticated wire labels;
- circuit integrity binding;
- evaluator input consistency;
- or another equivalent malicious compiler / cut-and-choose discipline.

### Preferred direction

Move to a low-round malicious garbling design, not back to per-level GMW.

Acceptable concrete routes:

1. `Authenticated garbling route`
   - replace the reference garbling engine with a garbling backend that
     authenticates wire material and binds the circuit execution;
   - keep the same one-shot TLS shell and the same `prf_msg` contract.

2. `Cut-and-choose route`
   - if authenticated garbling is not realistic in the chosen engine,
     introduce a cut-and-choose style malicious compiler around a low-round
     semi-honest garbling core.

The authenticated-garbling route is preferred because it is a better fit for a
small reusable backend than a bulky cut-and-choose compiler.

### Deliverable

- a low-round `prf_msg` backend that reports:
  - `pq_friendly_ot=true`
  - `malicious_ot=true`
  - `authenticated_garbled_gc=true`
  - `security_target_pq_malicious_abort=true`

### Success criteria

- same `r` on both sides;
- no party ever loads the other share;
- mismatched backend / kernel / transcript still fail closed;
- the end-to-end runtime remains clearly below the current distributed GMW
  baseline by a wide margin.

Recorded outcome:

- not completed in the current engine;
- local inspection confirms that the present low-round garbling stack still
  lacks the required malicious features rather than merely hiding them behind
  an unexposed API;
- local inspection of the nearby malicious-GC codebase shows malicious GC/BMR
  machinery, but not the repo's required PQ OT story;
- so the current low-round spike has reached the plan's reassessment point:
  the remaining work is a backend swap or a substantial new malicious
  garbling layer, not a small follow-up patch.

## Phase 5: Revalidate The Operator Model

Once the backend claim is honest, rerun the one-shot operator flow with the
same external interface:

- explicit message;
- explicit key id / local share input or local signer-private store;
- pinned peer cert;
- both sides print the same `r`.

This phase is specifically about proving that the final backend still fits the
repo's chosen operator model and not only a narrow lab harness.

## Phase 6: Decide Whether To Extend Beyond `prf_msg`

Only after the low-round backend is honest for `prf_msg` should the repo spend
effort on the next kernel.

The next kernel after a successful `prf_msg` backend is:

- one stateful WOTS chain step batch

Not:

- full stateful setup immediately;
- `SHRINCS_B`;
- stateless work.

## Measurements To Record At Each Milestone

For both the PQ-only milestone and the PQ+malicious milestone, record:

- exact backend identity;
- exact OT identity;
- exact kernel hash;
- total wall clock per side;
- protocol time per side;
- bytes sent / received per side;
- number of flushes / online exchanges if visible;
- the final booleans:
  - `pq_friendly_ot`
  - `malicious_ot`
  - `authenticated_garbled_gc`
  - `security_target_pq_malicious_abort`

## Failure Conditions

Stop and reassess the low-round direction if any of these become true:

- adding PQ OT destroys the low-round latency win;
- the chosen low-round engine cannot be adapted cleanly to a PQ OT source;
- malicious garbling would require a near-total backend rewrite in that engine;
- the resulting backend becomes less maintainable than simply adopting a new
  backend family.

Current status:

- this stop condition has now been reached for the present low-round engine.

## Intended End State

The plan succeeds if the repo ends with:

- a low-round split-key `prf_msg` backend;
- PQ-friendly OT / correlation generation;
- malicious security with abort;
- the same one-shot operator shell;
- a measured runtime that preserves the key reason for pursuing the low-round
  direction in the first place.
