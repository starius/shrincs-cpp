# EMP-ag2pc Backend Swap Plan

## Goal

Evaluate `EMP-ag2pc` as `Option B` for the low-round backend direction:

- keep the current split-key one-shot operator model;
- keep the low-round latency shape that the `prf_msg` spike proved;
- avoid implementing malicious low-round garbling from scratch in this repo;
- preserve the repo's real target:
  - dealerless `2-of-2`;
  - post-quantum-friendly OT / base OT;
  - malicious security with abort.

This plan is intentionally a bounded feasibility-first backend-swap plan, not
an unconditional migration plan.

## Why This Option Exists

The current repo state exposes a clear tradeoff:

- the distributed libOTe / GMW path is much closer to the desired PQ +
  malicious-with-abort assumptions, but it is too round-trip-heavy over a real
  link;
- the bounded low-round `prf_msg` spike has the right latency shape and now
  also has a PQ-friendly OT bridge, but its current garbling engine is still
  not malicious-ready.

`Option B` is therefore:

- adopt an existing malicious low-round garbling implementation first;
- then replace or adapt its classical OT layer so the final backend can sit on
  a PQ-friendly OT story.

## Assumptions

- `EMP-ag2pc` is treated as the strongest ready-made malicious low-round
  candidate currently known to this repo.
- The current repo should continue to use the narrow kernel contract:
  - `distributed_prf_msg(local_share, pk_seed, message, session_ctx) -> r`
- The current one-shot shell remains the outer control plane:
  - explicit operator approval;
  - pinned-cert TLS;
  - split local state;
  - explicit backend identity and transcript binding.

## Non-Goals

- Do not migrate stateful setup or full signing before `prf_msg` is proven.
- Do not widen scope to stateless work.
- Do not claim PQ malicious security until both:
  - the malicious garbling story is real in the chosen backend;
  - the classical OT dependency is no longer part of the active path.

## Phase 1: Source Audit And Feasibility Map

Start by proving that `EMP-ag2pc` can realistically host the repo's current
`prf_msg` kernel shape.

### Tasks

- inspect the malicious 2PC entry points, circuit model, and runtime shape in
  the local `EMP-ag2pc` tree;
- identify where classical OT and base-OT choices enter its stack;
- identify whether its runtime can be embedded as a library-like kernel engine
  or whether it only supports whole-program examples;
- compare its network/session assumptions against the repo's pinned-TLS
  one-shot shell;
- map the smallest viable `prf_msg` representation:
  - direct Boolean circuit import;
  - regenerated circuit from the current kernel;
  - or a thin dedicated `prf_msg` wrapper.

### Deliverable

- a written integration map:
  - active malicious runtime entry point;
  - circuit ingestion strategy for `prf_msg`;
  - OT seam candidate;
  - expected blocking mismatches.

### Success Criteria

- the runtime shape is compatible with a two-party split-key `prf_msg` kernel;
- there is a concrete OT seam that could plausibly be redirected later;
- no immediate architectural mismatch forces a redesign of the one-shot shell.

### Stop Criteria

- `EMP-ag2pc` cannot be isolated to a narrow kernel call;
- the malicious runtime is too tightly bound to its own whole-application flow;
- the OT dependency is too diffuse to replace without forking most of the
  stack.

If this phase fails, stop and return to `Option A`.

## Phase 2: Classical Malicious `prf_msg` Spike

Before touching PQ OT, prove that the repo can drive the same `prf_msg`
semantics through `EMP-ag2pc` at all.

### Tasks

- build a bounded standalone spike tool for `prf_msg` using `EMP-ag2pc`;
- keep the same fixed kernel semantics already used by the current low-round
  spike:
  - `SHA256((share0 xor share1) || pk_seed || pk_seed || msg || 0)`
- keep the same split-key input model:
  - each side supplies only its local share;
- make both sides print the same `r`;
- include exact backend identity in the session transcript.

### Deliverable

- one repo-local spike that can run two-machine `prf_msg` through
  `EMP-ag2pc` with the current one-shot control shell.

### Success Criteria

- both parties derive the same `r`;
- `r` matches the direct reference hash exactly;
- runtime stays in the low-second or otherwise clearly sub-GMW regime;
- no side loads the other side's share.

### Stop Criteria

- the runtime is already too slow to justify the swap;
- the `prf_msg` kernel cannot be embedded cleanly;
- the session shape breaks the repo's operator-approved one-shot model.

## Phase 3: OT Seam Extraction

Once the classical malicious spike works, isolate the exact OT dependency that
must be replaced to reach the repo's PQ target.

### Tasks

- identify the minimal OT / correlation API actually consumed by the
  `EMP-ag2pc` path used for `prf_msg`;
- separate:
  - base OT needs;
  - extension / correlation needs;
  - chosen-message or COT-like label-transfer behavior;
- determine whether a bridge is realistic or whether the backend requires a
  deeper fork.

### Deliverable

- a repo-local OT seam description for the active `EMP-ag2pc` path.

### Success Criteria

- the seam is narrow enough to replace without rewriting the whole malicious
  runtime.

### Stop Criteria

- the malicious engine assumes classical OT details at too many layers;
- no realistic bridge shape preserves the backend.

## Phase 4: PQ OT Replacement

Replace the classical OT path under the bounded `EMP-ag2pc` `prf_msg` spike.

### Preferred Route

Reuse the repo's current libOTe-based PQ OT story:

- `MR_KYBER` base OT;
- malicious extension support where required by the actual seam;
- pinned-cert TLS transport, as already used by the current bridge tooling.

### Practical Strategies

1. `Bridge strategy`
   - keep the malicious garbling runtime mostly intact;
   - replace only the OT transport / label-transfer edge with a libOTe-backed
     bridge.

2. `Fork strategy`
   - if the bridge is too shallow, maintain a small local fork around the
     necessary `EMP-ag2pc` OT entry points while keeping the rest of the
     malicious engine intact.

The `bridge strategy` is preferred.

### Deliverable

- a malicious low-round `prf_msg` spike that reports:
  - `pq_friendly_ot=true`
  - `malicious_ot=true`
  - `authenticated_garbled_gc=true`
  - `security_target_pq_malicious_abort=true`

### Success Criteria

- exact `r` semantics preserved;
- both parties still hold only local shares;
- runtime remains clearly in the low-round regime;
- the classical OT path is no longer active.

### Stop Criteria

- the PQ bridge destroys the latency win;
- the seam requires replacing too much of the malicious engine;
- the resulting backend becomes harder to maintain than `Option A`.

## Phase 5: Shell Integration

Only after the bounded malicious + PQ `prf_msg` spike is honest should the repo
consider wiring it into the current one-shot stateful shell.

### Tasks

- adapt the existing one-shot shell to dispatch `prf_msg` through the adopted
  backend;
- preserve:
  - pinned-cert TLS;
  - backend identity;
  - kernel identity;
  - transcript binding;
  - split local state and locking rules.

### Deliverable

- one real one-shot `stateful_only` sign path whose `prf_msg` stage uses the
  new backend.

### Success Criteria

- sign still produces verifier-compatible output;
- both sides still approve and run independently;
- no single node can finish alone.

## Measurement Plan

Measure and compare these stages explicitly:

1. current distributed libOTe / GMW `prf_msg`
2. current low-round reference spike
3. current low-round PQ OT spike
4. `EMP-ag2pc` classical malicious spike
5. `EMP-ag2pc` PQ malicious spike

Track at least:

- end-to-end wall time;
- protocol time;
- bytes sent / received;
- round or flush count if available;
- whether the run satisfies:
  - split-key execution;
  - malicious security;
  - PQ-friendly OT.

## Decision Rule

Adopt `Option B` only if the bounded `EMP-ag2pc` path proves all of:

- a real malicious low-round garbling story;
- a realistic PQ OT seam;
- materially better real-network latency than the current libOTe / GMW path;
- maintenance burden that is lower than implementing `Option A` from scratch.

If any of those fail, record the findings and return to `Option A` as the
remaining honest path.
