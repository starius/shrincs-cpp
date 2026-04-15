# SHRINCS_L Two-Signer Demo Plan

## Goal

Run one bounded implementation push toward a real two-signer
`SHRINCS_L stateful_only` demo on two machines.

The target demo is:

- one-shot operator-approved setup;
- one-shot operator-approved sign;
- split private state, shared public state;
- pinned-cert TLS transport;
- verifier-compatible public key and signature;
- both signers print the same public result and exit.

This is a demo push, not a claim that the current backend is the final answer.

## Why This Is Worth Trying

The current real-network backend is clearly the wrong long-term shape for large
stateful setup work, but `SHRINCS_L` may still be demoable because:

- `W - 1 = 3`, so the WOTS chain depth is small;
- the online `PRF_msg` kernel is much smaller than full setup;
- one fully batched stateful step may still land in "tens of seconds" rather
  than "hours".

So the plan is to try one focused `SHRINCS_L` demo push before switching fully
to backend search/research.

## Scope

In scope:

- `SHRINCS_L`
- `stateful_only`
- real two-signer one-shot flow
- x86-to-x86 real-network validation

Out of scope:

- `SHRINCS_B`
- stateless signing
- new scheme changes
- broad optimization work beyond what is needed to judge demo viability

## Success Criteria

This demo push succeeds if all of the following are true:

1. Two machines can complete one-shot `setup` and both print the same
   verifier-compatible public key.
2. Two machines can complete one-shot `sign` and both print the same
   verifier-compatible signature.
3. The normal verifier accepts that signature under the printed public key.
4. The sign path is in demo territory:
   - ideally well under `1 min`;
   - at worst, still short enough to present as a live run without feeling
     broken.
5. Setup is slow but still demonstrable:
   - ideally in the low-minutes range;
   - if slower, still finite and explainable.

## Failure / Stop Criteria

Stop the demo push and switch to backend research if any of the following
become true:

- one-shot `sign` still cannot complete after targeted batching/runtime fixes;
- one-shot `setup` remains so slow that even `SHRINCS_L`, `max_stateful_q = 1`
  is not realistically demoable;
- the remaining work is clearly dominated by per-level interactive latency in
  the current SHA-256 / GMW backend rather than missing protocol plumbing;
- the next useful step would require a backend family change rather than an
  implementation-level cleanup.

## Execution Plan

### Phase 1. Measure The Smallest Real Demo Path

Use the existing one-shot two-signer runtime and focus on the smallest
meaningful `SHRINCS_L` path:

- x86-to-x86 only;
- `stateful_only`;
- `max_stateful_q = 1` first;
- direct binary invocation if wrappers add noise.

Goal:

- establish whether setup and sign complete at all under the current backend;
- record:
  - setup wall clock;
  - sign wall clock;
  - `PRF_msg` portion;
  - verifier result.

### Phase 2. Exhaust The Obvious Batching Levers

Try only the batching/runtime controls that could materially affect demo
viability without changing the backend family:

- increase `SHRINCS_ONESHOT_HASH_BATCH_JOBS` where it can reduce the number of
  SHA batch invocations;
- keep session-scoped base-OT reuse;
- keep direct real-network runs free of wrapper rebuild overhead;
- check whether the current SHA circuit shape can be invoked with the largest
  useful batch size for the `SHRINCS_L` setup/sign workloads.

This phase is bounded. If it does not move the demo into a plausible range,
stop.

### Phase 3. Demo The Online Path First

If full setup remains the long pole, prioritize proving that the online
two-signer stateful sign is demoable:

- complete one real setup once if necessary;
- then run one-shot `sign`;
- verify the produced signature immediately.

This gives the highest-value visible result even if setup remains awkward.

### Phase 4. Decide

After the measurement pass, make one explicit decision:

- `Proceed with demo`
  Meaning:
  - setup and sign are both real and presentable enough for `SHRINCS_L`.

- `Switch to backend research`
  Meaning:
  - the current backend remains too interactive even for the bounded
    `SHRINCS_L` demo target.

## Deliverables

If the demo push succeeds:

- recorded one-shot `SHRINCS_L stateful_only` setup/sign timings in `TODO.md`;
- a documented manual run recipe in `MPC-RUNNING.md` if needed;
- one verified public key + signature example from the two-signer flow.

If the demo push fails:

- recorded timings showing where it failed;
- a precise note in `TODO.md` that the blocker is backend shape, not missing
  protocol plumbing;
- transition to backend search/research as the next planned work.

## Recommendation

Do exactly one bounded demo push on `SHRINCS_L stateful_only`.

If it lands, we get a real two-machine demo before changing backend families.
If it does not, stop quickly and move to low-round backend research.
