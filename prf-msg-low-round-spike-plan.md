# Low-Round `prf_msg` Spike Plan

## Goal

Run one bounded backend spike for the smallest real split-key online kernel:
stateful `prf_msg`.

The spike target is:

- two real signer processes;
- one MPC role per signer;
- one signer holds only share 0, the other only share 1;
- pinned-cert TLS transport;
- malicious security with abort;
- post-quantum-friendly OT / correlation story;
- the same public `r` output as the intended split-key stateful signer flow.

This is a backend spike, not a full signer rewrite.

## Why `prf_msg` First

`prf_msg` is the right first kernel because:

- it is the smallest real online secret-dependent kernel we still need;
- it is already isolated as a fixed two-block SHA-256 shape in the repo;
- it lets us test the actual two-signer backend boundary without first solving
  the much larger stateful setup batch;
- it gives a clean success metric against the current distributed GMW result,
  which is about `284.5 s` on the real link.

If a new backend family cannot make split-key `prf_msg` practical, it is very
unlikely to make stateful setup practical.

## Scope

In scope:

- backend work only for stateful `prf_msg`;
- one-shot two-signer execution model;
- real two-machine validation;
- low-round online execution;
- optional standalone spike binary or tool if that keeps the experiment small.

Out of scope:

- stateful WOTS/cache setup batch;
- stateless signing;
- `SHRINCS_B`;
- broad refactors to the existing libOTe GMW backend;
- proving a final production-ready backend architecture.

## Hard Constraints

The spike must preserve these properties:

- each signer generates and stores only its own private share material;
- no process may need both parties' `prf_share` inputs at evaluation time;
- the resulting `r` must remain deterministic for the fixed split key and
  message;
- no signer may be able to bias the completed `r` unilaterally;
- the online transport remains mutually authenticated with pinned certs;
- the backend target remains malicious with abort, not merely semi-honest;
- the OT / correlation layer should remain compatible with a PQ-friendly story.

## Preferred Backend Direction

The preferred backend family for this spike is:

- low-round malicious garbling / authenticated garbling for the SHA-256
  circuit;
- paired with a PQ-friendly OT / correlation layer.

Why this direction is preferred:

- it attacks the real blocker directly: too many online round trips;
- SHA-256 is already a Boolean-circuit workload, so garbling fits the shape;
- low-round garbling trades many tiny interactions for a few larger payloads;
- it keeps the split-key two-signer execution model intact.

The current distributed GMW backend remains the baseline, not the direction to
extend for this spike.

## Questions The Spike Must Answer

1. Can we execute the existing two-block stateful `prf_msg` circuit in a fixed
   small number of online rounds?
2. Can both signers finish with the same public `r` without either signer ever
   loading the other share?
3. Can the malicious-with-abort story be kept coherent for this kernel?
4. Can the OT / correlation layer stay compatible with the repo's PQ goals?
5. Are the real-link runtime and payload sizes plausibly good enough to justify
   extending the same backend to one stateful chain step next?

## Spike Structure

### Phase 1. Freeze The Kernel Contract

Keep the spike contract as small as possible:

- inputs:
  - local `prf_share`
  - public `pk_seed`
  - public message bytes
- output:
  - public `r`
- semantics:
  - match the current stateful `prf_msg` meaning exactly
  - no fresh-signature randomness introduced by the backend

The spike should not try to generalize the backend seam yet.

### Phase 2. Build A Minimal Backend Adapter

Add a tiny adapter layer for the new backend, ideally isolated from the
existing GMW implementation.

The adapter should expose only one operation for now:

- `distributed_prf_msg(local_share, pk_seed, message, session_ctx) -> r`

The session context may reuse:

- the current one-shot TLS transport pattern;
- pinned-cert peer authentication;
- the current role-local split persistence layout.

### Phase 3. Implement A Standalone Two-Signer `prf_msg` Tool

Build the smallest runnable operator-facing spike:

- one-shot invocation on both machines;
- explicit message on the command line;
- explicit local private directory / share input;
- both sides print the same `r` and exit;
- local exclusive lock if the spike reuses signer-local stores.

This tool is allowed to be spike-specific if that keeps the change bounded.

### Phase 4. Validate Security-Critical Behavior

The first validation pass must check:

- same message + same split key => same `r` on both sides;
- different message => different `r`;
- one signer alone cannot complete;
- mismatched message is rejected;
- mismatched key id / split state is rejected;
- wrong pinned cert fails closed;
- output is transcript-bound enough that one signer cannot switch the completed
  message after the other signer has committed to the run.

### Phase 5. Measure The Real Link

Measure on the real two-machine path:

- total wall clock per signer;
- online round count;
- total bytes sent / received;
- any setup or preprocessing cost that must happen per run;
- any reusable preprocessing cost that can be amortized.

The comparison baseline is the current distributed GMW one-shot sign path:

- about `284.5 s` for `prf_msg`;
- about `0.7 - 0.9 MB` of online traffic per signer.

### Phase 6. Decide

Make one explicit decision after the measurement:

- `Proceed`
  Meaning:
  - the low-round backend makes split-key `prf_msg` practically better than
    the GMW baseline and is worth extending to one stateful chain step.

- `Stop`
  Meaning:
  - the backend still fails the latency target or does not fit the malicious /
    PQ constraints cleanly enough to justify more integration.

## Success Criteria

The spike succeeds if all of the following are true:

1. Two signers complete the one-shot `prf_msg` run with only local shares.
2. The online interaction count is fixed and small enough that RTT is no
   longer the dominant order-of-magnitude cost.
3. Runtime lands in clear improvement territory over the current baseline.
4. The security story is still coherent for malicious-with-abort execution.
5. The result is strong enough to justify using the same backend family for one
   stateful chain step next.

## Practical Targets

Targets for the spike:

- preferred online rounds: single-digit;
- preferred wall clock: low seconds;
- acceptable wall clock for a first win: well below `30 s`;
- anything still in the multi-minute range should be treated as a failure for
  this spike.

These are spike targets, not final product promises.

## Failure Criteria

Stop the spike if any of the following become true:

- the backend still needs many sequential online rounds tied to SHA depth;
- the implementation requires both shares in one process at any point;
- keeping malicious-with-abort semantics would require a much larger protocol
  compiler effort than the spike warrants;
- the PQ OT story becomes unclear or incompatible with the chosen backend;
- the measured runtime still lands in the same rough multi-minute regime as the
  current distributed GMW path.

## Deliverables

If the spike succeeds:

- one new repo doc note recording the backend choice and measured result;
- one runnable two-signer `prf_msg` spike command or tool;
- measured wall clock, rounds, and byte counts;
- a concrete follow-on plan for one distributed stateful chain step.

If the spike fails:

- recorded failure reason in `TODO.md`;
- measured evidence showing why the backend family was rejected;
- return to backend search with narrower requirements.

## Recommended Next Step After This Spike

If the spike succeeds, the next bounded extension should be:

- one honest distributed stateful chain step, not full setup.

That is the smallest next proof that the backend can handle the setup path's
real dependency structure.
