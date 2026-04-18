# EMP-ag2pc Stateful SHRINCS-L Plan

## Goal

Implement a real two-signer `SHRINCS_L stateful_only` path on top of the
working `EMP-ag2pc` backend-swap spike, while keeping the existing deployment
shape:

- two remote signers;
- one-shot operator-approved commands, not daemons;
- pinned-cert TLS transport;
- split local state and watermark handling;
- verifier-compatible SHRINCS signatures.

## Current Outcome

The bounded implementation now works end to end on the real two-signer
TLS-pinned runtime:

- setup succeeds for `max_stateful_q=1`;
- sign at explicit `q=1` succeeds;
- both signers print the same signature;
- the built-in normal verifier accepts that signature before it is printed.

The remaining blocker is narrower than the original plan:

- the recombined bounded cache and public auth cache match the cleartext
  reference;
- but the saved shared public setup still differs from the cleartext reference
  in `public_sl`, the saved share-commitment vector, and the resulting public
  key;
- so the end-to-end bounded flow is real, but the setup public-artifact path
  is not yet reference-faithful.

The first bounded target is:

- `SHRINCS_PARAMSET=L`
- `mode=stateful_only`
- `max_stateful_q=1`

That means:

- one real stateful WOTS leaf is provisioned;
- all later stateful leaves remain deterministic public placeholders, exactly
  as in the current truncated-capacity design;
- the first useful milestone is one honest setup and one honest sign at
  `q=1`.

## Why This Scope

The current repo state already proves three important facts:

1. The one-shot split-key stateful shell exists.
2. The current distributed GMW backend is security-aligned but too
   round-trip-heavy.
3. The bounded `EMP-ag2pc` `prf_msg` spike already gives the right latency
   shape on the real link.

Using `max_stateful_q=1` keeps the first implementation narrow:

- secret MPC setup work is only one WOTS leaf cache, not the whole
  `q=1..HSF+1` range;
- secret MPC sign work is only:
  - one split-key `prf_msg`;
  - one stateful WOTS signature for `q=1`;
- the rest of setup remains public assembly over deterministic placeholder
  leaves and already-existing public verification logic.

This is the smallest version of "whole stateful SHRINCS-L" that still proves
the end-to-end architecture honestly.

## Current Starting Point

What already exists:

- split public/private persistence;
- signer-local watermark state and pending-session handling;
- one-shot stateful setup and sign CLI shape in
  `tools/mpc_stateful_oneshot/main.cpp`;
- pinned-cert TLS session code in that one-shot tool;
- a working two-machine malicious low-round `EMP-ag2pc` spike for the fixed
  split-key `prf_msg` kernel;
- exact `prf_msg` semantics on the real link with low-second runtime.

What is still missing:

- `EMP-ag2pc` is still a standalone raw-socket spike, not yet embedded under
  the one-shot shell;
- no `EMP-ag2pc` implementation exists yet for the stateful WOTS chain/cache
  work;
- the current one-shot setup/sign code still uses the distributed GMW SHA
  evaluator assumptions, not the new low-round backend.

## Key Design Decision

Do not widen to full-range stateful setup first.

The first full end-to-end target is:

- `stateful_only`
- `SHRINCS_L`
- `max_stateful_q=1`
- setup
- sign at explicit `q=1`
- verify with the normal verifier

Only after that works should the backend be widened to:

- larger `max_stateful_q`
- or `SHRINCS_B`

## Performance Expectation

The target should stay in the same rough latency class as the bounded
`EMP-ag2pc` `prf_msg` spike, not the old distributed GMW path.

Reason:

- `prf_msg` is one fixed two-block SHA-256 kernel;
- `SHRINCS_L` WOTS uses `W=4`, so each chain has only `W-1=3` hash steps;
- a batched `q=1` stateful WOTS setup/sign kernel should therefore look like
  "about three SHA batches across 64 chains", not hundreds of interactive
  depth rounds.

So the intended first-budget expectation is:

- `prf_msg`: about the current low-second result;
- `q=1` sign: still low-single-digit seconds, or at worst clearly below the
  old minutes-scale GMW path;
- `q=1` setup: same order of magnitude as one small WOTS cache build plus
  public assembly.

This is a planning expectation, not a claim.

## Architecture Direction

Keep the current outer shell and swap only the secure kernels needed for the
bounded stateful path.

The intended stack is:

1. One-shot operator CLI
2. Pinned-cert TLS transport
3. Split persistence and watermark state
4. Narrow backend-owned kernels:
   - `distributed_prf_msg(...)`
   - `distributed_stateful_wots_q1_cache(...)`
   - `distributed_stateful_wots_q1_sign(...)`
5. Existing public SHRINCS assembly and verification code

Do not rewrite the one-shot operator model.

## Phase 1: Embed EMP-ag2pc Under The Existing TLS Shell

The current `EMP-ag2pc` spike uses raw `NetIO`.

That is acceptable for feasibility, but not for the repo's actual runtime
shape. The first implementation task is therefore to rehost the backend under
the same TLS-pinned session model already used by the one-shot tool.

### Tasks

- define a narrow transport adapter so the `EMP-ag2pc` kernel can run over the
  same pinned-cert TLS channel shape used by `mpc_stateful_oneshot`;
- keep explicit backend identity and transcript binding;
- preserve the current one-shot launch model where both operators pass the
  same public parameters explicitly.

### Deliverable

- one repo-local backend path where the `EMP-ag2pc` `prf_msg` kernel is driven
  through the same TLS-pinned one-shot session machinery as the rest of the
  stateful shell.

### Success Criteria

- same exact `r` as the current validated `EMP-ag2pc` spike;
- no raw-socket-only side path remains required for the bounded runtime;
- peer pin mismatch still fails closed before any MPC work.

## Phase 2: Replace Online `prf_msg` In The One-Shot Signer

Once transport is aligned, make the one-shot signer use the low-round backend
for the real online `prf_msg` step.

### Tasks

- add a backend selector / seam in the one-shot stateful runtime;
- dispatch `prf_msg` through the TLS-hosted `EMP-ag2pc` path;
- keep the existing transcript binding and local self-verification checks.

### Deliverable

- the real one-shot `stateful_only` signer computes `r` with `EMP-ag2pc`
  instead of the old distributed GMW evaluator.

### Success Criteria

- the one-shot sign flow still prints the same signature on both sides;
- `r` matches the direct reference layout exactly;
- the sign path still respects explicit `q`, watermark, and pending-session
  rules.

## Phase 3: Add A Bounded Stateful WOTS Cache Kernel For `q=1`

This is the first new secure kernel beyond `prf_msg`.

The bounded target is not a generic full-range setup engine. It is only:

- derive the real stateful WOTS chain cache for `q=1`
- under split-key malicious low-round execution
- for `SHRINCS_L`

Everything else in `max_stateful_q=1` setup can remain public assembly around
that output.

### Tasks

- define the exact secret kernel contract for the `q=1` stateful WOTS cache;
- keep the existing share-based stateful chain layout and address derivation;
- batch all 64 chains per step;
- return the same cache/share shape already expected by public setup code.

### Deliverable

- one backend-owned `q=1` stateful cache builder for `SHRINCS_L`.

### Success Criteria

- recombined cache bytes match the current trusted reference path exactly;
- setup no longer needs the old distributed GMW SHA path for the bounded
  `q=1` case;
- runtime stays in the expected low-round regime.

### Stop Criteria

- if the `EMP-ag2pc` embedding for chained SHA steps loses the low-round
  advantage badly;
- if the cache shape cannot be matched without a much larger rewrite.

## Phase 4: Finish `max_stateful_q=1` Setup

Once the real `q=1` cache exists, finish the whole bounded setup flow.

### Tasks

- compute the public commitments for `q=1` from the MPC-derived cache shares;
- keep placeholder leaves for all `q > 1`;
- assemble `PK.sl`, the stateful auth material, and the persisted split setup
  exactly as today;
- persist `max_stateful_q=1` and fresh `watermark_q=0`.

### Deliverable

- a full two-signer one-shot `setup` for:
  - `SHRINCS_L`
  - `stateful_only`
  - `max_stateful_q=1`

### Success Criteria

- both sides print the same public key;
- both sides persist only their own local private state;
- inspect output shows:
  - `mode=stateful_only`
  - `max_stateful_q=1`
- later sign at `q=1` is accepted and `q=2` is rejected.

## Phase 5: Add A Bounded Stateful WOTS Signing Kernel For `q=1`

Signing still needs the actual revealed chain values for the selected message.

For the bounded target, that means:

- derive the message-dependent WOTS signature values for `q=1`
- using the same low-round backend
- while the rest of the signature assembly remains public and already tested.

### Tasks

- define the exact kernel contract for the `q=1` revealed chain values;
- reuse the existing `msg_digits` path and transcript binding from the one-shot
  signer;
- keep commitment verification against the public setup artifacts before
  assembling the final signature.

### Deliverable

- one backend-owned `q=1` WOTS signing kernel integrated into the one-shot
  sign flow.

### Success Criteria

- both sides print the same final signature;
- the local verifier accepts it;
- the signature matches what the reference path would produce for the same
  split setup and message.

## Phase 6: End-To-End Validation

Validate the whole bounded flow exactly in the intended deployment shape.

### Required run

- two remote x86 hosts;
- same pinned-cert TLS setup already used by the one-shot tooling;
- `SHRINCS_PARAMSET=L`;
- `stateful_only`;
- `max_stateful_q=1`;
- one real setup;
- one real sign at `q=1`;
- one verify.

### Required checks

- both setup sides print the same SHRINCS public key;
- both sign sides print the same SHRINCS signature;
- verifier accepts;
- `q=1` is consumed;
- retry at `q=1` is rejected by the watermark;
- request at `q=2` is rejected because `max_stateful_q=1`.

## Measurement Plan

Record at least:

1. `setup` wall time for `max_stateful_q=1`
2. `sign` wall time for `q=1`
3. backend-specific timing split:
   - `prf_msg`
   - WOTS cache setup kernel
   - WOTS sign kernel
4. bytes sent / received if available

Compare against:

- current distributed GMW one-shot `q=1` sign path
- bounded `EMP-ag2pc` `prf_msg` spike

## Decision Rule

Treat this bounded implementation as successful only if all of these are true:

- the whole `SHRINCS_L stateful_only max_stateful_q=1` flow works end to end
  over the real two-host TLS setup;
- setup and sign stay in the expected low-round performance class;
- verifier compatibility is preserved;
- no side ever loads the other side's private share;
- watermark / explicit-`q` rules stay intact.

If that succeeds, the next widening step is:

- more `q` values for `SHRINCS_L`

not:

- `SHRINCS_B`
- stateless work
- full-range stateful setup

Those stay out of scope until the bounded `q=1` implementation is proven.
