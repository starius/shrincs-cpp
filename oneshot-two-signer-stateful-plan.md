# One-Shot Two-Signer Stateful Plan

## Goal

Implement a real two-machine `stateful_only` runtime as a one-shot
operator-approved tool, not a daemon.

The target properties are:

- dealerless `2-of-2`;
- malicious security with abort;
- each signer generates and stores its own private material locally;
- no signer ever stores or receives the peer's private shares;
- both operators explicitly approve the same message and `q` before signing;
- both tools print the same final signature or public key and exit;
- verifier compatibility is preserved.

This plan intentionally starts with `stateful_only`. The current `full`
stateless fallback stays out of scope.

## Why One-Shot Instead of a Daemon

The one-shot model matches the approval workflow better:

- a signer should not blindly sign whatever a remote peer asks for;
- the local operator can approve by invoking the tool with explicit command
  line arguments;
- there is no always-on signing service that can be tricked into accepting an
  unexpected request;
- the transport lifecycle is simpler because one invocation owns one setup or
  sign session.

This also gives a narrower first implementation target:

- open TLS;
- run one bounded protocol;
- update local state;
- print the final public result;
- exit.

## High-Level Model

There are only two cryptographic roles:

- signer A;
- signer B.

Each signer runs the same one-shot binary locally with:

- the local private-state directory;
- the shared public-state directory;
- the peer address;
- local cert/key;
- pinned peer cert;
- the explicit operation arguments.

For signing, both operators provide the same:

- message;
- `q`.

For setup, both operators provide the same:

- output directories;
- mode;
- capacity parameters such as `max_stateful_q`.

The tool must reject if the peer is trying to run a different operation or a
different `(key_id, message, q)` tuple.

## Scope and Non-Goals

In scope:

- a real distributed `stateful_only` setup;
- a real distributed `stateful_only` sign flow;
- local private/public state split;
- local locking;
- operator-approved one-shot CLI UX;
- TLS with pinned certs;
- manual validation and timing for:
  - `SHRINCS_L stateful_only`;
  - `SHRINCS_B stateful_only` with `Q_cap = 16`.

Out of scope:

- stateless signing;
- robustness or fairness after abort;
- background daemons;
- unattended remote signing authorization;
- redesigning the SHRINCS scheme itself.

## Security Model

Accepted assumptions:

- each signer trusts its own local files;
- a malicious peer may abort and waste capacity;
- the transport is authenticated by pinned certs.

Required properties:

- no unilateral setup completion with the peer's private share absent;
- no unilateral signing;
- no message substitution after local operator approval;
- no `q` reuse below the local watermark;
- no peer-controlled rollback of local state;
- no signer prints a final signature unless local verification succeeds.

## Core Design Decisions

### 1. One-Shot CLI Is the Approval Mechanism

The first real deployment path should not be a daemon. Operator approval is the
fact that the operator invokes the local tool with explicit arguments.

That means:

- signing requires an explicit message argument;
- signing requires an explicit `q` argument in the first version;
- setup requires explicit output directories and capacity arguments;
- the tool exits after one protocol session.

Later we may add `--q auto`, but the first secure path should require explicit
`q` on both sides so the approval flow is obvious.

### 2. Local Locking Comes Before Network Activity

Before reading or mutating the local signer state, the tool must acquire an
exclusive lock on the signer-private state directory.

Required effect:

- two concurrent local invocations cannot race the watermark or pending
  session record;
- setup and sign cannot overlap locally on the same state;
- the lock is held for the full protocol lifetime.

The first implementation can use a simple lock file plus `flock`-style
exclusive ownership semantics.

### 3. The First Distributed Kernel Is `prf_msg`

The smallest live secret-dependent sign-time kernel is `prf_msg`, so it should
be the first distributed MPC kernel.

Why start there:

- it is online and directly security-critical;
- it is much smaller than the full stateful setup batch;
- it forces the secure-kernel seam to become role-local instead of
  simulator-local;
- it exercises the real signer-to-signer message flow with minimal extra
  scheme complexity.

### 4. Setup and Sign Must Use the Same Runtime Shape

The distributed setup path and distributed sign path should both use:

- one local share per signer;
- the same TLS/session framing style;
- the same local lock discipline;
- the same local watermark/pending-session state machinery where relevant.

The main difference is only the active secure kernel:

- setup uses the distributed stateful WOTS/cache batch kernel;
- signing uses distributed `prf_msg` plus public transcript binding and
  stateful chain-value reveal.

## Required Architecture Changes

### A. Add a Role-Local Secure-Kernel Interface

The current secure-kernel seam is still simulator-shaped:

- `secure_prf_msg(lhs, rhs, ...)`
- `secure_wots_chain_batch(lhs, rhs, ...)`

The new runtime needs role-local calls instead, conceptually:

- `distributed_prf_msg(local_share, session_ctx, ...)`
- `distributed_stateful_setup_batch(local_share, session_ctx, ...)`

Where `session_ctx` owns:

- the peer connection;
- the active session id;
- authenticated transcript fields;
- low-level send/receive helpers for MPC openings.

Exit criterion:

- no active real-network code path takes both signers' private shares in one
  process.

### B. Split the Runtime Into Public and Private Results

Setup must output:

- shared public setup:
  - `key_id`
  - mode
  - `max_stateful_q`
  - public key
  - public `sl`
  - stateful chain commitments
  - public auth cache
- signer-private state:
  - party index
  - local secret shares
  - local stateful cache share
  - local watermark store

Signing must input:

- one signer-private state;
- one shared public setup;
- one approved message;
- one approved `q`.

## Current Progress

- the one-shot `sign` command is live end to end and keeps each signer on its
  own private-state directory;
- the stateful artifact format now uses per-share chain commitments, so split
  setup no longer needs to publish commitments to reconstructed secret chain
  values;
- the one-shot `setup` command now exists and builds with:
  - local secret-share sampling;
  - TLS-pinned peer agreement on setup parameters;
  - distributed stateful-chain cache-share generation;
  - split public/private persistence output.
- the one-shot runtime now reuses silent base OTs across repeated SHA-256
  batches within one setup or sign session;
- mutual TLS with pinned self-signed certs now passes OpenSSL's built-in
  handshake checks by treating the pinned peer cert as the trust anchor for
  that session.

## Current Blocker

The remaining blocker is performance, not protocol shape.

The current role-local distributed SHA-256 evaluator is good enough for the
small online `prf_msg` kernel, but it is far too slow for the offline stateful
setup batch. Even a tiny `stateful_only` setup still needs many distributed
SHA-256 chain steps, so the new one-shot `setup` path is not yet practically
validatable on the current backend.

Direct x86-to-x86 validation now gets through the one-shot TLS/session setup
and into the live distributed SHA-256 circuit, so the remaining issue is no
longer launch correctness. The active bottleneck is the evaluator shape:

- one authenticated exchange is performed per nonlinear circuit depth level;
- the current SHA-256 circuit has hundreds of depth levels per batch;
- the measured inter-host RTT is about `25 ms`, so the depth-latency floor is
  already large before local compute is counted.

The next meaningful step is therefore backend work, not more CLI shaping:

- either make the distributed SHA-256 / GMW layer much faster for large batch
  setup work;
- or replace it with a backend that preserves the split-key property while
  handling the stateful setup batch efficiently.

## CLI Shape

The first supported commands should be one-shot and explicit.

### Setup

Candidate shape:

```text
mpc_stateful_oneshot setup \
  --public-dir <dir> \
  --private-dir <dir> \
  --peer <host:port> \
  --cert <path> \
  --key <path> \
  --peer-cert <path> \
  --paramset <L|B> \
  --max-stateful-q <n>
```

Behavior:

- acquires the private-state lock;
- establishes TLS;
- runs two-party setup;
- writes local private state and shared public state;
- prints the same public key on both sides;
- exits.

### Sign

Candidate shape:

```text
mpc_stateful_oneshot sign \
  --public-dir <dir> \
  --private-dir <dir> \
  --peer <host:port> \
  --cert <path> \
  --key <path> \
  --peer-cert <path> \
  --message-hex <hex> \
  --q <n>
```

Behavior:

- acquires the private-state lock;
- checks the requested `q` against the local watermark;
- establishes TLS;
- verifies the peer supplied the same message and `q`;
- runs the distributed sign protocol;
- prints the same final signature on both sides;
- exits.

## Protocol Plan

### Phase 1. One-Shot Session Framing and Locking

Implement a shared one-shot session layer used by both setup and sign.

Deliverables:

- local exclusive lock helper for signer-private state;
- TLS session bootstrap with pinned-cert verification;
- explicit session framing carrying:
  - protocol version
  - operation kind
  - `sid`
  - `key_id` when known
  - parameter set
- fail-closed mismatch handling.

Exit criteria:

- two local sign invocations cannot race on one signer state directory;
- setup and sign reject if the peer is running a different operation or
  different session parameters.

### Phase 2. Distributed `prf_msg`

Rebuild `secure_prf_msg` as a real two-signer online MPC kernel.

Implementation target:

- each signer provides only its own `prf_share`;
- the two signers jointly evaluate the current SHA-256 two-block GMW circuit;
- masked openings are exchanged over the authenticated session channel;
- the resulting `r` is reconstructed publicly on both sides.

Requirements:

- no process receives both `prf_share` inputs;
- the session is bound to:
  - `sid`
  - `key_id`
  - message hash
  - `q`
- any post-reservation ambiguity burns `q`.

Exit criteria:

- distributed `prf_msg` matches the existing simulator result byte-for-byte on
  the same inputs;
- the active sign path no longer needs coupled `lhs/rhs` `prf_msg` inputs.

### Phase 3. One-Shot Stateful Sign Flow

Build the first real operator-approved one-shot sign command around the new
distributed `prf_msg`.

Protocol shape:

1. operator supplies message and `q`;
2. tool acquires the local lock;
3. tool loads local private state and shared public state;
4. tool checks `q > watermark_q`;
5. both sides exchange and verify:
   - operation kind
   - `key_id`
   - message hash
   - `q`
6. both sides reserve the same pending session locally;
7. both sides run distributed `prf_msg`;
8. both sides derive the same:
   - digest
   - `ctr`
   - `msg_digits`
9. both sides bind the same transcript hash;
10. both sides reveal local chain-value shares for that `q`;
11. both sides verify commitments, assemble the signature, self-verify, print
    the same signature, and advance the watermark.

Failure policy:

- if the session reaches a point where message-dependent material may already
  be exposed, failure burns `q`;
- if the peer's message or `q` disagrees before reservation, fail without
  burning local state.

Exit criteria:

- both sides print the same signature;
- the signature verifies under the shared public key;
- neither side can finish alone.

### Phase 4. Distributed Stateful Setup Batch

After distributed `prf_msg` is working, replace the coupled
`secure_wots_chain_batch(lhs, rhs, ...)` setup kernel with a real distributed
setup kernel.

Protocol shape:

1. each signer samples its own local shares;
2. both exchange commitments;
3. both exchange openings and verify;
4. both jointly run the distributed stateful WOTS/cache batch kernel;
5. both derive the same public setup artifacts;
6. each signer stores only its own cache share and local shares.

Requirements:

- the final public key must be jointly determined after commitments are fixed;
- no combined private bundle is ever written;
- both sides print the same SHRINCS public key and exit.

Exit criteria:

- verifier-compatible public key generation from two separate machines;
- each side persists only its own private state.

### Phase 5. Manual Validation Workflow

Once setup and sign are both working, the first manual validation should be:

1. run one-shot setup on both sides with matching arguments;
2. confirm both tools print the same public key;
3. run one-shot sign on both sides with the same message and `q`;
4. confirm both tools print the same signature;
5. verify that signature against the printed public key with the normal
   verifier.

The implementation is not complete until that manual end-to-end flow works.

### Phase 6. Adversarial and Operator-Facing Tests

Must-cover tests:

- wrong pinned cert;
- peer presents different operation kind;
- peer presents different message;
- peer presents different `q`;
- local signer rejects `q <= watermark_q`;
- crash or abort after reservation burns `q`;
- concurrent local invocations are blocked by the lock;
- repeated setup/sign on the same local state cannot corrupt the watermark.

## Performance Measurement Plan

After the secure path works, measure the one-shot real-network flow for:

- `SHRINCS_L stateful_only`;
- `SHRINCS_B stateful_only` with `Q_cap = 16`.

Publish separate numbers for:

- setup wall clock;
- sign wall clock;
- `prf_msg` wall clock inside sign;
- verification result.

The first goal is correctness and a safe operator flow, not optimization.
Optimization can resume after the one-shot two-signer path is correct.

## Recommended Execution Order

1. one-shot session framing and local locking;
2. role-local secure-kernel seam;
3. distributed `prf_msg`;
4. one-shot distributed sign;
5. distributed stateful setup batch;
6. one-shot distributed setup;
7. manual public-key/signature verification;
8. adversarial tests;
9. timing runs for `SHRINCS_L` and `SHRINCS_B Q_cap = 16`.

This order gives the smallest useful real milestone first:

- two machines,
- one local share each,
- one approved message,
- one verifier-compatible stateful signature,
- no unilateral signer.
