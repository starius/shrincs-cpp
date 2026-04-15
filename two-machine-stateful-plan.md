# Two-Machine Stateful Plan

## Goal

Implement a real two-machine `stateful_only` runtime that is safe under the
current v0 target:

- dealerless `2-of-2`;
- malicious security with abort;
- local files are trusted on each signer's own machine;
- no signer ever stores or receives the other signer's private shares;
- verifier compatibility is preserved.

This plan is intentionally limited to the `stateful_only` path first. The
current `full` stateless fallback remains out of scope for this branch.

## Current Implementation Note

The split persistence / signer-local watermark work can proceed directly on the
current codebase, but the remaining setup/sign phases depend on one unresolved
backend boundary:

- the current libOTe SHA-256 / GMW code still evaluates both MPC roles inside
  one process;
- the existing TLS worker only outsources Beaver-triple generation, not one
  signer's live circuit role.

So the later phases of this plan require either a distributed secure-kernel
runtime or a backend swap that already provides one active MPC role per signer
machine.

## Security Target

After this work, the supported `stateful_only` deployment should satisfy:

- each signer generates its own secret shares locally;
- plaintext private shares never leave their home machine;
- setup is a real two-party protocol, not a local simulator that samples both
  sides in one process;
- no single machine can sign alone;
- no single machine can choose the final public key unilaterally after
  commitments are fixed;
- the signer can only produce signatures for the message bound into the active
  transcript;
- a malicious peer can cause aborts or capacity loss, but not forgeries or key
  extraction.

The allowed trust boundary is local operational trust:

- each signer may trust its own local files;
- rollback protection may therefore be operational rather than cryptographic;
- transport authentication still uses TLS with pinned certs.

## Non-Goals

- do not solve stateless signing in this branch;
- do not add robustness or identifiable abort;
- do not redesign the SHRINCS scheme itself;
- do not depend on a shared filesystem or a setup bundle that contains both
  parties' private material.

## Core Design Decisions

### Roles

There are only two cryptographic roles:

- signer A;
- signer B.

`Operator` is not a protocol role. It is just the human or service that starts
and manages one signer on its own machine.

### Setup Ownership

Each signer machine must:

- generate its own local seed shares;
- commit to them before learning the peer openings;
- verify the peer openings;
- derive only its own persisted private artifacts;
- persist the common public artifacts.

No machine should ever write a combined setup directory containing both
parties' private shares.

### Stateful Session Model

Stateful session tracking should move from "full history log as source of truth"
to a forward-only watermark model with a tiny pending-session record.

Persisted state per signer should include:

- `watermark_q`: highest burned-or-consumed stateful index;
- optional pending session record:
  - `sid`
  - `q`
  - message hash
  - transcript hash if available
  - phase/status

Semantics:

- `q` is 1-based;
- fresh state starts at `watermark_q = 0`;
- any `q <= watermark_q` is permanently unavailable;
- normal signing auto-selects `q = watermark_q + 1`;
- manual `q` selection is allowed only for recovery and must require
  `q > watermark_q`;
- choosing a larger `q` burns all skipped values.

This keeps storage constant-size while allowing drift recovery if the two
machines temporarily diverge.

### Failure Policy

Under malicious-with-abort semantics:

- successful signing advances `watermark_q` to the signed `q`;
- any locally detected unsafe or ambiguous failed session also advances
  `watermark_q` to that `q`;
- a signer must never reuse a `q` after reserving it for a session that may
  have revealed message-dependent material.

This allows capacity loss under attack, but avoids forgery risk from reuse.

## Implementation Plan

### Phase 1. Split Persistence and Runtime Roles

Replace the simulator-style persisted setup model with per-machine records.

Deliverables:

- one persisted private record format per signer, containing only:
  - local secret shares
  - local stateful cache/share data
  - local watermark / pending-session state
  - common public metadata
- one public metadata record format shared by both signers;
- CLI/runtime separation between:
  - setup server / signer daemon behavior
  - operator-facing setup and sign commands

Required code changes:

- stop loading both parties' private shares into one process for the active
  real-network path;
- stop writing paired private-material bundles in persistence;
- keep the local simulator path only as a separate test harness.

Exit criteria:

- a production-style signer process can start with only one party's private
  artifacts on disk;
- there is no active real-network command path that requires both parties'
  private shares locally.

### Phase 2. Real Two-Party Setup

Turn setup into a network protocol between the two signers.

Protocol shape:

1. each signer samples its local shares;
2. each signer sends commitments;
3. each signer opens and verifies;
4. both signers jointly derive public artifacts and local private state;
5. both signers persist their own private state plus the common public state.

Required properties:

- setup aborts on any commitment/opening mismatch;
- each side proves consistency of the shares it contributes to the MPC-backed
  setup kernels already used for `stateful_only`;
- the resulting public key is jointly determined by both committed inputs.

Exit criteria:

- neither side can choose the final key unilaterally after seeing the peer's
  opening;
- each side ends setup with only its own private shares persisted;
- verifier compatibility of the resulting public key and signatures is
  unchanged.

### Phase 3. Real Two-Party Stateful Signing

Replace the single-process `simulate_local_stateful_sign(...)` flow with a
networked signing session between the two signer daemons.

Protocol shape:

1. operator requests signing on one signer;
2. signer chooses `q = watermark_q + 1` unless an explicit recovery `q` is
   requested;
3. both signers create a pending session for the same `(sid, q, message hash)`;
4. both signers run the existing secret-dependent MPC work:
   - `prf_msg`
   - stateful chain-value reveal for the selected `q`
5. both signers bind and verify the same public transcript;
6. both signers either:
   - commit success and advance `watermark_q`, or
   - burn `q` and advance `watermark_q`.

Requirements:

- the peer must not be able to switch the message after reservation;
- the peer must not be able to make us sign under a different `q` than the one
  locally reserved;
- the final signature must still self-verify before local success is recorded.

Exit criteria:

- no signer can complete a stateful signature without the peer;
- repeated attempts with the same `q` are rejected locally;
- the resulting signature is byte-for-byte verifier-compatible.

### Phase 4. Watermark and Pending-Session Store

Replace or wrap the current append-only session log with a compact signer-local
state store.

Store contents:

- `key_id`
- `watermark_q`
- optional pending session record

Operations:

- initialize fresh signer state;
- reserve next or explicit recovery `q`;
- attach transcript hash / progress markers;
- finalize success;
- burn and clear pending session;
- recover cleanly after restart.

Crash-handling rules:

- if a pending session exists at startup, the signer must either:
  - resume it safely, or
  - treat its `q` as burned and raise `watermark_q`.

Exit criteria:

- no unbounded growth in local state tracking;
- drift recovery is possible by manually choosing an unused larger `q`;
- stale `q` reuse is prevented across restarts.

### Phase 5. Transport and Session Authentication Hardening

Keep the current TLS-with-pinned-certs transport, but make the protocol framing
explicitly signer-to-signer rather than coordinator-to-helper.

Requirements:

- authenticate peer identity at the signer role level;
- bind every request/response to the active `sid`, `q`, and message hash;
- fail closed on pin mismatch or transcript mismatch;
- keep the transport reusable across setup and sign sessions.

Exit criteria:

- transport compromise is outside scope, but authenticated peer confusion is
  not possible inside the protocol;
- the wire protocol is no longer just a triple-worker RPC surface for the
  supported real-network `stateful_only` flow.

### Phase 6. Fault Tests and Adversarial Cases

Add tests for the real two-machine model.

Must-cover cases:

- one side sends a different commitment opening during setup;
- one side attempts to resume with a different `q`;
- one side attempts to sign a different message under the same `sid`;
- one side aborts after reservation;
- one side restarts with a pending session on disk;
- one side asks for a manual recovery `q` below or equal to `watermark_q`;
- one side asks for a manual recovery `q` above the cap in truncated
  `SHRINCS_B`.

Success condition:

- all such cases either fail closed or burn capacity safely;
- none produce a valid signature for the wrong message;
- none permit `q` reuse.

### Phase 7. Supported Performance Baselines

Once the above is correct, rerun only the supported real-network stateful
tracks:

- `SHRINCS_L`, `stateful_only`, full range;
- `SHRINCS_B`, `stateful_only`, `Q_cap = 16`.

Record:

- setup time;
- sign time;
- whether the run used same-arch fast OT or cross-arch portable OT;
- any change from the current helper-worker transport numbers.

This branch is complete only after the real two-signer runtime has updated
timing numbers in `TODO.md`.

## Recommended Order

Implement in this order:

1. split persistence and signer-local private artifacts;
2. add watermark/pending-session store;
3. refactor stateful signing into an RPC-friendly signer-to-signer session;
4. implement real two-party setup;
5. implement real two-party stateful signing;
6. add adversarial tests;
7. rerun the supported real-network baselines.

This order keeps the main security boundary changes ahead of transport polish
and performance measurement.

## Definition of Done

This plan is done when all of the following are true:

- each signer generates and stores only its own private shares;
- real-network `stateful_only` setup is a true two-party committed protocol;
- real-network `stateful_only` signing requires both signers online;
- `watermark_q` and pending-session handling prevent reuse across crashes and
  operator recovery flows;
- `SHRINCS_L` and truncated `SHRINCS_B` stateful signatures remain
  verifier-compatible;
- updated real-network performance numbers are recorded in `TODO.md`.
