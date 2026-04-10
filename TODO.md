# TODO

## Decision Log

These are decisions made autonomously while moving the stateful MPC plan forward.

### 1. Freeze current code semantics for the first PoC

Decision:

- Treat the current repository implementation as the PoC reference, even where it
  differs from the written spec.

Current example:

- `prf_msg` in the code is a SHA-256-based keyed expander, not literal
  HMAC-SHA-256.

Reason:

- keeps the first MPC port aligned with the code that is actually being built and
  tested;
- avoids mixing "spec cleanup" with "MPC implementation" in the same milestone.

Follow-up:

- after the first end-to-end PoC works, decide whether to migrate to strict spec
  semantics in a separate project slice.

### 2. Start with `SHRINCS_L`

Decision:

- Use `SHRINCS_L` as the first full dealerless setup/signing target.

Reason:

- the standard stateful signature format still requires `PK.sl`;
- therefore setup cost dominates the first no-modification PoC;
- `SHRINCS_L` is much cheaper than `SHRINCS_B` for full secret setup work.

Follow-up:

- benchmark `SHRINCS_B` only after the `SHRINCS_L` path works end to end.

### 3. Use `shrinks-dev` for heavy work

Decision:

- keep editing and primary sources local;
- do builds, tests, installs, and other heavy work on `ssh shrinks-dev`.

Reason:

- local machine is slow and shared with other work;
- remote machine is disposable and can be provisioned freely.

Follow-up:

- add scripts/notes so remote sync/build/test is repeatable.

### 4. Stay dealerless from the start

Decision:

- do not implement a dealer/trusted-setup fallback path, even as a shortcut.

Reason:

- the user explicitly ruled that out;
- it would bias the architecture in the wrong direction.

### 5. Aim for malicious security with abort in v0

Decision:

- v0 targets malicious security with abort, not robustness or identifiable abort.

Reason:

- that is the narrowest version that still satisfies the stated security bar;
- it is realistic for the first end-to-end prototype.

### 6. Commit the full dealerless share bundle with one SHA3-256 digest per party

Decision:

- for simulator/setup v0, commit each party's `(seed_share, prf_share, pk_seed_share)`
  as one structured SHA3-256 digest, not three separate commitments.

Reason:

- it keeps the commit/open step simple and deterministic;
- it avoids selective-opening ambiguity inside the local simulator;
- it is enough for the dealerless 2-of-2 PoC path.

Follow-up:

- if later we need finer-grained auditing or partial reruns, revisit whether the
  setup commitment should be split into multiple domain-separated fields.

### 7. Use XOR-split cleartext chain-cache shares in the simulator

Decision:

- until `secure_wots_chain_batch(...)` exists, derive the cleartext stateful
  chain cache once and split it into random XOR shares for the two local parties.

Reason:

- it preserves the intended online data flow:
  each party releases only its share of the selected chain value;
- it lets the protocol/state layer advance before the real MPC backend lands;
- it stays honest about what is and is not already secure.

Follow-up:

- replace this simulator-only cache splitting with secure offline chain
  generation as soon as the MPC kernel layer starts.

### 8. Require fresh state logs per simulated key

Decision:

- `simulate_local_setup(...)` refuses to start if either party log already
  contains sessions.

Reason:

- reusing a `q` log across different simulated keys is operationally dangerous;
- the local simulator should fail closed on state hygiene.

Follow-up:

- later, add explicit key identifiers to the state log so reuse can be detected
  more precisely.

### 9. Use fixed-size binary files for the simulator persistence layer

Decision:

- persist the local simulator state as a small set of fixed-layout binary files
  (`party0.bin`, `party1.bin`, `public.bin`) plus per-party append-only logs.

Reason:

- it keeps round-trip loading simple and deterministic;
- it avoids bringing in a serialization dependency before the real MPC backend;
- it is sufficient for the current single-version PoC.

Follow-up:

- if the persisted format starts changing often, add a versioned header before
  exposing it beyond local research use.

### 10. Keep the secure-kernel seam narrow

Decision:

- define the current backend seam around only:
  - seed-share sampling,
  - online `secure_prf_msg`,
  - offline stateful chain-cache splitting/generation.

Reason:

- that matches the actual secret/public split of the stateful path;
- it avoids pushing public digesting, grinding, tree building, or signature
  assembly behind an MPC abstraction prematurely;
- it gives the future real backend a small, testable contract.

Follow-up:

- when the real MPC backend arrives, implement it behind the same interface
  before widening the boundary for any new features.

### 11. Bind simulator state to an explicit key identifier

Decision:

- derive a `key_id` from `(PK.seed, PK.root)` and bind it into:
  - persisted simulator setup,
  - per-party state logs,
  - inspection output.

Reason:

- this prevents accidentally reusing a state log across different simulated
  public keys;
- it makes saved setups auditable without reconstructing context mentally.

Follow-up:

- if the public-key encoding changes later, keep the `key_id` derivation stable
  or version it explicitly.

### 12. Use `libOTe` `MR_KYBER + KOS` as the first real OT spike

Decision:

- use `libOTe` with:
  - `MR_KYBER` for PQ base OT,
  - `KOS` for malicious OT extension,
  - and the no-Boost local-socket path for the first repo-integrated spike.

Reason:

- it is the narrowest upstream-supported path that satisfies the current
  malicious-security and PQ-OT requirements;
- it builds cleanly on `shrinks-dev` without dragging in `boost` or `libsodium`;
- it is a better first integration target than starting with a custom
  `liboqs` fork before we have even proven the OT stack from this repo.

Follow-up:

- once `secure_prf_msg(...)` is being integrated for real, reevaluate whether to
  keep `MR_KYBER` or swap the base-OT layer to explicit `ML-KEM` via `liboqs`.

### 13. Validate the OT substrate as a standalone repo-local smoke test first

Decision:

- add a standalone `tools/mpc_ot_smoke` target and a remote runner before
  wiring any of the OT stack into `secure_kernels`.

Reason:

- it separates "does this dependency stack actually build, link, and run from
  our repo?" from the much harder problem of designing a secure `prf_msg` 2PC;
- it gives a repeatable remote check for the chosen malicious/PQ OT substrate;
- it keeps backend integration failures easier to localize.

Follow-up:

- reuse the same dependency/bootstrap path when the first `libOTe`-backed
  `secure_prf_msg(...)` backend starts.

### 14. Treat stateful `prf_msg` as a fixed two-block SHA-256 kernel

Decision:

- decompose the current stateful `prf_msg(...)` call shape as:
  - block 0: `sk_prf[16] || pk_seed[16] || opt_rand[16] || message[0..15]`
  - block 1: `message[16..31] || counter_be(0) || padding || bitlength`
- and capture that layout explicitly in code before implementing the real
  backend.

Reason:

- for the current stateful path, `message` is fixed at 32 bytes and
  `opt_rand == pk_seed`, so the online kernel is much narrower than a generic
  variable-length hash;
- only the first 16 bytes of block 0 are secret, while block 1 is fully public;
- this sharply narrows the circuit/backend design space for the first real
  `secure_prf_msg(...)` attempt.

Follow-up:

- use the layout helper as the basis for deciding whether the first real
  backend should:
  - evaluate a fixed SHA-256 compression circuit,
  - or split the protocol further around the public second block.

## Next Implementation Steps

1. Start the first real `secure_prf_msg(...)` backend design behind
   `secure_kernels`, using the now-validated `libOTe` dependency path.
2. Decide the secure evaluation strategy for `prf_msg` itself:
   - garbled circuit,
   - binary GMW,
   - or another small custom 2PC construction.
   The new stateful block-layout helper should be the starting point for that
   choice.
3. Add a local two-party `libOTe` harness that can drive the future backend from
   one process before introducing multi-process transport complexity.
4. Add malicious-fault tests for stale transcript hashes and log mismatch cases
   across parties.
5. Add a stronger `replay` mode to the CLI that checks a saved signature against
   the logged session metadata, not just the public key.
6. Add malicious-fault tests for wrong chain-value shares and stale transcript
   hashes.
7. Decide whether the first real backend attempt should target only
   `secure_prf_msg` or both `secure_prf_msg` and offline chain-cache generation
   in the same branch.

## Remote Work Notes

- Remote host: `shrinks-dev`
- Remote path currently used: `/root/shrincs-cpp`
- Installed there so far:
  - `build-essential`
  - `cmake`
  - `ninja-build`
  - `pkg-config`
  - `libssl-dev`
  - `libgtest-dev`
  - `git`
  - `rsync`
  - pinned `liboqs` build under `/root/shrincs-cpp/.deps`
  - pinned `libOTe`/`cryptoTools`/`coproto`/`macoro` install under
    `/root/shrincs-cpp/.deps/libote`
