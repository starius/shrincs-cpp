# WOTS Start XOR Plan

## Position

I agree with the core point:

- this is not a verifier-visible protocol change
- it is a shift of the secret-sharing boundary inside the MPC design
- the public key, signature format, and verifier logic remain standard

Today the MPC setup starts from XOR-combined seed shares and derives each
WOTS chain start from that seed material. The proposed change moves the XOR
boundary later:

- each party generates its own share of each WOTS chain start
- the effective chain start is the XOR of the two shares
- the hash chain still runs in MPC from that shared start
- tree building remains public after the WOTS endpoints are opened

That matches the actual secrecy boundary better. We cannot move the boundary
past the chain start, because the intermediate chain values must still remain
secret until the protocol intentionally opens them.

## Goal

Replace seed-derived WOTS chain starts in setup with directly shared WOTS chain
starts, while keeping:

- `prf_msg` unchanged
- verifier behavior unchanged
- public-key and signature encoding unchanged
- public tree construction unchanged

## Recommended Design

Use compact per-party expansion seeds for WOTS start generation instead of
storing every start share explicitly.

Recommended split:

- keep `prf_share` as-is for online `R = PRF_msg(...)`
- keep `pk_seed_share` as-is for public hashing domain separation
- replace `seed_share` with one or more per-party expansion seeds dedicated to
  WOTS start generation

From those expansion seeds, each party derives its local share for a specific
chain start using a public domain-separated expander over:

- surface: `stateful` or `top_stateless`
- leaf identity: `q` or top-level `idx`
- chain index: `i`

The combined chain start is:

`start[q_or_idx][i] = share0[q_or_idx][i] XOR share1[q_or_idx][i]`

This keeps setup inputs compact while removing the seed-to-start MPC round.

## Scope

The change applies to both offline setup surfaces:

- stateful WOTS cache generation
- top-stateless WOTS generation for `PK.sl`

It does not apply to:

- online `prf_msg`
- message-digit selection
- tree hashing and auth-path construction
- verification

## Implementation Plan

### 1. Introduce explicit WOTS-start share semantics

Refactor the protocol types so the code stops treating WOTS setup as a direct
consequence of `seed_share`.

Likely changes:

- update `include/mpc/protocol.h`
- update `src/protocol.cpp`
- replace or reshape `DealerlessSeedShares`

Target model:

- one share type for online PRF inputs
- one share type for `pk_seed`
- one share type for WOTS-start expansion

The important outcome is that the type system makes the new boundary explicit.

### 2. Add deterministic local start-share derivation

Add a small helper that derives a party-local WOTS start share from:

- the party's WOTS-start expansion seed
- the public leaf identity
- the chain index

This helper should live in normal cleartext code first so it can serve as the
reference/oracle for later MPC changes.

Requirements:

- deterministic
- domain separated between stateful and top-stateless use
- independent across leaves and chains
- independent from `prf_msg`

### 3. Refactor the cleartext reference path first

Before touching libOTe, change the non-MPC/reference setup path so it can build
WOTS chains from directly supplied chain starts rather than from `SK.seed`.

That gives us:

- a simple correctness oracle
- a way to test the new semantics without MPC noise
- a clean separation between "derive chain starts" and "hash forward"

The reference path should accept:

- combined chain starts for stateful leaves
- combined chain starts for top-stateless leaves

Then it should hash forward exactly as before.

### 4. Split seed-derived start generation out of the MPC kernels

Refactor `include/mpc/secure_kernels.h` and its implementations so setup
kernels no longer conceptually own the "derive start from seed share" step.

New kernel contract:

- input: party-local start shares for a batch of leaves/chains
- work done in MPC: hash-chain progression from those shared starts
- output: the same public/opened materials as today

This is the core architectural change.

### 5. Remove the start round from the libOTe leaf worker

Update `src/libote_stateful_leaf_gmw.cpp` so the worker begins from supplied
shared chain starts and enters the hash-step rounds immediately.

Current structure is effectively:

- one start round
- `W - 1` chain-step rounds

Target structure:

- `W - 1` chain-step rounds only

That should reduce offline MPC work directly and simplify the worker.

### 6. Apply the same change to top-stateless leaf generation

Refactor the top-stateless setup path in `src/libote_prf_msg_gmw.cpp` so
`secure_top_xmss_leaf_batch(...)` consumes party-local start shares instead of
seed-derived starts.

This path is especially clean because only the public top leaves/root matter in
the current PoC.

### 7. Update simulator setup and persistence

Update `src/simulator.cpp` and state persistence so setup stores and reloads
the new share material correctly.

Decisions needed:

- stateful path: persist enough share material to support signing from cached
  chain values exactly as today
- top-stateless path: likely no need to persist raw start shares once `PK.sl`
  has been assembled

The persistence layer should reflect the fact that setup no longer depends on a
single "seed share for everything" abstraction.

### 8. Preserve signing semantics

Signing should remain unchanged at the public interface.

The signer already operates from cached chain-value shares after setup. That is
good news: this refactor is mostly about setup generation, not online signing.

The only expected signing changes are compatibility updates where the setup
state layout changes.

### 9. Update tests around the new boundary

Tests should stop asserting equivalence to the old seed-derived internal state
and instead assert the correct public behavior:

- setup produces a valid public key
- sign/verify still succeeds
- opened WOTS endpoints are consistent with the public key
- stateful cache usage during signing is unchanged at the interface

We should keep deterministic fixtures by fixing the per-party expansion seeds.

### 10. Measure the setup impact

After the refactor, re-measure:

- stateful setup time
- top-stateless setup time
- full setup time

Expected effect:

- one leaf round disappears from the current libOTe worker
- in the current `W = 4` setting, that removes roughly one quarter of the
  per-leaf round structure before accounting for fixed overheads

The exact gain will depend on OT setup and batching overhead.

## Order of Execution

Recommended order:

1. add the new WOTS-start share types and derivation helper
2. refactor the cleartext/reference path to consume direct starts
3. refactor simulator setup and persistence types
4. change `SecureKernels` to accept start-share inputs
5. remove the start round from the libOTe stateful worker
6. apply the same change to the top-stateless worker path
7. update tests
8. benchmark setup again

## Main Risk

The main risk is not verifier compatibility. The main risk is internal
coherence:

- setup state format
- kernel interfaces
- reference/oracle behavior
- test fixtures

If those are changed consistently, the public protocol remains standard.

## Success Criteria

This refactor is successful if all of the following are true:

- setup no longer derives WOTS chain starts from `seed_share`
- setup MPC begins from directly shared chain starts
- sign/verify behavior is unchanged at the public interface
- public-key generation is measurably faster
- code structure reflects the actual secret boundary more accurately
