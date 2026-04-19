# Stateful-Only `public_sl` Deterministic Commit-Reveal Design

## Goal

Replace the current MPC-backed `public_sl` setup step with a deterministic,
non-MPC two-party derivation that:

- keeps signer secrets local;
- does not reveal any long-term secret that is reused for signing;
- keeps the full public key deterministic;
- does not add any persisted key material.

## Design

For each signer `i`:

1. Derive a dedicated local `sl` share:

   `sl_share_i = H(tag_sl_share || pk_seed || wots_start_share_seed_i)`

2. Commit to that derived share:

   `sl_commit_i = H(tag_sl_commit || sl_share_i)`

3. Exchange commitments.

4. Exchange `sl_share_i` values.

5. Verify `H(tag_sl_commit || sl_share_peer) == sl_commit_peer`.

6. Derive the public stateful-only `sl` value:

   `sl = H(tag_sl_final || pk_seed || (sl_share_0 xor sl_share_1))`

7. Apply the existing domain tweak:

   `sl[0] ^= 0x01`

## Security Rationale

- `sl_share_i` is a dedicated derived branch, not the raw
  `wots_start_share_seed_i`.
- Revealing `sl_share_i` does not reveal the long-term seed directly and does
  not expose a value reused by other protocol steps.
- Commitment before reveal prevents one signer from adaptively biasing `sl`
  after seeing the other share.
- The protocol remains malicious-with-abort, not robust: a signer can still
  abort after learning the outcome.

## Consequences

- `stateful_only` public keys become deterministic under the new tagged
  derivation rule.
- The setup no longer needs a SHA MPC backend for `public_sl`.
- Existing `stateful_only` public keys derived with the old `sl` formula are
  not byte-identical to the new ones.
