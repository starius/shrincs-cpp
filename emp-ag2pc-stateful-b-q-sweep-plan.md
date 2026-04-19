# EMP-ag2pc Stateful SHRINCS-B Bounded Q Sweep Plan

## Goal

Measure bounded `SHRINCS_B stateful_only` behavior under the current two-signer
one-shot EMP setup, starting with:

- `max_stateful_q=1`
- then `max_stateful_q=2`
- then `max_stateful_q=4`

The purpose is to understand scaling dynamics before considering larger caps.

## Preconditions

- keep the same two-host pinned-cert TLS deployment shape;
- keep split public/private persistence;
- keep deterministic non-MPC `public_sl` derivation;
- do not change signing semantics or public formats.

## Phase 1: Revalidate `q=1`

1. Build the current one-shot tool for `SHRINCS_PARAMSET=B` remotely.
2. Run direct setup with `max_stateful_q=1`.
3. Run direct sign at `q=1`.
4. Record:
   - `setup_total_ms`
   - `stateful_wots_ms`
   - `public_sl_ms`
   - `sign_total_ms`
   - `prf_msg_total_ms`

## Phase 2: Widen to `q=2`

1. Extend any remaining bounded assumptions from `q=1` to `q<=2`.
2. Run direct setup with `max_stateful_q=2`.
3. Run direct sign at `q=1` and `q=2`.
4. Record the same metrics.

## Phase 3: Widen to `q=4`

1. Extend the same bounded path to `q<=4`.
2. Run direct setup with `max_stateful_q=4`.
3. Run direct sign at `q=1` and `q=4`.
4. Record the same metrics.

## What To Compare

For `q=1`, `q=2`, and `q=4`, compare:

- setup growth versus provisioned leaf count;
- sign growth at the low end and high end of the bounded range;
- whether batching across `(q, chain)` jobs stays effective;
- whether memory or network overhead starts dominating.

## Success Criteria

- direct setup/sign works without local repair steps;
- both signers print the same signature;
- built-in verification accepts it before output;
- the measured setup growth is documented honestly for `q=1`, `q=2`, and `q=4`.

## Stop Criteria

Stop the sweep if any of the following happens:

- the bounded setup stops being directly sign-valid;
- memory growth becomes unstable;
- the wall time jump from `q=2` to `q=4` is already clearly impractical.
