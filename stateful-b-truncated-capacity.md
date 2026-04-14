# Truncated Stateful `SHRINCS_B` Capacity

## Summary

This note considers a `SHRINCS_B` variant that precomputes only the first
`Q_cap` stateful WOTS slots during setup, and replaces the remaining tail
`q = Q_cap + 1 .. HSF + 1` with deterministic public placeholder leaves.

The tradeoff is:

- much faster `stateful_only` setup;
- unchanged stateful signature size;
- unchanged stateful sign latency once setup exists;
- fewer available stateful signatures;
- no meaningful rescue for unreduced `full` `SHRINCS_B`, because that mode is
  still dominated by the stateless side.

For the current implementation and measurements, this looks like a good
reduced-capacity variant for `stateful_only` `SHRINCS_B`, but not a primary
solution for `full` `SHRINCS_B`.

## Proposal

Define a new setup cap `Q_cap` with `1 <= Q_cap <= HSF + 1`.

`Q_cap` should be a user-selectable setup parameter, not a fixed hardcoded
variant. Different operators may prefer different setup-time versus signature-
budget tradeoffs, so setup should accept an explicit requested cap and persist
it in the saved state.

For `SHRINCS_B`, `HSF + 1 = 159`, so the current full stateful branch offers
159 stateful signatures.

Under the truncated-capacity variant:

- compute honest stateful WOTS leaves and auth material only for
  `q = 1 .. Q_cap`;
- for `q = Q_cap + 1 .. HSF + 1`, fill the stateful tree tail with
  deterministic public placeholder leaves;
- build the normal stateful Merkle tree root from the mix of real prefix leaves
  and public placeholder tail leaves;
- persist `Q_cap` in setup metadata;
- refuse to issue stateful signatures once `q > Q_cap`.

The setup/sign API shape does not need to change much. The signer already
tracks the next `q`, so the only extra rule is that setup must carry an
explicit maximum valid stateful index. In practice this means:

- setup takes `Q_cap` as an input;
- persisted state records `Q_cap`;
- sign enforces the recorded cap;
- inspect / benchmark output should report the recorded cap.

## Compatibility And Security

### What stays the same

- verifier compatibility must stay intact;
- verifier format stays the same;
- stateful signature size stays the same;
- public key size stays the same;
- signatures for `q <= Q_cap` verify the normal way against the published root.

So the intended design is:

- the verifier does not need a new mode bit or a new signature format;
- only setup metadata and signer-side policy change.

### What changes

- this is no longer the full-capacity `SHRINCS_B` parameter set;
- it is a reduced-capacity stateful variant with only `Q_cap` honest stateful
  signatures available.

### Placeholder leaves

The placeholder tail does not need to be a valid WOTS-derived leaf, because the
signer will never issue those `q` values. A simple choice is a public
domain-separated function of `(pk_seed, q)`.

The important invariant is not "prove this value is outside the image of the
leaf hash." That is hard to state cleanly here. The important invariant is:

- verifier-visible objects remain standard for the actually issued signatures;
- setup records `Q_cap`;
- signing refuses `q > Q_cap`;
- no secret-side WOTS material exists for the tail.

That explicit cap is the real safety boundary.

## Performance Model From Current Measurements

Measured `SHRINCS_B` points on the current 16-core host:

- one stateful leaf smoke at `q=1`: `184529 ms` = about `3.08 min`;
- full-range `stateful_only` setup for all `159` slots:
  `2296602 ms` = about `38.28 min`;
- implemented truncated `stateful_only` setup at `Q_cap = 16`:
  `235988 ms` = about `3.93 min`, with direct sign-only wall clock about
  `225 ms` and verifier success.

The current setup work is parallelized across `min(Q_cap, threads)`, and the
host has 16 hardware threads. That gives two useful bounds:

- optimistic lower bound per wave:
  one slot in isolation, about `3.08 min`;
- conservative observed wave cost:
  `2296602 / ceil(159 / 16) = 229658 ms`, about `3.83 min` per wave of up to
  16 slots.

So a practical wall-clock estimate is:

`setup_time(Q_cap) ~= ceil(Q_cap / 16) * (3.08 .. 3.83) min`

That yields:

| Honest stateful slots `Q_cap` | Waves on 16 cores | Estimated setup time |
| ---: | ---: | ---: |
| `1 .. 16` | `1` | about `3.1 .. 3.9 min` |
| `17 .. 32` | `2` | about `6.2 .. 7.7 min` |
| `33 .. 48` | `3` | about `9.2 .. 11.5 min` |
| `49 .. 64` | `4` | about `12.3 .. 15.3 min` |
| `65 .. 80` | `5` | about `15.4 .. 19.1 min` |
| `81 .. 96` | `6` | about `18.5 .. 23.0 min` |
| `97 .. 112` | `7` | about `21.5 .. 26.8 min` |
| `113 .. 128` | `8` | about `24.6 .. 30.6 min` |
| `129 .. 144` | `9` | about `27.7 .. 34.5 min` |
| `145 .. 159` | `10` | about `30.8 .. 38.3 min` |

## Answer To The 2-3 Minute Target

With the current implementation, a strict `2-3 min` target is not really there
yet.

Why:

- even one measured `q=1` stateful leaf already costs about `3.08 min`;
- so no current `Q_cap >= 1` can be promised to stay under `3 min`.

The nearest practical setting is:

- `Q_cap = 16`

Why that is the clean first target:

- it preserves full utilization of the current 16-core host;
- it stays in one parallel wave;
- it now measures at about `3.93 min` on the current data;
- it gives 16 honest stateful signatures instead of 159.

If the target is relaxed slightly:

- around `6-8 min` suggests `Q_cap <= 32`;
- around `9-12 min` suggests `Q_cap <= 48`.

## Parallelism Considerations

Parallelism matters, but it does not change the first conclusion.

- if `Q_cap >= 16`, the current host can keep all 16 workers busy;
- if `Q_cap < 16`, some workers go idle;
- however, for a latency target, idle workers are not the main problem here,
  because one isolated slot already takes a bit more than 3 minutes.

So:

- `Q_cap < 16` may reduce contention somewhat;
- but the current data does not support claiming a true `2 min` setup even for
  very small `Q_cap`;
- `Q_cap = 16` is the best clean parallelism-preserving cutoff to test first.

## Impact On `full` `SHRINCS_B`

This idea directly helps the `stateful_only` branch.

It does not change the main problem in unreduced `full` `SHRINCS_B`:

- current unreduced `full` setup is estimated on the order of `13.93 h`;
- that is dominated by the stateless side, not the stateful `38.28 min`
  branch.

So even if this idea cuts the stateful branch from about `38 min` to about
`3-4 min`, the total unreduced `full` setup still stays on the order of hours.

Conclusion:

- strong win for `stateful_only` `SHRINCS_B`;
- modest win only for unreduced `full` `SHRINCS_B`.

## Recommendation

If this idea is implemented, the first good target is:

- `SHRINCS_B` truncated stateful mode with `Q_cap = 16`.

Recommended implementation shape:

1. add a persisted `max_stateful_q` or equivalent field to setup metadata;
2. compute real stateful WOTS material only for `q <= max_stateful_q`;
3. fill the tail with deterministic public placeholder leaves;
4. make stateful signing reject `q > max_stateful_q`;
5. benchmark `Q_cap = 1, 4, 8, 16, 32`;
6. in any published timing table, include the chosen `Q_cap` explicitly.

For the first reported reference point, use:

- `Q_cap = 16`

so the numbers are easy to compare with the current 16-core baseline and the
parallelism story stays obvious.

This looks like a strong PoC tradeoff if the real goal is:

- "make `SHRINCS_B` stateful setup fast enough to demo,"

and not:

- "fix unreduced `full` `SHRINCS_B`."
