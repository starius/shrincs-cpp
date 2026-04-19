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

### 3. Use the current checkout for heavy work

Decision:

- keep editing and primary sources local;
- do builds, tests, installs, and other heavy work directly in this checkout.

Reason:

- local machine is slow and shared with other work;
- the heavy-run environment is disposable and can be provisioned freely.

Follow-up:

- add scripts/notes so local build/test flows are repeatable.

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
- it builds cleanly in the current `nix develop` environment without dragging
  in `boost` or `libsodium`;
- it is a better first integration target than starting with a custom
  `liboqs` fork before we have even proven the OT stack from this repo.

Follow-up:

- once `secure_prf_msg(...)` is being integrated for real, reevaluate whether to
  keep `MR_KYBER` or swap the base-OT layer to explicit `ML-KEM` via `liboqs`.

### 13. Validate the OT substrate as a standalone repo-local smoke test first

Decision:

- add a standalone `tools/mpc_ot_smoke` target and a local runner before
  wiring any of the OT stack into `secure_kernels`.

Reason:

- it separates "does this dependency stack actually build, link, and run from
  our repo?" from the much harder problem of designing a secure `prf_msg` 2PC;
- it gives a repeatable local check for the chosen malicious/PQ OT substrate;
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

### 15. Use real `DefaultBaseOT` outputs to seed the first `SilentOtTriple` backend spike

Decision:

- for the first real `secure_prf_msg(...)` backend spike, generate the
  `SilentOtTriple` base OTs explicitly with `DefaultBaseOT` (`MR_KYBER` in the
  current build) instead of relying on `SilentOtTriple::genBaseOts(...)`.

Reason:

- it reuses the exact repo-local PQ base-OT path already validated by
  `tools/mpc_ot_smoke`;
- it keeps the first backend spike dealerless and post-quantum without adding
  another layer of silent-base-OT debugging;
- it is easier to reason about when localizing failures between:
  - base OT,
  - silent triple expansion,
  - and the SHA-256 GMW kernel itself.

Follow-up:

- once the backend is moved behind the main `secure_kernels` seam, reevaluate
  whether to:
  - keep explicit base-OT seeding,
  - or return to `genBaseOts(...)` if an upstream-compatible usage pattern is
    identified and validated.

### 16. Work around the current `SilentOtTriple::baseCount(PRNG&)` receiver-choice under-padding in the standalone spike

Decision:

- pad the receiver base-choice vector locally to the sender-reported base-OT
  count before calling `setBaseOts(...)`, and bind the padded result back into
  the wrapper state.

Reason:

- the current wrapper-level `baseCount(PRNG&)` path appears to leave the
  receiver choice vector shorter than the malicious base-OT count for the
  `SilentOtTriple` wrapper, while the underlying sender/receiver counts still
  determine a valid malicious run;
- this was the only blocker remaining after:
  - local compilation succeeded,
  - and real `DefaultBaseOT` seeding was in place.

Follow-up:

- do not treat this workaround as final design;
- if this backend path graduates from standalone optional tooling to the main
  backend, either:
  - confirm the wrapper behavior against upstream tests/examples,
  - or bypass the buggy helper path more explicitly in production code.

### 17. Keep the real libOTe backend optional, but expose it through `SecureKernels`

Decision:

- move the real `prf_msg` backend behind the shared `SecureKernels` seam,
  while keeping the default repo build and default simulator path free of any
  `libOTe` dependency.

Reason:

- this satisfies the architectural goal of having a real backend that plugs
  into the same simulator/signing flow as the cleartext backend;
- it avoids forcing every normal repo build, test run, and developer workflow
  to link against `libOTe`;
- it keeps the path open to later choose whether:
  - the default backend should change,
  - or the real backend should remain an opt-in build/runtime choice.

Follow-up:

- if the next milestone is a libOTe-backed simulator CLI, add a separate
  libOTe-enabled build target rather than bloating the default `make test`
  path.

### 18. Distinguish early-kernel failures from late-share failures in the state log

Decision:

- treat failures before transcript binding and failures after transcript binding
  as distinct operational cases, and test both explicitly.

Reason:

- an injected `secure_prf_msg(...)` failure occurs before transcript binding,
  so the burned session should have:
  - no transcript hash,
  - and the next successful sign should advance to the next `q`;
- a wrong-share / bad-chain-value failure occurs after transcript binding, so a
  burned session should keep:
  - the bound transcript hash,
  - while still burning `q`.

Follow-up:

- keep these two fault classes separate in future replay/rollback hardening, so
  tooling does not incorrectly assume that every burned session lacks a
  transcript hash.

### 19. Add a separate libOTe simulator CLI instead of changing the default simulator binary

Decision:

- add `mpc_simulator_libote` as a separate build target and keep the existing
  default `mpc_simulator` binary cleartext-backed.

Reason:

- this gives a real user-facing simulator/setup/sign/verify CLI for the libOTe
  backend without forcing:
  - `libOTe`,
  - `coproto`,
  - `macoro`,
  - and related build complexity
  into the default developer path;
- it keeps the "normal repo build" and the "real backend build" clearly
  separated while still reusing the same `SecureKernels` seam and simulator
  logic.

Follow-up:

- if the libOTe path becomes the preferred developer workflow later, consider a
  single CLI with explicit backend selection at build or runtime.

### 20. Add a one-shot local smoke for the libOTe simulator CLI

Decision:

- add a dedicated `mpc-simulator-libote-smoke.sh` script that builds the
  libOTe simulator once and then runs:
  - `setup`,
  - `inspect`,
  - `sign`,
  - `verify`
  in one local shell session.

Reason:

- it validates the real user-facing CLI flow, not just the underlying backend
  spike;
- it avoids repeatedly rebuilding the same target across four separate local
  invocations;
- it is a better regression check for future CLI/tooling work than relying on
  ad hoc manual commands.

Follow-up:

- keep the smoke flow simple and deterministic;
- if a later CLI adds fault-injection commands, extend the smoke in a separate
  step instead of bloating the happy-path check.

### 21. Expose late-fault injection through the main libOTe simulator CLI

Decision:

- extend `mpc_simulator_libote` itself with `wrong-share-burn`, and add a
  dedicated local fault runner around that main CLI.

Reason:

- it exercises the real backend through the same operator-facing seam used for
  `setup`, `inspect`, `sign`, and `verify`;
- it keeps replay/rollback/wrong-share behavior attached to the primary libOTe
  tool instead of hiding it inside a one-off backend spike binary;
- it gives a cleaner long-term regression path for late-failure semantics.

Follow-up:

- keep fault coverage mostly in dedicated scripts/tests so the happy-path smoke
  stays small;
- if more fault modes are added later, prefer separate subcommands or scripts
  over making `sign` itself polymorphic.

### 22. Treat the first local benchmark pass as smoke, not a stable claim

Decision:

- add a dedicated `mpc-libote-bench.sh` runner now, but treat its first
  numbers as exploratory smoke data rather than final performance claims.

Reason:

- the initial early run produced stable-looking `prf_msg` and setup
  numbers, but stateful sign latency varied sharply across two consecutive runs;
- that is enough to catch obvious regressions and confirm order of magnitude,
  but not enough to claim the one-minute target is comfortably met with margin;
- benchmark methodology needs to distinguish build cost, warmup effects, and
  host-load noise before the numbers are relied upon heavily.

Follow-up:

- rerun with larger sample counts and controlled background load;
- separate warm/cold runtime measurements;
- add network-volume reporting before treating the performance section as
  complete.

### 23. Compare full session history before starting a new sign

Decision:

- strengthen `simulate_local_stateful_sign(...)` so it rejects mismatched prior
  session history across the two party logs, not just mismatched `next_q`.

Reason:

- a rollback or transcript/status tamper can leave `next_q` unchanged while
  still breaking the append-only audit trail;
- the simulator already depends on both logs, so it should fail closed if their
  prior session records diverge in:
  - `sid`,
  - `q`,
  - message hash,
  - transcript hash,
  - or terminal status;
- this closes a real integrity gap without changing the public signature path.

Follow-up:

- extend the remaining tamper coverage toward malformed/partial log edits, not
  just cleanly parseable history mismatches.

### 24. Isolate the offline setup gap behind one kernel method first

Decision:

- before attempting any real offline MPC backend, refactor setup so the
  remaining gap lives behind a single batch kernel method.

Reason:

- the old setup flow computed full clear setup artifacts and only then split the
  stateful chain cache, which was the wrong architecture for real MPC;
- splitting setup into:
  - secure WOTS/PRF batch generation,
  - public assembly from opened endpoints
  makes the remaining offline problem much narrower and easier to benchmark;
- this lets the simulator, persistence layer, and CLI move onto the right
  interface even while the offline backend itself is still cleartext-backed.

Follow-up:

- keep the new seam narrow and batch-oriented;
- next backend work should target `secure_wots_chain_batch(...)`, not re-open
  the public tree logic.

### 25. Narrow the first offline backend to the stateful batch only

Decision:

- move the top stateless `PK.sl` derivation back out of the offline batch seam,
  so `secure_wots_chain_batch(...)` now targets the stateful batch only.

Reason:

- this removes the top-layer XMSS work from the first real offline backend
  target;
- it matches the intended implementation order:
  - stateful-only first,
  - top stateless layer later if needed;
- it leaves the setup architecture cleaner:
  - secure stateful batch generation,
  - cleartext top stateless derivation,
  - public final assembly.

Follow-up:

- keep using the combined cleartext `SK.seed` for the temporary top stateless
  fallback in the simulator;
- the next real backend work should stay focused on replacing the stateful
  batch logic behind the narrowed seam.

### 26. Use a hybrid `q=1` offline backend before widening to the full stateful range

Decision:

- make the first real offline backend milestone a **single-stateful-leaf**
  implementation for `q=1`, and inject that under `secure_wots_chain_batch(...)`
  in the optional libOTe path, while keeping `q >= 2` cleartext-backed for now.

Reason:

- this is the smallest change that proves the real offline backend can flow
  through the main simulator/setup/signing seam rather than living only in a
  standalone tool;
- after a fresh setup, the first reserved signature already uses `q=1`, so this
  gives one complete end-to-end path with:
  - real malicious/PQ offline stateful leaf generation,
  - real malicious/PQ online `prf_msg`,
  - and the unchanged standard SHRINCS verifier;
- it avoids overcommitting to full setup MPC before there is any benchmark data
  for the per-leaf batch.

Follow-up:

- keep the leaf batch generic enough to widen from `q=1` to more stateful
  leaves later;
- once the libOTe leaf batch is validated and benchmarked, decide whether the
  next expansion is:
  - more `q` values under the same seam,
  - or a change in share-authentication / commitment handling.

### 27. Keep single-leaf cache tests separate from full-setup cache offsets

Decision:

- when a test or tool compares against the output of
  `WOTS_C::wots_chain_cache(...)` for one specific `q`, index that buffer with a
  leaf-local `(chain, step)` offset, not with
  `stateful_chain_cache_offset(q, chain, step)`.

Reason:

- `WOTS_C::wots_chain_cache(...)` returns one leaf's `L * W * N` cache, while
  `stateful_chain_cache_offset(...)` addresses the full persisted
  `(HSF + 1) * L * W * N` setup layout;
- mixing those two layouts caused the 2026-04-11 ASan failure in
  `MPCStatefulChainLayoutTest`.

Follow-up:

- if more tests or tools need this comparison shape, add an explicit helper for
  leaf-local cache offsets so the distinction stays obvious in code.

### 28. Distinguish raw SHA-256 messages from pre-padded fixed-block helpers

Decision:

- when validating the new stateful chain-layout helpers against the cleartext
  `WOTS_C::wots_chain_cache(...)` path, hash only the raw
  `block0 || adrs || secret` message bytes;
- do not feed the helper's pre-padded second block through
  `SHA256_Update(...); SHA256_Final(...)` as if it were an unpadded message.

Reason:

- `StatefulChainHashLayout` is shaped for the fixed two-block SHA-256 backend,
  so `block1_template` already contains the SHA-256 padding and bitlength for a
  112-byte message;
- after the 2026-04-11 ASan fix exposed the semantic mismatch, the remaining
  failure turned out to be double-padding in the test rather than a bad address
  layout.

Follow-up:

- if more cleartext tests need to compare these layouts, add a small helper that
  materializes the raw 112-byte message explicitly so the compression-block
  versus message-bytes distinction stays obvious.

### 29. Qualify MPC types explicitly inside libOTe helper internals

Decision:

- inside anonymous-namespace helper code under `src/libote_prf_msg_gmw.cpp`,
  reference shared batch types like `LibOteSha256DigestShares` with the explicit
  `MPC::` qualifier.

Reason:

- the 2026-04-11 libOTe build failure came from relying on an unqualified MPC
  type name inside anonymous-namespace code that was not inside `namespace MPC`;
- keeping those references explicit makes the optional libOTe path less brittle
  as more helper code is split between anonymous and named namespaces.

Follow-up:

- if more batch/helper types are added around the libOTe backend, prefer either
  explicit qualification or a small local `using` declaration at the point of
  use rather than relying on namespace context implicitly.

### 30. Keep public block bytes on only one side of mixed libOTe jobs

Decision:

- when constructing `LibOteSha256TwoBlockJob` values for mixed public/shared
  SHA-256 blocks, store public bytes on only one side of the `(left, right)`
  pair and reserve both sides only for genuinely shared words.

Reason:

- the 2026-04-11 stateful-leaf smoke failure came from placing identical public
  `block1` bytes on both sides, which made `word_from_xored_bytes(...)`
  reconstruct zero for those supposedly public words;
- the backend already uses `block*_public_words` masks, so the byte layout has
  to preserve the public value under XOR where that mask says "public".

Follow-up:

- if more code starts constructing these jobs, factor out a helper that applies
  the mask consistently rather than open-coding the left/right byte split each
  time.

### 31. Widen the hybrid offline backend behind an explicit config knob

Decision:

- make the next widening step a configurable stateful `q` range driven by
  `SHRINCS_LIBOTE_STATEFUL_Q_RANGE`, while keeping the default optional libOTe
  path at `q=1`.

Reason:

- the current hybrid `q=1` path is now green, so the next useful increment is a
  wider real offline range without forcing every default smoke/benchmark run to
  pay for it;
- using an explicit knob keeps the validated `q=1` baseline available as the
  control case while making it easy to exercise `q=2+` locally.

Follow-up:

- keep forwarding this knob through the local simulator/benchmark scripts so
  widened runs stay reproducible across checkout environments;
- if a wider range becomes the normal path later, promote the knob into a more
  visible CLI/config surface instead of leaving it as an env-only switch.

### 32. Treat malformed state-log lines as a separate hardening class

Decision:

- add explicit coverage for malformed transcript lines and malformed terminal
  lines, not just cleanly parseable history mismatches.

Reason:

- the earlier rollback/history fault cases proved that mismatched but parseable
  logs fail closed;
- the remaining gap was malformed or partial lines that should also stop the
  simulator before any new reservation is appended.

Follow-up:

- extend this class further if needed to cover malformed reservation lines and
  repeated key metadata through the local operator-facing scripts, not just the
  in-process unit tests.

### 33. Close the remaining malformed-log operator faults

Decision:

- extend malformed-log hardening to cover malformed reservation lines and
  repeated key metadata in both the unit tests and the libOTe fault
  runner.

Reason:

- after the transcript/terminal coverage landed, the remaining gap was that the
  operator-facing CLI still had no direct proof that key/reservation parser
  failures abort before any new reservation is appended.

Follow-up:

- if future parser checks are added, mirror them in both the in-process tests
  and the local fault runner so the CLI coverage does not lag behind the local
  simulator coverage.

### 34. Separate cold and warm libOTe benchmarks and record network bytes

Decision:

- make the libOTe benchmark runner report one cold run, `N` warm runs,
  and real loopback byte counts from the libOTe sockets for `prf_msg` and the
  standalone stateful leaf batch.

Reason:

- the old single integer averages were too noisy to compare across updates;
- the branch also had no concrete network-volume numbers, which made it hard to
  judge whether setup/sign time or transport volume was the main bottleneck.

Follow-up:

- raise the warm sample count when a longer benchmark window is acceptable;
- add per-party memory reporting and multi-host/LAN measurements before making
  any serious performance claim beyond the current single-machine loopback runs.

### 35. Treat `q<=4` as the current widening boundary

Decision:

- validate `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=4` through the local smoke path and
  a one-warm-sample benchmark, but do not promote it to the comfortable routine
  widened-validation band yet.

Reason:

- `q<=4` still works end-to-end on the current measurement host;
- but warm setup is about `60760 ms` there, with derived offline leaf traffic
  about `230397056` bytes, which puts it effectively on the current one-minute
  boundary.

Follow-up:

- keep `q<=2` as the routine widened validation path unless a later backend or
  batching change moves `q<=4` comfortably back under the target;
- if widening resumes, validate from `q<=4` outward instead of pretending the
  branch still has no data above `q<=2`.

### 36. Trim the local `libOTe` silent bootstrap to library-only targets

Decision:

- keep `tools/bootstrap-libote-silent.sh` pre-cloning the pinned
  `coproto` checkout and patching upstream `libOTe` / `cryptoTools` /
  `coproto` CMake files in the working tree so `*_BUILD_TESTS=OFF` and
  `*_BUILD_FRONTEND=OFF` actually take effect during the silent install.

Reason:

- on 2026-04-11, `./tools/bootstrap-libote-silent.sh` completed on
  the current measurement host without building `coproto/tests`,
  `coproto/frontend`,
  `tests_cryptoTools`, `frontend_cryptoTools`, or `libOTe_Tests`;
- `./tools/mpc-simulator-libote-smoke.sh` still passed against that
  trimmed install;
- `./tools/stateful-leaf-gmw-smoke.sh` still passed against that
  trimmed install too.

Follow-up:

- if this local bootstrap path is going to stay long-term, upstream the
  smallest safe subset of these guards or vendor a smaller dependency snapshot
  so the bootstrap script no longer relies on runtime patching;
- trim the remaining upstream install noise, especially the `include/**/CMakeFiles`
  artifacts currently copied into `.deps/libote-silent`.

### 37. Promote the optional libOTe stateful setup path from widened hybrid to full range

Decision:

- make the optional libOTe `secure_wots_chain_batch(...)` path generate the
  full stateful range by default instead of keeping `q=1` as the default
  control case.

Reason:

- on 2026-04-11, a fresh-state setup completed with the full
  `q=1..HSF+1` stateful range in about `3111 s`;
- the resulting persisted setup produced a valid first signature and a valid
  verifier result;
- after that run, continuing to describe the default optional libOTe backend as
  the old hybrid `q=1` path would no longer match reality.

Follow-up:

- completed on 2026-04-12:
  - `full` mode now uses the chosen share-start/share-seed semantics for
    top-stateless setup, FORS signing, and XMSS signing;
  - the active path no longer depends on `combined.stateless_sk_seed` as the
    semantic source of truth;
- keep long setup runs durable, because full-range runs are now on the
  order of tens of minutes even before `PK.sl` moves into MPC.

### 38. Use fresh libOTe PRNG seeds for every triple-generation run

Decision:

- stop seeding the libOTe triple generator with fixed constants and draw fresh
  local randomness for each run instead.

Reason:

- the earlier fixed seeds kept the PoC deterministic, but they also meant every
  libOTe run reused the same OT randomness;
- on 2026-04-11, both the reduced-range libOTe simulator smoke and the
  standalone stateful-leaf smoke still passed after switching to fresh seeds,
  so there was no reason to keep the weaker deterministic behavior.

Follow-up:

- if reproducible micro-benchmarks are needed later, make determinism an
  explicit opt-in test mode rather than the default runtime behavior.

### 39. Finish the full real setup path with a dedicated top-stateless MPC seam

Decision:

- add a dedicated `secure_top_xmss_leaf_batch(...)` kernel seam for the top
  stateless `PK.sl` leaves, generalize the libOTe leaf worker so it can handle
  both stateful and stateless leaves, and keep reduced-range debugging knobs
  plus bounded setup parallelism around that full path.

Reason:

- the stateful cache was already real MPC, so the remaining setup gap was the
  cleartext top stateless fallback;
- on 2026-04-11, the updated branch passed:
  - the cleartext reference/layout test slice,
  - reduced-range libOTe smokes at `top_xmss_leaf_range=1`, `2`, and `8`,
  - the reduced-range local fault runner,
  - and one full setup run with `SHRINCS_LIBOTE_SETUP_THREADS=16`;
- that full run finished in about `5209 s` (`1h 26m 49s`), the resulting setup
  inspected cleanly, the first signature took about `1227 ms`, and verification
  returned `valid=true`.

Follow-up:

- the full setup path now exists, but it badly misses the old one-minute target,
  so decide whether the next branch should target performance before CI;
- completed on 2026-04-12:
  - the stateless-side conversion now follows the same verifier-compatible
    WOTS-start XOR model as the stateful path;
  - the focused ASan simulator suite passes under that new path;
- keep the reduced-range knobs for stateful and top-stateless leaves because
  they are now the practical way to validate faults and quick smokes;
- harden the long libOTe runner path so multi-minute / hour-scale runs do
  not depend on manual session keepalive workarounds.

### 40. Finish the stateless-side share-start/XOR path for `full` mode

Decision:

- move the active `full` path fully onto the same share-start/share-seed
  boundary already used by the stateful path, while keeping verifier
  compatibility as the correctness target.

Reason:

- on 2026-04-12, the branch passed the focused simulator correctness slice:
  - `MPCSetupTest.*`
  - `MPCSimulatorTest.SetupAndStatefulSignProduceStandardSignatures`
  - `MPCSimulatorTest.FullSetupAndStatelessSignProduceStandardSignatures`
  - `MPCPersistenceTest.SaveLoadSimulatorSetupRoundTrip`;
- on 2026-04-12, a reduced libOTe `full` run at
  `stateful_q_range=1`, `top_xmss_leaf_range=1`,
  `SHRINCS_LIBOTE_SETUP_THREADS=16` produced:
  - `setup_total_ms=17627`
  - `stateless_sign_total_ms=10901`
  - `fors_auth_build_ms=9989`
  - and `verify` returned `valid=true`;
- on the same date, the full-range `stateful_only` 16-thread baseline produced:
  - `setup_total_ms=150091`
  - first stateful sign wall-clock about `91 ms`
  - and `verify` returned `valid=true`.

Follow-up:

- completed in two stages on 2026-04-13:
  - first, backend-owned `full` stateless signing landed with a fast lower-XMSS
    shortcut;
  - then that shortcut was rejected and replaced with honest lower-subtree
    reconstruction at sign time.
- current corrected reference points are:
  - reduced `full` setup with
    `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1`,
    `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1`,
    `SHRINCS_LIBOTE_SETUP_THREADS=16`:
    - `setup_total_ms=17770`
  - corrected backend-owned stateless sign on a clean unreduced `full` setup
    with `SHRINCS_LIBOTE_SETUP_THREADS=16`:
    - `stateless_sign_total_ms=2833455`
    - `xmss_ht_ms=2832781`
    - `xmss_layer0_subtree_build_ms=2815247`
    - `valid=true`
  - unreduced `full` setup with `SHRINCS_LIBOTE_SETUP_THREADS=16`:
    - `stateful_wots_ms=147123`
    - `top_stateless_wots_ms=2851385`
    - `setup_total_ms=2998518`;
- the setup-range env knobs affect setup only, not the active stateless sign
  path, but the corrected sign figure above is now also measured on an
  unreduced `full` setup;
- interrupted stateless-sign runs leave a reserved session in
  `party*.stateless.log`, so repeat measurements need either a clean consume /
  burn path or a fresh copy of the setup directory;
- milestone conclusion on 2026-04-13:
  - the current branch now supports a dealerless `2-of-2`
    `SHRINCS_L` local-simulator PoC covering:
    - stateful setup and signing
    - `full`-mode stateless setup and signing
  - the intended security claim is malicious security with abort under the
    repo's `MR_KYBER + KOS` libOTe path;
  - for stateless signing, the `public_prf` grind remains intentionally
    outside MPC, while the secret-dependent signing work is kernel-backed;
  - this is a simulator milestone, not yet a distributed two-process runtime
    or a formal proof / audit milestone;
- the next branch is no longer correctness conversion, but measurement
  packaging and deciding whether this fallback cost needs optimization before
  CI.

High-severity follow-up:

- revisit the stateless `public_prf` / fresh-`R` design before treating the
  current `full` stateless fallback as a final scheme direction;
- today the fallback derives a fresh per-signature public replacement for
  `sk_prf`, so repeated signing attempts on the same message can produce
  different `R` values and therefore consume different FORS one-time material
  than a deterministic long-term common secret would;
- preferred direction: replace that fresh per-signature public replacement with
  a long-term jointly derived secret for the stateless `R` path so the same
  message maps to the same `R` while still preventing unilateral bias by one
  signer.

### 41. Use signature-shaped share-derived auth material for stateless signing

Status update on 2026-04-13:

- keep the FORS signature-shaped output design;
- reject the lower-XMSS share-derived auth-path shortcut;
- require lower stateless XMSS layers to be built from honest subtree material
  at sign time so each higher-layer WOTS signs one fixed subtree root.

Reason:

- with `A=22`, a full FORS public cache is the wrong cost shape for this PoC;
- the active signer only needs the selected signature-visible FORS nodes, not a
  full persisted FORS tree;
- but deriving lower-XMSS auth nodes directly from the two stateless share
  seeds is not tied to one fixed Merkle tree;
- that means the same higher-layer WOTS leaf can end up signing different lower
  roots on different uses, which is not acceptable.

Follow-up:

- completed on 2026-04-13:
  - the lower-XMSS shortcut is removed from the active `full` signer;
  - lower stateless XMSS subtrees are now rebuilt honestly at sign time;
  - the corrected stateless sign figure is now about `2833455 ms`, not the old
    seconds-scale number.

### 42. Treat stateless sign as two selected-leaf XMSS kernels, not a FORS-heavy path

Historical measurement update:

- the 2026-04-13 fast `full` sign measurements were dominated by two
  selected-leaf XMSS/WOTS kernels, one per hypertree layer;
- keep the FORS conclusion;
- do not treat the absolute `xmss_ht_ms` numbers from that run as
  security-valid anymore, because they depended on the rejected lower-XMSS
  auth shortcut.

Reason:

- on 2026-04-13, instrumented reduced and unreduced `sign-stateless` runs
  showed:
  - `fors_kernel_us` about `25-26`
  - `fors_pk_from_sig_us` about `19`
  - each XMSS layer spending about `8.6-8.9 s` inside the selected-leaf kernel;
- that means the earlier intuition that a single FORS step should dominate was
  wrong for that design;
- the sign path is now effectively:
  - public grind
  - negligible FORS reconstruction
  - two expensive selected-leaf WOTS/XMSS kernels.

Follow-up:

- completed on 2026-04-13:
  - after the lower-XMSS fix, the dominant sign cost is now the honest lower
    subtree build, not the two selected-leaf kernels;
  - the corrected unreduced `full` sign run measured:
    - `xmss_layer0_subtree_build_ms=2815247`
    - `xmss_layer0_leaf_kernel_ms=8734`
    - `xmss_layer1_leaf_kernel_ms=8596`
    - `fors_grind_ms=673`.
- follow-up:
  - if sign-time optimization matters before CI, target lower-subtree
    construction first;
  - keep `top_stateless_wots_ms` as the setup-side optimization target.

### 43. Parameterize MPC tooling for `SHRINCS_B` and run the first bring-up

Status update on 2026-04-14:

- completed for selector plumbing and `SHRINCS_B` stateful validation;
- reduced `SHRINCS_B` `full` setup is validated;
- corrected `SHRINCS_B` stateless signing is currently runtime-blocked on the
  available 16-core host rather than failing from a new correctness bug.

Reason:

- the MPC tools, wrappers, bench runner, and tests now share one
  `SHRINCS_PARAMSET=L|B` selector instead of hardcoded `SHRINCS_L` builds;
- the `SHRINCS_L` regression slice stayed green under that selector:
  - focused tests passed;
  - `prf_msg` smoke passed;
  - stateful leaf smoke passed;
  - `stateful_only` smoke passed;
  - reduced `full` setup and `sign-stateless` still passed;
- the first `SHRINCS_B` validation slice is now green:
  - focused stateful tests passed;
  - `prf_msg` smoke passed;
  - stateful leaf smoke at `q=1` passed with `total_ms=184529`;
- full-range `SHRINCS_B` `stateful_only` now passes end to end with
  `SHRINCS_LIBOTE_SETUP_THREADS=16`:
  - `stateful_wots_ms=2296580`
  - `setup_total_ms=2296602`
  - `sign` emitted a signature at `q=1`
  - `verify` returned `valid=true`;
- truncated `SHRINCS_B` `stateful_only` at `max_stateful_q=16` now passes end
  to end with `SHRINCS_LIBOTE_SETUP_THREADS=16`:
  - `setup_total_ms=235988`
  - direct sign-only wall clock was about `225 ms`
  - `inspect` reported `max_stateful_q=16`
  - `verify` returned `valid=true`;
- reduced `SHRINCS_B` `full` setup at
  `SHRINCS_LIBOTE_STATEFUL_Q_RANGE=1`,
  `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=1`,
  `SHRINCS_LIBOTE_SETUP_THREADS=16` passed with:
  - `stateful_wots_ms=187434`
  - `top_stateless_wots_ms=186854`
  - `setup_total_ms=374310`
  - `inspect` reported `mode=full`.

Follow-up:

- the remaining blocker is runtime, not a newly discovered `SHRINCS_B`
  correctness failure:
  - a reduced `SHRINCS_B` `sign-stateless` run launched cleanly and stayed
    active for more than seven minutes at about `5 GiB` RSS with no early
    assertion, abort, or verifier mismatch;
  - the corrected signer rebuilds one honest lower height-12 subtree with the
    same stateless leaf kernel used by the top-stateless setup path;
  - the measured one-leaf `SHRINCS_B` top-stateless cost
    `top_stateless_wots_ms=186854` therefore implies about
    `47834624 ms` (`13.29 h`) just to rebuild one full `4096`-leaf lower
    subtree at `16` threads, before auth extraction and the selected top-layer
    leaf work;
  - combining that estimate with the measured `SHRINCS_B`
    `stateful_only` baseline implies an unreduced `SHRINCS_B` `full` setup on
    the order of `13.93 h` on the same host;
- do not claim a completed `SHRINCS_B` full-mode milestone yet;
- if `SHRINCS_B` full mode matters before CI, either budget multi-hour runs
  explicitly or optimize the stateless setup/sign cost first;
- keep `SHRINCS_L` as the completed full-mode PoC milestone for now.

Current local timing summary:

| Paramset | Mode | Setup time | Sign time | Notes |
| --- | --- | ---: | ---: | --- |
| `SHRINCS_L` | `stateful_only` | about `2.50 min` | `91 ms` | full-range setup, `SHRINCS_LIBOTE_SETUP_THREADS=16` |
| `SHRINCS_L` | `full` | about `49.98 min` | about `47.22 min` | unreduced corrected setup and corrected stateless sign, `SHRINCS_LIBOTE_SETUP_THREADS=16` |
| `SHRINCS_B` | `stateful_only` | about `38.28 min` | about `256 ms` | full-range setup, `SHRINCS_LIBOTE_SETUP_THREADS=16`; sign-only wall clock from a prepared setup |
| `SHRINCS_B` | `stateful_only` | about `3.93 min` | about `225 ms` | truncated-capacity mode with `Q_cap = 16`, `SHRINCS_LIBOTE_SETUP_THREADS=16` |
| `SHRINCS_B` | `full` | about `6.24 min` | not completed | reduced setup only at `stateful_q_range=1`, `top_xmss_leaf_range=1`, `SHRINCS_LIBOTE_SETUP_THREADS=16` |
| `SHRINCS_B` | `full` | about `13.93 h` | hours-scale | unreduced setup/sign estimate on the same 16-core host; not yet completed end to end |

### 44. Run the stateful libOTe path over a real network

Status update on 2026-04-14:

- completed for the supported `stateful_only` slice using flake-built binaries
  on a mixed `x86_64` / `aarch64` pair, the portable `mr` base-OT profile,
  and the TLS-pinned remote triple-worker transport.
- completed for a second comparison point on 2026-04-14 using the same
  TLS-pinned transport on an `x86_64` -> `x86_64` pair under the fast
  `mr_kyber` profile with host-local acceleration left enabled on both sides.

Reason:

- this proves the current stateful MPC path is not limited to one-process local
  sockets;
- it also flushes out hidden portability assumptions because the worker side is
  not the same architecture as the coordinator side;
- the real-network numbers now sit beside the local-simulator baseline instead
  of being inferred from it.

Validation:

- the active build trees used for the measurements were checked against the
  local committed transport code before the long runs were accepted;
- a bad pinned peer certificate failed closed before the MPC session ran, and
  the worker kept serving after that failed handshake;
- `SHRINCS_L` `stateful_only` full-range setup -> sign -> verify passed over
  the real network;
- `SHRINCS_B` `stateful_only` with `Q_cap = 16` setup -> sign -> verify passed
  over the real network.

Follow-up:

- the supported real-network slice is still the simulator path with Beaver
  triple generation moved to a separate TLS-backed worker process; it is not
  yet a fully split two-party runtime;
- keep these numbers separate from the local timing table above;
- the same-architecture `mr_kyber` baseline is close to the local-simulator
  setup numbers, which means the earlier `26x` slowdown was not primarily
  network RTT and instead came mostly from the mixed-architecture portable
  build policy and protocol choice;
- if a better real-network `SHRINCS_B` result matters, the next work is
  transport or backend performance, not a stateful correctness fix.

Real-network timing summary:

| Paramset | Mode | Setup time | Sign time | Verify | Notes |
| --- | --- | ---: | ---: | --- | --- |
| `SHRINCS_L` | `stateful_only` | about `64.32 min` | about `5.12 s` | `valid=true` | full-range setup, portable `mr` profile, TLS-pinned remote triple workers, `16` setup threads |
| `SHRINCS_B` | `stateful_only` | about `1.71 h` | about `1.70 s` | `valid=true` | `Q_cap = 16`, portable `mr` profile, TLS-pinned remote triple workers, `16` setup threads |
| `SHRINCS_L` | `stateful_only` | about `2.39 min` | about `2.77 s` | `valid=true` | full-range setup on an `x86_64` -> `x86_64` pair under `mr_kyber`; setup reports `setup_total_ms=143391`, direct-binary sign wall `2767 ms`, and the accepted run's total setup wall was `166266 ms` because the first coordinator invocation also paid wrapper/configure overhead |
| `SHRINCS_B` | `stateful_only` | about `4.45 min` | about `0.67 s` | `valid=true` | `Q_cap = 16`, same `x86_64` -> `x86_64` `mr_kyber` path, direct-binary setup wall `266981 ms`, direct-binary setup reports `setup_total_ms=266896`, and direct-binary sign wall `674 ms` |

## High-Priority Correctness Bugs

### 1. Lower stateless XMSS auth path is not tied to a fixed subtree root

Status:

- fixed on 2026-04-13;
- kept here as a historical blocker because it invalidated the earlier fast
  `full` stateless-sign claim.

Problem:

- the current `full` signer derives lower-XMSS auth nodes directly from the two
  stateless share seeds on demand;
- that produces deterministic nodes for the queried path, but it does not bind
  those nodes to one fixed lower Merkle tree;
- as a result, a higher-layer WOTS leaf can sign different lower-tree roots on
  different uses.

Required fix:

- build lower stateless XMSS subtrees honestly at sign time;
- keep the top stateless tree committed by setup as it is now;
- keep the public-coin `public_prf` grind outside MPC;
- remeasure `full` only after the corrected signer is in place.

Resolution:

1. keep the current top-layer behavior:
   - setup still builds and persists the top stateless tree;
   - top-layer signing still authenticates against those setup-built public
     leaves.
2. replace the lower-layer auth shortcut inside
   `secure_stateless_xmss_sign_layer(...)`:
   - for non-top layers, build the full leaf set for the current
     `(layer, tree_addr)`;
   - derive the auth path from those leaves with `xmss_auth_path_from_leaves`;
   - keep the selected-leaf signature path under the backend-owned secret-side
     kernel boundary.
3. add regression coverage:
   - for the same lower `(layer, tree_addr)`, two different lower `leaf_idx`
     values now reconstruct the same XMSS root.
4. rerun measurements on the corrected path.

Validation:

- remote focused tests passed:
  - `MPCKernelTest.CleartextLowerStatelessXmssRootIsStableAcrossLeafIndices`
  - `MPCSimulatorTest.FullSetupAndStatelessSignProduceStandardSignatures`;
- corrected reduced `full` libOTe sign/verify passed with `valid=true`;
- corrected unreduced `full` setup/sign/verify passed with `valid=true`;
- unreduced `full` setup completed with the expected full-range timings.

## Speedup Research

This section records the current performance analysis of the MPC WOTS path and
the most plausible acceleration directions.

### What the current code and measurements imply

- the hot path is the malicious GMW SHA-256 backend that drives the WOTS chain
  steps, not the public Merkle assembly;
- the recorded metrics consistently show `triple_generation_ms` dominating leaf
  kernels, with `circuit_eval_ms` much smaller;
- the recorded network traffic for the leaf smokes is tiny relative to wall
  time, so the current runs are not network-bound;
- the corrected stateless fallback is dominated by honest lower-subtree
  reconstruction, and that reconstruction repeatedly invokes the same secure
  leaf kernel that setup uses for top-stateless leaves.

Concrete repo evidence:

- one stateless or stateful leaf kernel executes `W - 1` secure SHA-256 steps
  across `L` chains in `libote_secure_*_leaf_chain_cache_gmw(...)`;
- for `SHRINCS_B`, `W = 256` and `L = 16`, so one leaf implies about
  `255 * 16 = 4080` secure chain-step jobs;
- for `SHRINCS_L`, `W = 4` and `L = 64`, so one leaf implies about
  `3 * 64 = 192` secure chain-step jobs;
- this explains why `SHRINCS_B` is much slower even before tree-level effects;
- in the corrected signer, `build_stateless_subtree_leaves(...)` rebuilds
  `1 << H_PRIME = 4096` leaves for one lower subtree, and each leaf currently
  goes through the full secure leaf kernel.

Current interpretation:

- the bottleneck is best described as CPU-side cryptographic preprocessing
  bound, not memory-bandwidth bound in the classic sense;
- there is still meaningful allocation and cache-traffic overhead in the hot
  loops, but the dominant cost is the malicious OT / triple-generation work.

### Why the current `SHRINCS_B` full fallback is so expensive

- reduced `SHRINCS_B` `full` setup measured:
  - `stateful_wots_ms=187434`
  - `top_stateless_wots_ms=186854`
  - at `stateful_q_range=1`, `top_xmss_leaf_range=1`,
    `SHRINCS_LIBOTE_SETUP_THREADS=16`;
- corrected reduced `SHRINCS_B` `sign-stateless` launched cleanly and stayed
  active for more than seven minutes at about `5 GiB` RSS with no early
  assertion or verifier failure;
- the same one-leaf top-stateless cost therefore implies about
  `186854 * 4096 / 16 = 47834624 ms` (`13.29 h`) for one honest lower
  `4096`-leaf subtree rebuild on the same 16-core host;
- that is why the corrected `SHRINCS_B` stateless fallback is currently a
  runtime blocker rather than a correctness blocker.

### GPU assessment

- a GPU could help, but not as a drop-in patch to the current libOTe-backed
  malicious GMW path;
- the current libOTe stack is CPU/SIMD oriented and optimized around
  multithreaded SSE/AVX execution, not GPU kernels;
- GPU acceleration is most plausible if we either:
  - build a new GPU-oriented secure-computation backend for the hot kernels, or
  - offload only the public hashing / Merkle work, which is easier but does not
    attack the current main bottleneck.

Current judgment:

- GPU offload is a real research direction, but it is not the shortest path to
  a win on this branch;
- the first gains should come from removing wasted work in the current CPU
  backend.

### Highest-value implementation candidates

1. Add an endpoint-only stateless leaf kernel.
   The current subtree builder calls the full cache-returning leaf kernel even
   when it only needs final endpoints in order to derive the leaf.
   Status:
   implemented on 2026-04-14. Tree-building callers now use endpoint-only
   libOTe helpers, while selected-leaf signing keeps the cache-returning path.
2. Batch many subtree leaves together.
   The corrected signer currently calls the secure leaf kernel once per leaf
   while rebuilding the lower subtree. A chunked multi-leaf API should
   amortize OT and scheduler overhead much better.
   Status:
   tried on 2026-04-14 and backed out. The first chunked implementation
   regressed badly on reduced `SHRINCS_B` `full` setup, so no batching change
   was kept.
3. Reuse per-thread buffers in subtree rebuild.
   The current hot loop repeatedly allocates start-share buffers and leaf
   results. Thread-local reuse should reduce allocation churn and RSS.
   Status:
   tried on 2026-04-14 via fixed-size hot-loop buffer changes. The measured
   reduced `SHRINCS_B` `full` setup result did not beat the endpoint-only
   baseline, so no buffer-reuse patch was kept.
4. Split selected-leaf signing work from subtree generation work.
   The selected signing leaf needs chain values, but subtree generation mostly
   needs endpoints. Those should not share one heavy cache-returning path.
   Status:
   implemented on 2026-04-14 together with the endpoint-only tree builders.
5. Raise the default setup parallelism and keep measuring wall-clock scaling.
   The current default still caps at `8` threads unless the environment
   overrides it.
   Status:
   implemented on 2026-04-14. The default now uses all detected hardware
   threads when `SHRINCS_LIBOTE_SETUP_THREADS` is unset.
   Measured impact on a 16-core host, reduced `SHRINCS_B` `full` setup at
   `stateful_q_range=1`, `top_xmss_leaf_range=16`:
   `top_stateless_wots_ms` improved from `398562` to `228648`, and
   `setup_total_ms` improved from `581868` to `411728`.
6. Try host-specific CPU build tuning only after the structural fixes above.
   That may help, but it should not be expected to change the order of
   magnitude by itself.

### Practical recommendation

- if we want the shortest path to better numbers without changing the protocol
  claim, prioritize:
  1. endpoint-only subtree / top-tree builders;
  2. chunked multi-leaf batching;
  3. buffer reuse;
  4. then remeasure `top_stateless_wots_ms`,
     `xmss_layer0_subtree_build_ms`, and the real-network stateful baselines.

### Real-network performance refactors to test next

- completed on 2026-04-14:
  - split the current libOTe configuration into two independent knobs:
    - OT protocol profile, such as `mr` vs `mr_kyber`;
    - CPU acceleration profile, such as `auto`, `portable`, `x86`, or `arm`;
  - keep same-protocol mixed-architecture runs wire-compatible while still
    allowing host-local acceleration on each side;
  - rerun a same-architecture `x86_64` -> `x86_64` real-network baseline under
    `mr_kyber` to isolate transport overhead from the portable mixed-arch
    slowdown;
- rerun a mixed-architecture `mr` baseline with host-local acceleration
  restored on both sides to separate protocol cost from the previous
  all-portable build policy;
- if the network gap remains large after that split, prioritize larger
  multi-leaf and multi-triple batches before trying lower-level transport
  changes.
- if those still leave `SHRINCS_B` full mode impractical, then revisit:
  - scheme-level changes such as non-uniform stateless heights, or
  - a dedicated GPU-oriented backend rather than a small local tweak.

## Next Implementation Steps

1. Add a dedicated stateless benchmark path for corrected `full`
   measurements.
2. Decide whether the corrected fallback numbers are already enough for the
   PoC story or whether `top_stateless_wots_ms` / lower-subtree construction
   need another pass before CI.
3. If stronger performance claims matter, add multi-host and per-party-memory
   reporting alongside those corrected setup/sign numbers.

## Scheme Idea Backlog

These are candidate SHRINCS modifications worth discussing, not adopted
decisions.

### A. Non-uniform stateless hypertree heights

Idea:

- keep total stateless height `HSL = 24`;
- keep stateless signature size constant by keeping the total auth height the
  same;
- but redistribute the two stateless XMSS layer heights away from `12 + 12`,
  for example to `16 + 8`;
- choose the top height so the number of top-tree leaves is in the same range
  as the stateful WOTS count, so top-tree setup cost is much closer to the
  stateful setup cost.

Why it is interesting:

- the current full setup bottleneck is the top stateless layer;
- with a top height of `8`, the top tree has `256` leaves, which is close to
  the current stateful leaf counts:
  - `SHRINCS-B`: `HSF + 1 = 159`
  - `SHRINCS-L`: `HSF + 1 = 207`;
- rough secret setup work for the top stateless layer would then drop by about
  `16x` relative to the current height-12 top layer.

Expected impact:

- stateful signature size: unchanged;
- stateless signature size: unchanged, because the total stateless auth height
  stays `24`;
- stateless capacity: unchanged, because total stateless height stays `24`;
- setup time: likely much better;
- stateless sign time: likely only mildly affected in the current MPC design,
  because signing is now dominated by two selected-leaf kernels rather than by
  tree-sized work.

Main caveat:

- this is not a local parameter tweak in the current codebase;
- the implementation currently assumes uniform per-layer height almost
  everywhere via `H_PRIME = HSL / D`;
- doing this cleanly would require per-layer heights, per-layer signature
  lengths, and nonuniform index parsing / offsets.

Good first candidate to analyze:

- use `16 + 8` for both `SHRINCS-B` and `SHRINCS-L`;
- then compare:
  - setup time reduction,
  - stateless sign slowdown if any,
  - code complexity,
  - and whether the PoC story improves enough to justify the refactor.

### B. Truncated stateful `SHRINCS_B` capacity

Status:

- implemented on 2026-04-14.

What landed:

- the `stateful_only` setup path now accepts a user-selectable persisted
  `max_stateful_q`;
- setup computes real stateful WOTS material only for `q <= max_stateful_q`;
- the remaining tail is filled with deterministic public placeholder leaves;
- stateful signing refuses `q > max_stateful_q`;
- verifier compatibility stays unchanged for the actually issued signatures.

Why it is interesting:

- current `SHRINCS_B` `stateful_only` setup is about `38.28 min`;
- the measured one-slot lower bound is already about `3.08 min`;
- so a reduced-capacity mode could plausibly cut setup into the
  `3-4 min` range while keeping stateful sign latency fast;
- the first measured reference point now exists:
  - `Q_cap = 16`
  - setup about `3.93 min`
  - sign-only wall clock about `225 ms`
  - `verify` returned `valid=true`.

Main caveat:

- this is a reduced-capacity variant, not full-capacity `SHRINCS_B`;
- it helps `stateful_only` much more than unreduced `full`, because the latter
  is dominated by the stateless side.

Remaining follow-up:

- extend the timing sweep beyond the first published `Q_cap = 16` point if we
  want a fuller setup-latency curve such as `Q_cap = 1, 4, 8, 16, 32`;
- keep the chosen `Q_cap` explicit anywhere the timing tables publish this
  mode, since it is intentionally not the full-capacity `SHRINCS_B` branch.

## Real Two-Signer Stateful Work

### 59. Split shared public setup from per-signer private state

Status:

- completed as the first implementation slice for the two-machine
  `stateful_only` plan;
- the repo now has a split persistence format:
  - one shared public setup directory
  - one signer-local private directory per party
- the new split loaders validate that the private `key_id` matches the shared
  public setup before combining them.

What landed:

- new shared-public and single-signer setup structs;
- persistence helpers to save/load:
  - shared public setup only
  - one signer's private state only
  - a split public/private pair as one local signer view
- cleartext and libOTe simulator CLIs now expose:
  - `setup-split`
  - `inspect-public`
  - `inspect-signer`
- the older combined simulator bundle remains for the existing simulator tests
  and flows, but it is no longer the only persisted format.

Why it matters:

- this is the first concrete cut away from the old assumption that the active
  runtime must load both parties' private shares from one directory;
- the next real-network stateful signer work can now target a single-signer
  load path instead of starting from the simulator bundle shape.

Validation:

- `MPCPersistenceTest.*` passed after adding split round-trip coverage and a
  mismatched-`key_id` rejection test;
- the cleartext simulator frontend compiled and the new split commands
  completed:
  - `setup-split`
  - `inspect-public`
  - `inspect-signer`

Next step:

- refactor the active stateful runtime/session code so the supported real
  network path no longer depends on `LocalSimulatorSetup` with both private
  shares loaded in one process.

### 60. Replace signer-local append-only logs with a compact watermark store

Status:

- completed for the new split per-signer private-state format;
- the split signer path now uses compact local `.state` files instead of the
  old append-only `.log` files.

What landed:

- a new `WatermarkSigningStore` with:
  - `watermark_q`
  - optional pending session record
  - transcript binding support
  - explicit burn / consume operations
- fresh signer-local state starts at `watermark_q = 0`, so the first allowed
  `q` remains `1`;
- manual recovery reservations above the watermark are supported and tested;
- split signer persistence and inspect commands now expose:
  - `watermark_q`
  - `next_q`
  - optional pending session ids.

Why it matters:

- this matches the intended two-signer recovery model better than the old full
  history log;
- storage stays constant-size while still preventing stale `q` reuse after
  restart;
- the split signer path no longer depends on replaying an unbounded local
  session history just to know the next valid `q`.

Validation:

- targeted tests passed:
  - `StateStoreTest.*`
  - `WatermarkStoreTest.*`
  - `MPCPersistenceTest.*`
- the split signer persistence round-trip now checks the watermark-based
  inspect output.

Next step:

- move the active real-network signer runtime to this watermark/pending-session
  model instead of the old combined simulator log shape.

### 61. Backend blocker for a real two-signer `stateful_only` runtime

Status:

- identified and blocking the remaining phases of the current two-machine
  `stateful_only` plan.

What was confirmed:

- the current libOTe SHA-256 / GMW path is still a single-process evaluator for
  both MPC roles;
- the remote worker transport only outsources Beaver-triple generation and does
  not execute one signer's circuit share on that signer's machine;
- both `secure_prf_msg(...)` and `secure_wots_chain_batch(...)` still require
  one process to hold both secret-share inputs during active evaluation.

Why this blocks the remaining plan:

- a real two-signer setup cannot finish securely while one process still needs
  both parties' private shares to build the stateful chain-cache shares;
- a real two-signer sign protocol cannot finish securely while one process
  still needs both parties' `prf_share` inputs to evaluate `prf_msg`;
- split persistence and TLS transport are therefore necessary but not
  sufficient.

Required next design step:

- add a truly distributed secure-kernel backend for the `stateful_only` path,
  or swap to another backend that already supports one MPC role per signer
  machine during active evaluation.

### 62. One-shot split signer now uses per-share stateful commitments

Status:

- completed and validated for the simulator and one-shot signing path.

What landed:

- stateful setup artifacts now publish commitments to each signer's revealed
  chain-value share, not to the reconstructed clear chain value;
- the cleartext and libOTe setup backends now populate those per-share
  commitments consistently;
- stateful sign verification now checks each revealed share against its own
  public commitment before XOR-recombining into the clear WOTS chain value;
- the one-shot signer path was updated to use the same verification rule.

Why it matters:

- a real split setup cannot safely publish commitments to the reconstructed
  secret chain values without revealing them;
- per-share commitments let setup remain split while preserving the existing
  verifier-visible signature format;
- this removes the main artifact-format blocker that prevented a real
  two-signer setup path from existing at all.

Validation:

- targeted tests passed after the refactor:
  - `MPCSetupTest.StatefulChainCommitmentsDetectTampering`
  - `MPCKernelTest.CleartextOfflineBatchMatchesReference`
  - `MPCPersistenceTest.SaveLoadSplitSignerSetupRoundTrip`

Remaining blocker:

- the one-shot `setup` command now exists and builds, but end-to-end setup is
  still blocked by the cost of the current role-local distributed SHA-256
  evaluator;
- mutual TLS with pinned self-signed certs now completes after loading the
  pinned peer cert as a trust anchor for OpenSSL's built-in handshake checks;
- the one-shot runtime now reuses silent base OTs across repeated SHA-256
  batches within one setup or sign session instead of regenerating them for
  every batch;
- direct two-signer setup now gets past session bootstrap and into the live
  distributed SHA-256 evaluator, but even a tiny `SHRINCS_L stateful_only`
  setup at `max_stateful_q = 1` remains impractically slow;
- on the current x86-to-x86 validation link the RTT is about `25 ms`, and the
  live distributed SHA-256 circuit reports hundreds of nonlinear depth levels
  per batch, so the current per-level opening exchange pattern is itself a
  major wall-clock floor before local compute is counted.

Practical next step:

- treat the remaining blocker as backend shape, not CLI shape;
- either replace the current per-level interactive SHA-256 / GMW evaluator
  with a much lower-latency design for large setup batches, or swap to another
  distributed backend that preserves the split-key property without paying one
  authenticated exchange per nonlinear circuit depth level.

### 63. Finish the real one-shot two-signer `stateful_only` flow

Status:

- still open as backend work;
- the bounded `SHRINCS_L` demo push is now complete;
- the old standalone plan notes for this branch have been folded into TODO,
  because the remaining work is now well understood and mostly blocked on the
  backend choice.

Bounded demo outcome:

- decision: switch to backend research;
- the smallest real one-shot `SHRINCS_L stateful_only` setup at
  `max_stateful_q = 1` still did not complete after more than `3 min`, so it
  is not realistically demoable on the current backend;
- the real two-signer one-shot `sign` path did complete against a split setup
  generated earlier by the simulator harness, so the online path is live but
  too slow for the bounded demo target;
- both signers printed the same signature for the same `q` and message, and
  the sign path's built-in `shrincs_verify(...)` check accepted it before
  printing the result;
- the shared public setup inspected as:
  - `mode=stateful_only`
  - `max_stateful_q=1`
  - `key_id=9de25f7f62f46c3c7083216efb2f3fe0d1347b654f5115ff500cb9d6c6e4911c`
  - `pk_seed=8cc3232d4fa483dd6bf801c01c899632`
  - `pk_root=71c9308fa6f234bc37a7432155041d8e`

Recorded online-path figures:

- real two-signer one-shot `sign`, `SHRINCS_L stateful_only`, `q=1`:
  - signer 0:
    - `wall_ms=285663`
    - `prf_msg_total_ms=284547`
    - `prf_msg_base_ot_ms=352`
    - `prf_msg_triple_ot_expand_ms=312`
    - `prf_msg_circuit_eval_ms=283758`
    - `prf_msg_total_network_bytes=900458`
  - signer 1:
    - `wall_ms=285117`
    - `prf_msg_total_ms=284546`
    - `prf_msg_base_ot_ms=425`
    - `prf_msg_triple_ot_expand_ms=178`
    - `prf_msg_circuit_eval_ms=283799`
    - `prf_msg_total_network_bytes=715512`

What this means:

- the split-key one-shot operator flow is no longer blocked on TLS bootstrap or
  local state layout;
- the remaining blocker is the backend itself;
- even the small online `PRF_msg` path lands at about `4.75 min`, and setup is
  worse, so the current per-level interactive SHA-256 / GMW evaluator is not a
  viable demo backend for this target.

What remains once the backend issue is solved:

- keep the operator-approved one-shot model:
  - explicit message and `q` on both signers for signing;
  - explicit capacity parameters for setup;
  - local exclusive lock held for the whole invocation;
- complete the role-local distributed `prf_msg` path as the first live MPC
  kernel used by the one-shot signer;
- finish the one-shot distributed sign flow so both sides:
  - reserve the same `q`;
  - bind the same transcript;
  - print the same verifier-compatible signature;
  - advance or burn the same watermark state;

### 64. Run a low-round `prf_msg` reference spike

Status:

- complete;
- the standalone spike plan has been folded into TODO;
- the PQ-friendly OT splice is now complete for this bounded spike;
- the remaining open work is malicious garbling, not OT replacement.

What landed:

- add `tools/prf_msg_low_round_spike`, a bounded two-machine reference tool
  for the fixed stateful `prf_msg` kernel only;
- keep the semantics exact for the current stateful `r` derivation shape:
  - compute
    `SHA256((share0 xor share1) || pk_seed || pk_seed || msg || 0x00000000)`
    over the existing two-block layout;
- keep pinned-cert mutual TLS for transport;
- add a short bounded dial-retry loop so both one-shot sides can be launched
  in parallel without a manual sleep between them;
- bind each live run to the exact embedded kernel and backend identity during
  the initial hello exchange, so mismatched binaries fail closed early;
- print the spike's actual security properties explicitly instead of implying
  the low-round reference is target-ready;
- add a tiny local OT seam to the spike so the garbling layer no longer
  directly instantiates the classical CO path;
- add `tools/pq_ot_bridge`, a pinned-TLS libOTe helper that uses
  `MR_KYBER + KOS` for chosen-message label transfer;
- keep the classical path as a reference baseline while allowing the spike to
  switch to the libOTe bridge with `--ot-backend pq-bridge`;
- record helper-side OT timing and byte counts separately from the garbled
  circuit metrics;
- keep the tool isolated from the main signer path, because this is still a
  spike and not the adopted backend.

Recorded real-link result:

- fixed test vector:
  - `key_id=1111111111111111111111111111111111111111111111111111111111111111`
  - `pk_seed=22222222222222222222222222222222`
  - `msg=3333333333333333333333333333333333333333333333333333333333333333`
  - `share0=44444444444444444444444444444444`
  - `share1=55555555555555555555555555555555`
  - reference `r=cd63d66c5804e69d5bad5127d763a1f42313159993a574fabc48293aa437c5d8`
- both remote x86 signers printed the same `r`, and it matched the direct
  reference hash exactly;
- measured clean parallel rerun:
  - signer 0:
    - `compile_ms=472`
    - `connect_ms=310`
    - `protocol_ms=399`
    - `total_ms=1189`
    - `sent_bytes=5569256`
    - `received_bytes=15512`
    - `flushes=89`
    - `gates=464581`
    - `wires=465221`
    - `backend=LowRoundGarbledRef_ClassicalCO_COTMalicious`
    - `pq_friendly_ot=false`
    - `malicious_ot=true`
    - `authenticated_garbled_gc=false`
    - `security_target_pq_malicious_abort=false`
  - signer 1:
    - `compile_ms=715`
    - `connect_ms=73`
    - `protocol_ms=425`
    - `total_ms=1231`
    - `sent_bytes=15512`
    - `received_bytes=5569256`
    - `flushes=8`
    - `gates=464581`
    - `wires=465221`
    - `backend=LowRoundGarbledRef_ClassicalCO_COTMalicious`
    - `pq_friendly_ot=false`
    - `malicious_ot=true`
    - `authenticated_garbled_gc=false`
    - `security_target_pq_malicious_abort=false`

Recorded PQ-friendly OT rerun:

- the isolated libOTe bridge self-test completed over the real pinned-TLS
  link and returned the exact chosen 16-byte labels on both sides;
- the same fixed test vector still produced
  `r=cd63d66c5804e69d5bad5127d763a1f42313159993a574fabc48293aa437c5d8`,
  and that matched the direct `84`-byte kernel preimage hash exactly;
- measured clean parallel rerun with
  `backend_id=low-round-ref-gc/libote-kos-malicious/mr_kyber-base-ot`:
  - signer 0:
    - `compile_ms=538`
    - `connect_ms=534`
    - `protocol_ms=711`
    - `total_ms=1796`
    - `sent_bytes=5555920`
    - `received_bytes=4104`
    - `total_bytes=6324056`
    - `flushes=86`
    - `ot_connect_ms=61`
    - `ot_base_ot_ms=264`
    - `ot_transfer_ms=51`
    - `ot_total_ms=377`
    - `ot_sent_bytes=331840`
    - `ot_received_bytes=432192`
    - `gates=464581`
    - `wires=465221`
    - `pq_friendly_ot=true`
    - `malicious_ot=true`
    - `authenticated_garbled_gc=false`
    - `security_target_pq_malicious_abort=false`
  - signer 1:
    - `compile_ms=663`
    - `connect_ms=275`
    - `protocol_ms=737`
    - `total_ms=1687`
    - `sent_bytes=4104`
    - `received_bytes=5555920`
    - `total_bytes=6324056`
    - `flushes=2`
    - `ot_connect_ms=85`
    - `ot_base_ot_ms=135`
    - `ot_transfer_ms=179`
    - `ot_total_ms=400`
    - `ot_sent_bytes=432192`
    - `ot_received_bytes=331840`
    - `gates=464581`
    - `wires=465221`
    - `pq_friendly_ot=true`
    - `malicious_ot=true`
    - `authenticated_garbled_gc=false`
    - `security_target_pq_malicious_abort=false`

Why this matters:

- compared with the current distributed GMW one-shot `prf_msg` path at about
  `284.5 s`, the low-round spike lands at about `1.26 s` end to end on the
  same class of link;
- after the OT splice, the same low-round `prf_msg` kernel still lands at
  about `1.7 .. 1.8 s` end to end while now using a PQ-friendly OT path;
- that is enough evidence that the real blocker is the current backend shape,
  not the operator flow or the transport.

Why this is not yet the adopted backend:

- this concrete spike uses `github.com/markkurossi/mpc` as a reference
  low-round garbled-circuit engine;
- the malicious-security story is not yet strong enough to treat it as the
  production direction without more backend work.

What "add PQ and malicious" really means here:

- replace the current classical CO base OT path with a PQ-friendly OT /
  correlation layer while preserving the same low-round online shape;
- then replace the current reference garbling engine with a backend that
  provides authenticated garbling or another real malicious-with-abort
  equivalent, because malicious OT alone is not enough.

Decision:

- keep this spike as measured evidence for the desired latency shape;
- do not wire it into the main signer path;
- treat the PQ-friendly OT splice as the completed intermediate milestone;
- make the next backend step explicit:
  - keep split-key execution;
  - keep the same low-round online shape;
  - replace the reference garbling engine with authenticated garbling or
    another real malicious-with-abort equivalent.

Phase-4 outcome:

- the current low-round engine cannot honestly be patched the rest of the way
  to a malicious-with-abort claim with a small repo-local change;
- local code inspection confirms that the current garbling stack still lacks:
  - wire authentication;
  - circuit commitments / binding;
  - input-consistency machinery;
  - cut-and-choose or another equivalent malicious compiler;
- no dormant support for those features exists in the local
  `github.com/markkurossi/mpc` tree under `circuit`, `apps/garbled`, or
  `sha2pc`;
- a local `MP-SPDZ` checkout does provide malicious GC/BMR machinery, but it
  does not show any PQ OT / `ML-KEM` / `Kyber` / `liboqs` support, so it does
  not fill the repo's final target either.

Therefore:

- the remaining gap is no longer "finish patching the spike";
- the remaining gap is "adopt or build a different malicious low-round
  garbling backend that can sit on top of the current PQ OT story".

Backend directions worth considering:

- keep the split-key one-shot operator flow, but replace the current
  per-level-interactive SHA-256 / GMW evaluator with a lower-round design;
- evaluate a garbled-circuit style SHA backend similar in spirit to
  `/home/user/mpc/sha2pc`, since that family trades large one-shot payloads
  for a fixed small number of rounds;
- if a backend swap is considered, preserve the required target properties:
  - dealerless `2-of-2`;
  - malicious security with abort;
  - PQ-friendly OT/base-OT story;
  - no single signer can finish setup or sign alone.

### 65. Evaluate `EMP-ag2pc` as Option B

Status:

- complete as a bounded feasibility study;
- the standalone backend-swap plan has been folded into TODO;
- the classical malicious `prf_msg` spike succeeded;
- the thin-bridge PQ replacement path did not survive the seam audit.

What landed:

- add `tools/bootstrap-emp-ag2pc.sh` to pin and build a bounded local
  `EMP-ag2pc` toolchain for x86-only feasibility work;
- add `tools/emp_ag2pc_prf_msg_spike` as a standalone two-party malicious
  `prf_msg` spike around `emp::C2PC<emp::NetIO>`;
- add `tools/emp-ag2pc-prf-msg-spike.sh` as the local build/run wrapper;
- add `--emit-emp-bristol` to `tools/prf_msg_low_round_spike` so the existing
  fixed `prf_msg` kernel can be emitted in the exact Bristol dialect that EMP
  expects;
- bind each EMP run to:
  - `key_id`;
  - `pk_seed || msg`;
  - the exact circuit bytes;
  - the exact backend id;
- correct two integration bugs discovered during the remote spike:
  - EMP's Bristol parser requires the explicit per-gate output-count field;
  - the markkurossi compiler and EMP wrapper both need little-endian
    intra-byte bit packing for exact `prf_msg` semantics.

Recorded real-link result:

- fixed test vector:
  - `key_id=1111111111111111111111111111111111111111111111111111111111111111`
  - `pk_seed=22222222222222222222222222222222`
  - `msg=3333333333333333333333333333333333333333333333333333333333333333`
  - `share0=44444444444444444444444444444444`
  - `share1=55555555555555555555555555555555`
  - reference `r=cd63d66c5804e69d5bad5127d763a1f42313159993a574fabc48293aa437c5d8`
- both remote x86 signers printed the same `r`, and it matched the direct
  reference hash exactly;
- measured clean parallel rerun:
  - signer 0:
    - `connect_ms=292`
    - `function_independent_ms=766`
    - `function_dependent_ms=328`
    - `online_ms=41`
    - `total_ms=1780`
    - `sent_bytes=9727610`
    - `circuit_gates=464581`
    - `circuit_wires=465221`
    - `backend=EMPAg2pc_ClassicalMaliciousRawTCP`
    - `pq_friendly_ot=false`
    - `authenticated_garbled_gc=true`
    - `security_target_pq_malicious_abort=false`
  - signer 1:
    - `connect_ms=53`
    - `function_independent_ms=765`
    - `function_dependent_ms=301`
    - `online_ms=41`
    - `total_ms=1541`
    - `sent_bytes=32926`
    - `circuit_gates=464581`
    - `circuit_wires=465221`
    - `backend=EMPAg2pc_ClassicalMaliciousRawTCP`
    - `pq_friendly_ot=false`
    - `authenticated_garbled_gc=true`
    - `security_target_pq_malicious_abort=false`

Why this matters:

- it proves that a ready-made malicious low-round garbling engine can host the
  repo's fixed split-key `prf_msg` kernel cleanly;
- it keeps the low-round latency shape in the same rough regime as the other
  bounded spikes while now using a malicious garbling engine instead of the
  earlier semi-honest-style reference stack;
- it narrows the real remaining question from "can Option B even run this
  kernel?" to "how deep is the PQ OT replacement?"

OT seam audit:

- `emp::C2PC` does not consume a narrow chosen-label OT hook;
- it depends on `Fpre<T>` in `emp-ag2pc/fpre.h`, which directly constructs two
  `LeakyDeltaOT<T>` instances per thread and reuses their internal seed state
  across additional threads;
- `LeakyDeltaOT<T>` in `emp-ag2pc/leaky_deltaot.h` is a thin subclass of
  `IKNP<T>`;
- `IKNP<T>` in `emp-ot/iknp.h` directly instantiates `OTCO<T>` as its
  classical base OT unless seed material is injected manually;
- `OTCO<T>` in `emp-ot/co.h` is classical elliptic-curve OT, so the active PQ
  replacement point sits below the authenticated-bit preprocessing layer, not
  beside the final label transfer.

Decision:

- keep the `EMP-ag2pc` spike as positive evidence that Option B is a real
  backend-swap candidate;
- do not claim PQ readiness for it;
- treat the thin-bridge strategy as failed for this codebase;
- if Option B continues, the remaining route is a deeper fork or replacement
  around the `LeakyDeltaOT` / `IKNP` / `OTCO` stack while preserving the
  surrounding malicious garbling engine.

### 66. Bounded `EMP-ag2pc` `SHRINCS_L stateful_only max_stateful_q=1`

Status:

- the bounded two-signer one-shot runtime now works end to end on the remote
  x86-to-x86 TLS-pinned setup;
- setup prints one shared public key on both sides;
- sign at `q=1` prints the same signature on both sides;
- the built-in normal `SHRINCS::shrincs_verify(...)` check accepts that
  signature before either signer prints it.

Latest remote figures:

- setup, signer 0:
  - `setup_total_ms=269974`
  - `stateful_wots_ms=131752`
  - `public_sl_ms=136167`
  - `public_sl_backend=DistributedGMW_TLSPinned`
- setup, signer 1:
  - `setup_total_ms=268969`
  - `stateful_wots_ms=132663`
  - `public_sl_ms=136167`
  - `public_sl_backend=DistributedGMW_TLSPinned`
- sign, signer 0:
  - `sign_total_ms=5692`
  - `prf_msg_total_ms=1056`
- sign, signer 1:
  - `sign_total_ms=5692`
  - `prf_msg_total_ms=1134`

What is solid now:

- the low-round `EMP-ag2pc` `prf_msg` path is live under the one-shot TLS
  shell;
- the bounded `q=1` stateful cache recombines exactly to the cleartext
  reference;
- the bounded public auth cache also matches the cleartext reference;
- the real sign flow consumes `q=1` and rejects reuse through the watermark
  store.

Residual bug:

- the saved shared public setup is still not scheme-identical to the current
  cleartext reference setup;
- the latest compare run still reports:
  - `combined_cache_match=true`
  - `public_auth_cache_match=true`
  - `public_sl_match=false`
  - `public_chain_commitments_match=false`
  - `public_pk_match=false`
- so this bounded runtime is now a working two-signer end-to-end path, but it
  is not yet acceptable as the final reference-faithful `SHRINCS_L`
  implementation;
- the next debugging target is the bounded setup public-artifact path:
  `public_sl` first, then the saved share-commitment vector.

### 67. Bounded `EMP-ag2pc` `SHRINCS_L stateful_only max_stateful_q=16`

Status:

- the bounded EMP setup path now widens from `q=1` to `q=16` by batching fixed
  WOTS steps across all active `(q, chain)` jobs;
- the first widening attempt exposed a real cache-layout bug: step-0 chain
  starts were copied as one contiguous `L * N` slice even though the persisted
  cache layout is `(q, chain, step)`, not `(q, step, chain)`;
- that bug is now fixed in both the EMP and generic stateful setup builders;
- a local `rebuild-public-local` debug command now repairs an already-generated
  colocated setup by:
  - rewriting step-0 cache entries from the signer-local seeds;
  - recomputing the shared public setup with the cleartext `stateful_only`
    `sl` derivation;
  - updating the signer-local `key_id` metadata to match the rebuilt public
    bundle.

Validated outcome:

- after repairing the finished `q=16` setup bundle locally on the remote host,
  the one-shot sign flow succeeds at both `q=1` and `q=16`;
- both signers print the same signature for each `q`;
- the built-in normal `SHRINCS::shrincs_verify(...)` check accepts both
  signatures before either signer prints them.

Latest remote figures, `SHRINCS_ONESHOT_HASH_BATCH_JOBS=64`:

- setup, signer 0:
  - `setup_total_ms=2119783` (`about 35.33 min`)
  - `stateful_wots_ms=2116061` (`about 35.27 min`)
  - `stateful_wots_job_count=3072`
  - `public_sl_ms=1390`
  - `public_sl_backend=EMPAg2pc_TLSPinned`
- setup, signer 1:
  - `setup_total_ms=2118778` (`about 35.31 min`)
  - `stateful_wots_ms=2117280` (`about 35.29 min`)
  - `stateful_wots_job_count=3072`
  - `public_sl_ms=1389`
  - `public_sl_backend=EMPAg2pc_TLSPinned`
- sign at `q=1`, signer 0:
  - `sign_total_ms=9871`
  - `prf_msg_total_ms=1065`
- sign at `q=1`, signer 1:
  - `sign_total_ms=9871`
  - `prf_msg_total_ms=1096`
- sign at `q=16`, signer 0:
  - `sign_total_ms=5538`
  - `prf_msg_total_ms=1048`
- sign at `q=16`, signer 1:
  - `sign_total_ms=5538`
  - `prf_msg_total_ms=1134`

Current caveat:

- the measured `q=16` setup bundle was not immediately sign-valid as emitted by
  the fast EMP setup path;
- it needed the local `rebuild-public-local` repair step because the fast EMP
  `public_sl` setup path is still not reference-faithful;
- so the widening of the stateful WOTS/cache work is now validated, but the
  fully clean one-shot `q=16` setup story still depends on fixing or replacing
  the fast EMP `public_sl` setup path.

### 68. Deterministic commit-reveal `public_sl` for `stateful_only`

Status:

- the old MPC-backed `public_sl` setup step is now replaced by a deterministic
  commit-reveal derivation over dedicated tagged local `sl` shares;
- each signer derives:
  - `sl_share_i = H(tag_sl_share || pk_seed || wots_start_share_seed_i)`
  - commits to `sl_share_i`
  - reveals `sl_share_i` after both commitments are fixed
  - and both sides derive
    `sl = H(tag_sl_final || pk_seed || (sl_share_0 xor sl_share_1))`
    before the existing `sl[0] ^= 0x01` tweak;
- this keeps `stateful_only` public keys deterministic without adding persisted
  key material and without revealing the raw long-term
  `wots_start_share_seed_i`;
- the design note is saved in
  [stateful-only-public-sl-design.md](./stateful-only-public-sl-design.md).

Validated outcome:

- direct one-shot `SHRINCS_L stateful_only max_stateful_q=1` setup now succeeds
  without any local repair step;
- direct sign at `q=1` against that fresh setup also succeeds;
- both signers print the same signature;
- the built-in normal `SHRINCS::shrincs_verify(...)` check accepts the
  signature before either signer prints it.

Latest remote repair-free figures:

- setup, signer 0:
  - `setup_total_ms=132892`
  - `stateful_wots_ms=130762`
  - `public_sl_ms=86`
  - `public_sl_backend=CommitRevealTaggedDeterministic`
- setup, signer 1:
  - `setup_total_ms=131889`
  - `stateful_wots_ms=131670`
  - `public_sl_ms=86`
  - `public_sl_backend=CommitRevealTaggedDeterministic`
- sign at `q=1`, both signers:
  - `sign_total_ms=9355`
- sign at `q=1`, `prf_msg`:
  - signer 0: `prf_msg_total_ms=1034`
  - signer 1: `prf_msg_total_ms=1083`

Consequence:

- the old `public_sl` caveat is superseded for the directly revalidated
  `q=1` path;
- the previous `EMPAg2pc_TLSPinned` `public_sl` path is no longer the active
  design direction;
- a fresh direct `q=16` rerun is still pending, but the new `public_sl`
  derivation itself is independent of `q`.

### 69. Bounded `EMP-ag2pc` `SHRINCS_B stateful_only`

Status:

- the bounded one-shot `EMP-ag2pc` setup/sign path now runs for
  `SHRINCS_B stateful_only` at `max_stateful_q=1`;
- the same bounded setup/sign path is now fully validated for
  `max_stateful_q=2`;
- the same bounded setup path also starts cleanly for `max_stateful_q=4`, with
  no immediate shape mismatch or verifier-format change;
- the standalone bounded `SHRINCS_B` sweep plan is now superseded by the
  measured outcome below.

Validated `q=1` outcome:

- direct setup at `max_stateful_q=1` completed on both signers;
- both signers then completed direct sign at `q=1`;
- both signers printed the same signature;
- the built-in normal `SHRINCS::shrincs_verify(...)` check accepted the
  signature before output.

Latest remote `q=1` figures:

- setup, signer 0:
  - `setup_total_ms=2921130`
  - `stateful_wots_ms=2919327`
  - `stateful_wots_job_count=4080`
  - `stateful_wots_function_independent_ms=1500363`
  - `stateful_wots_function_dependent_ms=638407`
  - `stateful_wots_online_ms=624`
  - `stateful_wots_sent_bytes=227507205855`
  - `stateful_wots_received_bytes=162164883855`
  - `stateful_wots_circuit_gates=7553106`
  - `stateful_wots_circuit_wires=7573586`
  - `public_sl_ms=87`
  - `public_sl_backend=CommitRevealTaggedDeterministic`
- setup, signer 1:
  - `setup_total_ms=2920117`
  - `stateful_wots_ms=2919666`
  - `stateful_wots_job_count=4080`
  - `stateful_wots_function_independent_ms=1509366`
  - `stateful_wots_function_dependent_ms=618206`
  - `stateful_wots_online_ms=77632`
  - `stateful_wots_sent_bytes=162164883855`
  - `stateful_wots_received_bytes=227507205855`
  - `stateful_wots_circuit_gates=7553106`
  - `stateful_wots_circuit_wires=7573586`
  - `public_sl_ms=95`
  - `public_sl_backend=CommitRevealTaggedDeterministic`
- sign at `q=1`, both signers:
  - `sign_total_ms=1463`
- sign at `q=1`, `prf_msg`:
  - signer 0:
    - `prf_msg_total_ms=1052`
    - `prf_msg_function_independent_ms=691`
    - `prf_msg_function_dependent_ms=225`
    - `prf_msg_online_ms=0`
  - signer 1:
    - `prf_msg_total_ms=1119`
    - `prf_msg_function_independent_ms=670`
    - `prf_msg_function_dependent_ms=203`
    - `prf_msg_online_ms=64`

Validated `q=2` outcome:

- direct setup at `max_stateful_q=2` completed on both signers;
- both signers then completed direct sign at `q=1` and `q=2`;
- both signers printed the same signature at both `q=1` and `q=2`;
- the built-in normal `SHRINCS::shrincs_verify(...)` check accepted each
  signature before output.

Latest remote `q=2` figures:

- setup, signer 0:
  - `setup_total_ms=5681860`
  - `stateful_wots_ms=5679802`
  - `stateful_wots_job_count=8160`
  - `stateful_wots_function_independent_ms=2885929`
  - `stateful_wots_function_dependent_ms=1298267`
  - `stateful_wots_online_ms=914`
  - `stateful_wots_sent_bytes=454983253515`
  - `stateful_wots_received_bytes=324298621755`
  - `stateful_wots_circuit_gates=15106210`
  - `stateful_wots_circuit_wires=15147170`
  - `public_sl_ms=89`
  - `public_sl_backend=CommitRevealTaggedDeterministic`
- setup, signer 1:
  - `setup_total_ms=5680880`
  - `stateful_wots_ms=5680429`
  - `stateful_wots_job_count=8160`
  - `stateful_wots_function_independent_ms=2911666`
  - `stateful_wots_function_dependent_ms=1261259`
  - `stateful_wots_online_ms=145937`
  - `stateful_wots_sent_bytes=324298621755`
  - `stateful_wots_received_bytes=454983253515`
  - `stateful_wots_circuit_gates=15106210`
  - `stateful_wots_circuit_wires=15147170`
  - `public_sl_ms=99`
  - `public_sl_backend=CommitRevealTaggedDeterministic`
- sign at `q=1`, both signers:
  - `sign_total_ms=1547`
- sign at `q=1`, `prf_msg`:
  - signer 0:
    - `prf_msg_total_ms=1192`
  - signer 1:
    - `prf_msg_total_ms=1208`
- sign at `q=2`, both signers:
  - `sign_total_ms=1527`
- sign at `q=2`, `prf_msg`:
  - signer 0:
    - `prf_msg_total_ms=1142`
  - signer 1:
    - `prf_msg_total_ms=1168`

Remaining widening smoke:

- `max_stateful_q=4` setup launched cleanly and was still running after
  `75 s`, having already completed `1` WOTS step;
- the widened per-step EMP dimensions matched the expected `(q, chain)` batch
  growth:
  - `q=4`: `65536 16384 8192 12183680`

Consequence:

- `SHRINCS_B stateful_only q=1` is now a real working two-signer EMP path;
- `SHRINCS_B stateful_only q=2` is now also a real working two-signer EMP
  path;
- the same bounded path is generic enough to start `q=4` cleanly;
- setup scaling from `q=1` to `q=2` is close to linear:
  - `q=1`: about `48.7 min`
  - `q=2`: about `94.7 min`
- so wider `SHRINCS_B` bounded ranges remain expensive even though online sign
  stays around `1.5 s`.
- for `SHRINCS_B`, `jobs_per_step = max_stateful_q * L`, so with `L=16`:
  - `q=1` uses `16` jobs per step
  - `q=2` uses `32`
  - `q=4` uses `64`
- with `SHRINCS_ONESHOT_HASH_BATCH_JOBS=64`, all three still fit inside one
  EMP batch per WOTS step, so widening mainly makes each of the same `255`
  steps more expensive rather than adding a new throughput regime.

## Engineering Idea Backlog

### A. Parallelize the setup bottlenecks

Idea:

- parallelize cleartext/setup outer loops over stateful `q` values and top
  stateless leaf indices;
- rewrite tree reductions level-by-level so nodes at the same height can be
  hashed in parallel;
- batch more leaves per libOTe round if OT overhead still dominates.

Why it is interesting:

- the current unreduced `full` setup is still dominated by
  `top_stateless_wots_ms`;
- the old parallelization notes are still directionally right even though the
  surrounding historical plan docs are no longer useful.

### B. Add a real stateless benchmark harness

Idea:

- add one non-ad-hoc runner for reduced and unreduced `full`:
  - setup
  - `sign-stateless`
  - verify
  - cold/warm splits
  - key metrics and wall-clock timing.

Why it is interesting:

- the current benchmark helpers are stronger on the stateful path than on the
  stateless path;
- once the lower-XMSS bug is fixed, this becomes the right place to freeze the
  PoC timing story.

### C. Decide whether to collapse the two simulator CLIs

Idea:

- decide whether the default simulator CLI should learn backend selection or
  whether the separate libOTe CLI should stay as the long-term shape.

Why it is interesting:

- the codebase still carries both a default cleartext simulator and a separate
  libOTe simulator path;
- that split was useful during bring-up, but it may or may not remain the
  right developer UX once the protocol work settles.
