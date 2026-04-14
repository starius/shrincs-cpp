# SHRINCS-B Bring-Up Plan

## Goal

Wire a `SHRINCS_L` / `SHRINCS_B` switch through the MPC build, test, and run
tooling so the repo can validate both parameter sets without ad hoc edits.

The immediate target is not a new protocol design. It is a parameter-switching
and validation branch that:

- keeps the current `SHRINCS_L` flow working;
- makes `SHRINCS_B` selectable in the same MPC tooling;
- reruns the same validation story for `SHRINCS_B`;
- records the resulting timings and blockers separately for stateful and
  stateless modes.

## Scope

In scope:

- build-time selection of `SHRINCS_L` vs `SHRINCS_B` across MPC tools and tests;
- removal of `SHRINCS_L`-specific constants from scripts and tests;
- stateful-first `SHRINCS_B` bring-up and measurement;
- stateless `SHRINCS_B` bring-up and measurement after stateful is green;
- docs and run notes needed to operate both parameter sets cleanly.

Out of scope:

- changing the current MPC protocol boundary;
- redesigning `SHRINCS_B` to make it faster;
- making `SHRINCS_B` practical before it is first made correct and runnable.

## Design Direction

Use one explicit parameter-set selector across MPC tooling rather than separate
`L`-only and `B`-only wrappers.

Preferred shape:

- one build selector for MPC binaries and tests;
- one run selector for wrappers and bench scripts;
- parameter-dependent defaults derived from compiled constants or inspected
  metadata, not hardcoded `SHRINCS_L` numbers like `207` or `4096`.

Possible selector shapes:

- environment variable such as `SHRINCS_PARAMSET=L|B`;
- CMake cache option such as `-DSHRINCS_PARAMSET=L|B`;
- wrapper-level argument that maps to the compile definition.

The exact selector mechanism is less important than consistency. Every MPC tool
and wrapper should use the same switch.

## Phase 0: Parameterize MPC Tooling

Objective:

- make every MPC build and wrapper honor the selected parameter set.

Work items:

1. Replace hardcoded `SHRINCS_L` compile definitions in:
   - `tools/mpc_simulator_libote/CMakeLists.txt`
   - `tools/mpc_prf_msg_gmw/CMakeLists.txt`
   - `tools/mpc_stateful_leaf_gmw/CMakeLists.txt`
   - `tools/run-tests.sh`

2. Thread the same selector through the helper wrappers:
   - `tools/mpc-simulator-libote.sh`
   - `tools/mpc-simulator-libote-smoke.sh`
   - `tools/mpc-simulator-libote-faults.sh`
   - `tools/mpc-libote-bench.sh`
   - `tools/prf-gmw-smoke.sh`
   - `tools/stateful-leaf-gmw-smoke.sh`

3. Remove `SHRINCS_L`-specific script defaults:
   - `stateful_q_range=207`
   - `top_xmss_leaf_range=4096`
   - any other fixed `L` assumptions in emitted output or runner logic.

4. Make defaults come from parameter-aware sources:
   - compiled constants in a tiny helper binary, or
   - CLI `inspect` output / code-level constants surfaced explicitly.

5. Replace `SHRINCS_L`-specific test constants with parameterized values:
   - stateful last-valid and first-invalid `q` cases should use `HSF` and
     `HSF + 1`;
   - any other `L`-only assumptions should move to constant-derived values.

Exit criteria:

- switching the selected parameter set rebuilds the MPC tools and tests without
  manual source edits;
- the same wrapper names work for both `L` and `B`.

## Phase 1: Revalidate `SHRINCS_L` Under the New Switch

Objective:

- prove the new parameter switch did not break the already-working `L` path.

Work items:

1. Build and run the current focused tests under `SHRINCS_L`.
2. Run the current stateful smokes under `SHRINCS_L`.
3. Run the reduced and unreduced `full` `SHRINCS_L` validations that matter
   for regression confidence.
4. Confirm the recorded `L` numbers are still in the same performance band.

Exit criteria:

- `SHRINCS_L` behavior remains unchanged apart from the new selector plumbing.

## Phase 2: Bring Up `SHRINCS_B` Stateful Mode First

Objective:

- make the faster `stateful_only` path work first for `SHRINCS_B`.

Work items:

1. Build the MPC tests and tools as `SHRINCS_B`.
2. Run low-cost substrate checks:
   - OT smoke
   - `prf_msg` smoke
   - stateful leaf smoke

3. Run stateful-focused tests:
   - layout and setup tests
   - stateful simulator sign/verify tests
   - persistence tests that should be parameter-generic

4. Run `stateful_only` CLI flow:
   - setup
   - inspect
   - sign
   - verify
   - wrong-share / fault runner if still parameter-generic

5. Run the stateful benchmark flow for `SHRINCS_B` and capture:
   - setup time
   - first sign time
   - key reported setup sub-metrics

Expected outcome:

- this phase may be slow, but it should be materially cheaper than full
  `SHRINCS_B` stateless setup/signing.

Exit criteria:

- `SHRINCS_B` `stateful_only` setup/sign/verify passes end to end;
- the repo has a trustworthy stateful baseline for `B`.

## Phase 3: Bring Up Reduced `SHRINCS_B` Full Mode

Objective:

- validate that `SHRINCS_B` stateless-capable `full` mode is wired correctly
  before paying for the full run.

Work items:

1. Run reduced `full` setup with:
   - bounded `SHRINCS_LIBOTE_STATEFUL_Q_RANGE`
   - bounded `SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE`

2. Run reduced `full`:
   - inspect
   - `sign-stateless`
   - `verify`

3. Reuse the corrected stateless-root invariants:
   - lower-subtree-root stability tests
   - focused full-mode simulator correctness slice

4. Check whether any `SHRINCS_B`-specific failures appear in:
   - WOTS digit preparation
   - stateful chain-cache indexing
   - stateless subtree rebuild cost or memory use
   - signature-size assumptions in tests or wrappers.

Exit criteria:

- reduced `SHRINCS_B` `full` mode passes sign/verify with the corrected honest
  lower-subtree path.

## Phase 4: Run Unreduced `SHRINCS_B` Full Mode

Objective:

- complete the same milestone for `B` that now exists for `L`.

Work items:

1. Run unreduced `full` setup for `SHRINCS_B`.
2. Inspect the resulting setup state.
3. Run unreduced stateful sign/verify from that `full` setup.
4. Run corrected unreduced `sign-stateless`.
5. Verify the resulting stateless signature.
6. Record the key timing breakdowns:
   - `stateful_wots_ms`
   - `top_stateless_wots_ms`
   - `setup_total_ms`
   - `stateless_sign_total_ms`
   - `xmss_ht_ms`
   - `xmss_layer0_subtree_build_ms`
   - selected-leaf kernel times

Expected risk:

- `SHRINCS_B` may be far slower than `L`;
- it may also expose memory pressure that never appeared under `L`.

Exit criteria:

- unreduced `SHRINCS_B` `full` setup/sign/verify passes;
- we have real `B` timings rather than extrapolation.

## Phase 5: Record Results and Remaining Gaps

Objective:

- leave the repo with a clear dual-parameter MPC story.

Work items:

1. Update `TODO.md` with:
   - `SHRINCS_B` stateful status
   - `SHRINCS_B` stateless status
   - measured timings
   - any newly discovered blockers

2. Update `MPC-RUNNING.md` so the supported workflow explains:
   - how to select `L` vs `B`
   - any parameter-set-specific runtime expectations

3. If `B` fails in full mode, record the exact failure class:
   - correctness failure
   - build/tooling failure
   - time-only issue
   - memory-only issue

4. Decide whether the next branch after `B` bring-up is:
   - `B` performance work,
   - cross-parameter developer UX cleanup,
   - or CI.

## Ordered Execution Plan

Run the branch in this order:

1. Parameterize builds, wrappers, tests, and bench scripts.
2. Revalidate `SHRINCS_L`.
3. Bring up `SHRINCS_B` `stateful_only`.
4. Bring up reduced `SHRINCS_B` `full`.
5. Run unreduced `SHRINCS_B` `full`.
6. Record timings, blockers, and the resulting claim.

Do not start with unreduced `SHRINCS_B` stateless runs. The stateful path is
the cheaper correctness gate and should be green first.

## Success Criteria

This plan is complete when:

- MPC tooling can be switched cleanly between `SHRINCS_L` and `SHRINCS_B`;
- `SHRINCS_L` still passes under the new switch;
- `SHRINCS_B` stateful setup/sign/verify works end to end;
- `SHRINCS_B` reduced and unreduced `full` mode runs have been attempted in the
  same style as `L`;
- the repo records either:
  - a successful `SHRINCS_B` milestone with timings, or
  - a precise reason why `SHRINCS_B` fails before that milestone.
