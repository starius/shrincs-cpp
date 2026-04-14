# AGENTS

## Working Context

- Use [intro-and-plan.md](./intro-and-plan.md) for the long-form scheme and MPC
  background.
- Use [TODO.md](./TODO.md) as the active execution log, bug list, and backlog.
- Use [MPC-RUNNING.md](./MPC-RUNNING.md) for the supported flake-based build
  and run workflow.

## Current Project State

- `SHRINCS_PARAMSET=L|B` now selects the MPC parameter set across builds,
  wrappers, and tests.
- `stateful_only` remains the stable fast baseline.
- `full` setup has real MPC coverage for the current setup kernels.
- `full` stateless signing now rebuilds the lower XMSS subtree honestly at sign
  time, so the earlier fast seconds-scale sign numbers are obsolete.
- the corrected `full` stateless signer is a slow but security-valid fallback:
  `SHRINCS_L` is still the completed full-mode milestone, while the current
  `SHRINCS_B` full fallback is hours-scale on a 16-core host; use
  [TODO.md](./TODO.md) for the current setup/sign timings and the remaining
  optimization-vs-CI decision.

## Local Tooling

- Test suite: `./tools/run-tests.sh`
- libOTe silent bootstrap: `./tools/bootstrap-libote-silent.sh`
- libOTe + liboqs bootstrap: `./tools/bootstrap-mpc.sh`
- OT smoke: `./tools/ot-smoke.sh`
- PRF smoke: `./tools/prf-gmw-smoke.sh`
- Stateful leaf smoke: `./tools/stateful-leaf-gmw-smoke.sh`
- libOTe simulator CLI wrapper: `./tools/mpc-simulator-libote.sh`
- libOTe simulator smoke: `./tools/mpc-simulator-libote-smoke.sh`
- libOTe simulator faults: `./tools/mpc-simulator-libote-faults.sh`
- libOTe benchmark runner: `./tools/mpc-libote-bench.sh`

## Operating Rules

- Keep scripts and docs environment-agnostic. Do not record host-specific or
  path-specific operational notes in repo files or commit messages.
- Do not run builds, tests, smokes, benchmarks, or long setup jobs
  unless explicitly requested.

## Commit Policy

- Make commits automatically when implementing requested repo changes
  unless the user says not to.
- Use non-interactive git commands only.
- Include useful details in the git commit body so the reasoning and
  scope are preserved.
- Wrap commit-message lines to 80 columns.
- Keep the commit subject and every body line at 80 columns or less.
- Never store escaped newline sequences like `\n` in commit messages;
  use real line breaks.
- Keep the standard commit-message shape: subject line, blank line, then body.
- After creating or rewording a commit, immediately inspect the stored
  message body and confirm the wrapping and line breaks are correct.
