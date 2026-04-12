# AGENTS

## Working Context

- This repository now runs directly on the current server in
  `/root/shrincs-cpp`.
- Do not use SSH/rsync mirror workflows or reintroduce `tools/remote-*` helpers.
- Use the local/server checkout as the source of truth.

## Current Project State

- The branch has a full end-to-end real-MPC setup/sign/verify path for
  the current stateful SHRINCS PoC.
- The current handoff summary is in
  [AI-HANDOFF.md](/root/shrincs-cpp/AI-HANDOFF.md).
- The deeper branch history and design notes are in
  [stateful-mpc-plan.md](/root/shrincs-cpp/stateful-mpc-plan.md) and
  [TODO.md](/root/shrincs-cpp/TODO.md).
- Recorded 2026-04-11 result in this checkout:
  - full real setup: about `5209 s` with `SHRINCS_LIBOTE_SETUP_THREADS=16`
  - first sign: about `1227 ms`
  - verify: `valid=true`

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

- Keep scripts, docs, and instructions local-first.
- Update handoff/docs when the operating model changes.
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
