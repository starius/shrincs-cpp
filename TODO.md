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

## Next Implementation Steps

1. Add public-leaf tree builders so UXMSS and the top stateless root can be
   derived from already opened WOTS endpoints.
2. Add a durable `q` reservation/burn state store with transcript binding.
3. Add a local two-party simulator skeleton and transcript format.
4. Add cleartext cache-generation utilities for stateful WOTS chain values.
5. Start the minimal MPC backend around:
   - dealerless seed generation,
   - online `secure_prf_msg`,
   - offline chain-batch generation.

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
