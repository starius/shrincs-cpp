#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
STATE_DIR="${1:-/tmp/mpc-sim-libote-smoke}"
SID="${2:-sid-smoke}"
MESSAGE_HEX="${3:-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}"
REMOTE_RANGE_EXPORT=""

if [[ -n "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE:-}" ]]; then
  printf -v REMOTE_RANGE_EXPORT "export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=%q" "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE}"
fi

"${ROOT_DIR}/tools/remote-sync.sh"

if ! ssh "${REMOTE}" "[ -f '${REMOTE_DIR}/.deps/libote-silent/lib/liblibOTe.a' ]"; then
  "${ROOT_DIR}/tools/remote-bootstrap-libote-silent.sh"
fi

ssh "${REMOTE}" "
  set -euo pipefail
  cd '${REMOTE_DIR}'
  ${REMOTE_RANGE_EXPORT}
  rm -rf .build/mpc_simulator_libote
  cmake -S tools/mpc_simulator_libote -B .build/mpc_simulator_libote -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_simulator_libote

  BIN='./.build/mpc_simulator_libote/mpc_simulator_libote'
  SETUP_OUT=\$("\${BIN}" setup '${STATE_DIR}')
  printf '%s\n' "\${SETUP_OUT}"

  INSPECT_OUT=\$("\${BIN}" inspect '${STATE_DIR}')
  printf '%s\n' "\${INSPECT_OUT}"

  SIGN_OUT=\$("\${BIN}" sign '${STATE_DIR}' '${SID}' '${MESSAGE_HEX}')
  printf '%s\n' "\${SIGN_OUT}"
  SIG_HEX=\$(printf '%s\n' \"\${SIGN_OUT}\" | awk -F= '/^signature=/{print \$2}')
  if [[ -z \"\${SIG_HEX}\" ]]; then
    echo 'failed to extract signature from sign output' >&2
    exit 1
  fi

  VERIFY_OUT=\$("\${BIN}" verify '${STATE_DIR}' '${MESSAGE_HEX}' \"\${SIG_HEX}\")
  printf '%s\n' "\${VERIFY_OUT}"
"
