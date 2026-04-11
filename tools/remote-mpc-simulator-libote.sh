#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
REMOTE_TOOL_CMD="./.build/mpc_simulator_libote/mpc_simulator_libote"
REMOTE_RANGE_EXPORT=""
REMOTE_TOP_RANGE_EXPORT=""
REMOTE_THREADS_EXPORT=""

if [[ -n "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE:-}" ]]; then
  printf -v REMOTE_RANGE_EXPORT "export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=%q" "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE}"
fi
if [[ -n "${SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE:-}" ]]; then
  printf -v REMOTE_TOP_RANGE_EXPORT "export SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=%q" "${SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE}"
fi
if [[ -n "${SHRINCS_LIBOTE_SETUP_THREADS:-}" ]]; then
  printf -v REMOTE_THREADS_EXPORT "export SHRINCS_LIBOTE_SETUP_THREADS=%q" "${SHRINCS_LIBOTE_SETUP_THREADS}"
fi

for arg in "$@"; do
  printf -v ESCAPED_ARG '%q' "${arg}"
  REMOTE_TOOL_CMD+=" ${ESCAPED_ARG}"
done

"${ROOT_DIR}/tools/remote-sync.sh"

if ! ssh "${REMOTE}" "[ -f '${REMOTE_DIR}/.deps/libote-silent/lib/liblibOTe.a' ]"; then
  "${ROOT_DIR}/tools/remote-bootstrap-libote-silent.sh"
fi

ssh "${REMOTE}" "
  set -euo pipefail
  cd '${REMOTE_DIR}'
  ${REMOTE_RANGE_EXPORT}
  ${REMOTE_TOP_RANGE_EXPORT}
  ${REMOTE_THREADS_EXPORT}
  rm -rf .build/mpc_simulator_libote
  cmake -S tools/mpc_simulator_libote -B .build/mpc_simulator_libote -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_simulator_libote
  ${REMOTE_TOOL_CMD}
"
