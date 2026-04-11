#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
REMOTE_TOOL_CMD="./.build/mpc_stateful_leaf_gmw/mpc_stateful_leaf_gmw"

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
  rm -rf .build/mpc_stateful_leaf_gmw
  cmake -S tools/mpc_stateful_leaf_gmw -B .build/mpc_stateful_leaf_gmw -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_stateful_leaf_gmw
  ${REMOTE_TOOL_CMD}
"
