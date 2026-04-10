#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"

"${ROOT_DIR}/tools/remote-sync.sh"

if ! ssh "${REMOTE}" "[ -f '${REMOTE_DIR}/.deps/libote/lib/liblibOTe.a' ]"; then
  "${ROOT_DIR}/tools/remote-bootstrap-mpc.sh"
fi

ssh "${REMOTE}" "
  set -euo pipefail
  cd '${REMOTE_DIR}'
  rm -rf .build/mpc_ot_smoke
  cmake -S tools/mpc_ot_smoke -B .build/mpc_ot_smoke -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote'
  cmake --build .build/mpc_ot_smoke
  ./.build/mpc_ot_smoke/mpc_ot_smoke
"
