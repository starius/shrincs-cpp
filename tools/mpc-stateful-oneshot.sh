#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

python3 "${ROOT_DIR}/tools/patch_betacircuit_write_bristol.py"
ensure_libote_silent
prefix_path="$(shrincs_libote_silent_prefix)"
if [[ "$(uname -m)" =~ ^(x86_64|amd64)$ ]]; then
  EMP_PREFIX="${ROOT_DIR}/.deps/emp-ag2pc"
  if [[ ! -f "${EMP_PREFIX}/cmake/emp-ag2pc-config.cmake" ]]; then
    "${ROOT_DIR}/tools/bootstrap-emp-ag2pc.sh"
  fi
  prefix_path="${prefix_path};${EMP_PREFIX}"
fi
BUILD_DIR="$(shrincs_paramset_cmake_build_dir "${ROOT_DIR}/.build/mpc_stateful_oneshot")"
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_stateful_oneshot" \
  "${ROOT_DIR}/.build/mpc_stateful_oneshot" \
  "${prefix_path}"

exec "${BUILD_DIR}/mpc_stateful_oneshot" "$@"
