#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

ensure_libote_silent
BUILD_DIR="$(shrincs_paramset_cmake_build_dir "${ROOT_DIR}/.build/mpc_stateful_leaf_gmw")"
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_stateful_leaf_gmw" \
  "${ROOT_DIR}/.build/mpc_stateful_leaf_gmw" \
  "$(shrincs_libote_silent_prefix)"

exec "${BUILD_DIR}/mpc_stateful_leaf_gmw" "$@"
