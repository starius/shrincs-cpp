#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

ensure_libote_silent
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_prf_msg_gmw" \
  "${ROOT_DIR}/.build/mpc_prf_msg_gmw" \
  "${ROOT_DIR}/.deps/libote-silent"

exec "${ROOT_DIR}/.build/mpc_prf_msg_gmw/mpc_prf_msg_gmw" "$@"
