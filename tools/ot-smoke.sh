#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

ensure_libote
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_ot_smoke" \
  "${ROOT_DIR}/.build/mpc_ot_smoke" \
  "$(shrincs_libote_prefix)"

exec "${ROOT_DIR}/.build/mpc_ot_smoke/mpc_ot_smoke"
