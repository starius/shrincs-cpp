#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${1:-/tmp/mpc-sim-libote-smoke}"
SID="${2:-sid-smoke}"
MESSAGE_HEX="${3:-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

ensure_libote_silent
BUILD_DIR="$(shrincs_paramset_cmake_build_dir "${ROOT_DIR}/.build/mpc_simulator_libote")"
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_simulator_libote" \
  "${ROOT_DIR}/.build/mpc_simulator_libote" \
  "$(shrincs_libote_silent_prefix)"

BIN="${BUILD_DIR}/mpc_simulator_libote"

SETUP_OUT="$("${BIN}" setup "${STATE_DIR}")"
printf '%s\n' "${SETUP_OUT}"

INSPECT_OUT="$("${BIN}" inspect "${STATE_DIR}")"
printf '%s\n' "${INSPECT_OUT}"

SIGN_OUT="$("${BIN}" sign "${STATE_DIR}" "${SID}" "${MESSAGE_HEX}")"
printf '%s\n' "${SIGN_OUT}"
SIG_HEX="$(printf '%s\n' "${SIGN_OUT}" | awk -F= '/^signature=/{print $2}')"
if [[ -z "${SIG_HEX}" ]]; then
  echo "failed to extract signature from sign output" >&2
  exit 1
fi

VERIFY_OUT="$("${BIN}" verify "${STATE_DIR}" "${MESSAGE_HEX}" "${SIG_HEX}")"
printf '%s\n' "${VERIFY_OUT}"
