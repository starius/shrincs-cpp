#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${ROOT_DIR}/.deps/emp-ag2pc"
BUILD_DIR="${ROOT_DIR}/.build/emp_ag2pc_prf_msg_spike"

require_nix_develop() {
  if [[ -n "${IN_NIX_SHELL:-}" ]]; then
    return 0
  fi

  echo "Run this command under 'nix develop' or 'nix develop -c ...'." >&2
  exit 1
}

require_x86_64() {
  case "$(uname -m)" in
    x86_64|amd64)
      ;;
    *)
      echo "emp-ag2pc-prf-msg-spike.sh currently supports x86_64 only." >&2
      exit 1
      ;;
  esac
}

require_nix_develop
require_x86_64

if [[ ! -f "${PREFIX}/lib/cmake/emp-ag2pc/emp-ag2pc-config.cmake" ]]; then
  "${ROOT_DIR}/tools/bootstrap-emp-ag2pc.sh"
fi

rm -rf "${BUILD_DIR}"
cmake -S "${ROOT_DIR}/tools/emp_ag2pc_prf_msg_spike" -B "${BUILD_DIR}" \
  -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="${PREFIX}"
cmake --build "${BUILD_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

(
  cd "${ROOT_DIR}/tools/prf_msg_low_round_spike"
  go run . --emit-emp-bristol "${TMP_DIR}/prf_msg.bristol"
)

exec "${BUILD_DIR}/emp_ag2pc_prf_msg_spike" \
  --circuit "${TMP_DIR}/prf_msg.bristol" \
  "$@"
