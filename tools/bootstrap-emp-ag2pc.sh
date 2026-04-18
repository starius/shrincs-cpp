#!/usr/bin/env bash
set -euo pipefail

TOOLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${TOOLS_DIR}/.." && pwd)"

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
      echo "bootstrap-emp-ag2pc.sh currently supports x86_64 hosts only." >&2
      exit 1
      ;;
  esac
}

ensure_checkout() {
  local path="$1"
  local url="$2"
  local commit="$3"

  if [[ ! -d "${path}/.git" ]]; then
    rm -rf "${path}"
    git clone "${url}" "${path}"
  fi

  git -C "${path}" fetch --tags origin
  git -C "${path}" checkout --detach "${commit}"
}

require_nix_develop
require_x86_64

EMP_TOOL_COMMIT="11093a7d2160e7e7a4dcae3ffd9e6935bf2b8c1c"
EMP_OT_COMMIT="52b32c8371c09c1567e3d650c0f0adfbb229a270"
EMP_AG2PC_COMMIT="356cfd824772af9334ac9a994d1eec17ab5f565a"

SRC_ROOT="${ROOT_DIR}/.sources"
DEPS_ROOT="${ROOT_DIR}/.deps/emp-ag2pc"
BUILD_ROOT="${ROOT_DIR}/.build/emp-ag2pc-bootstrap"

EMP_TOOL_SRC="${SRC_ROOT}/emp-tool"
EMP_OT_SRC="${SRC_ROOT}/emp-ot"
EMP_AG2PC_SRC="${SRC_ROOT}/emp-ag2pc"

PREFIX="${DEPS_ROOT}"
COMMON_FLAGS="-mssse3 -msse4.1 -maes -mpclmul"

mkdir -p "${SRC_ROOT}" "${BUILD_ROOT}"

ensure_checkout "${EMP_TOOL_SRC}" "https://github.com/emp-toolkit/emp-tool.git" \
  "${EMP_TOOL_COMMIT}"
ensure_checkout "${EMP_OT_SRC}" "https://github.com/emp-toolkit/emp-ot.git" \
  "${EMP_OT_COMMIT}"
ensure_checkout \
  "${EMP_AG2PC_SRC}" \
  "https://github.com/emp-toolkit/emp-ag2pc.git" \
  "${EMP_AG2PC_COMMIT}"

rm -rf "${PREFIX}"
mkdir -p "${PREFIX}"

cmake -S "${EMP_TOOL_SRC}" -B "${BUILD_ROOT}/emp-tool" -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS="${COMMON_FLAGS}" \
  -DCMAKE_INSTALL_PREFIX="${PREFIX}"
cmake --build "${BUILD_ROOT}/emp-tool" --target emp-tool
cmake --install "${BUILD_ROOT}/emp-tool"

cmake -S "${EMP_OT_SRC}" -B "${BUILD_ROOT}/emp-ot" -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS="${COMMON_FLAGS}" \
  -DCMAKE_INSTALL_PREFIX="${PREFIX}" \
  -DCMAKE_PREFIX_PATH="${PREFIX}"
cmake --install "${BUILD_ROOT}/emp-ot"

cmake -S "${EMP_AG2PC_SRC}" -B "${BUILD_ROOT}/emp-ag2pc" -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS="${COMMON_FLAGS}" \
  -DCMAKE_INSTALL_PREFIX="${PREFIX}" \
  -DCMAKE_PREFIX_PATH="${PREFIX}"
cmake --install "${BUILD_ROOT}/emp-ag2pc"

echo "EMP-ag2pc prefix ready at ${PREFIX}"
