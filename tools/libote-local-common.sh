#!/usr/bin/env bash
set -euo pipefail

TOOLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${TOOLS_DIR}/.." && pwd)"

ensure_libote_silent() {
  if [[ ! -f "${ROOT_DIR}/.deps/libote-silent/lib/liblibOTe.a" ]]; then
    "${ROOT_DIR}/tools/bootstrap-libote-silent.sh"
  fi
}

ensure_libote() {
  if [[ ! -f "${ROOT_DIR}/.deps/libote/lib/liblibOTe.a" ]]; then
    "${ROOT_DIR}/tools/bootstrap-mpc.sh"
  fi
}

rebuild_release_tool() {
  local source_dir="$1"
  local build_dir="$2"
  local prefix_path="$3"

  rm -rf "${build_dir}"
  cmake -S "${source_dir}" -B "${build_dir}" -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="${prefix_path}"
  cmake --build "${build_dir}"
}
