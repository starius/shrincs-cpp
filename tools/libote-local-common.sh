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

prefix_has_archive() {
  local prefix="$1"
  local archive_name="$2"

  [[ -f "${prefix}/lib/${archive_name}" || -f "${prefix}/lib64/${archive_name}" ]]
}

prefix_has_cmake_config() {
  local prefix="$1"
  local package_name="$2"

  [[ -f "${prefix}/lib/cmake/${package_name}/${package_name}Config.cmake" ||
     -f "${prefix}/lib64/cmake/${package_name}/${package_name}Config.cmake" ]]
}

ensure_libote_silent() {
  require_nix_develop

  if ! prefix_has_archive "${ROOT_DIR}/.deps/libote-silent" "liblibOTe.a" ||
     ! prefix_has_cmake_config "${ROOT_DIR}/.deps/libote-silent" "libOTe"; then
    "${ROOT_DIR}/tools/bootstrap-libote-silent.sh"
  fi
}

ensure_libote() {
  require_nix_develop

  if ! prefix_has_archive "${ROOT_DIR}/.deps/libote" "liblibOTe.a"; then
    "${ROOT_DIR}/tools/bootstrap-mpc.sh"
  fi
}

rebuild_release_tool() {
  local source_dir="$1"
  local build_dir="$2"
  local prefix_path="$3"

  require_nix_develop

  rm -rf "${build_dir}"
  cmake -S "${source_dir}" -B "${build_dir}" -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="${prefix_path}"
  cmake --build "${build_dir}"
}
