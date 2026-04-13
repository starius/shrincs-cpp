#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCES_DIR="${ROOT_DIR}/.sources"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

require_nix_develop

LIBOTE_REPO="https://github.com/osu-crypto/libOTe.git"
LIBOTE_COMMIT="d0e499206d1d4d16c6b4ca6c0e712490e0632f80"

LIBOQS_REPO="https://github.com/open-quantum-safe/liboqs.git"
LIBOQS_COMMIT="b0853b2439d3cf00b7981cf99f009dad872cbe60"

clone_or_update() {
  local repo="$1"
  local commit="$2"
  local dir="$3"
  local recursive="${4:-false}"

  if [[ -d "${dir}/.git" ]] && ! git -C "${dir}" rev-parse HEAD >/dev/null 2>&1; then
    rm -rf "${dir}"
  fi

  if [[ ! -d "${dir}/.git" ]]; then
    git init "${dir}" >/dev/null
    git -C "${dir}" remote add origin "${repo}"
  fi

  git -C "${dir}" fetch --depth 1 origin "${commit}"
  git -C "${dir}" checkout --detach FETCH_HEAD

  if [[ "${recursive}" == "true" ]]; then
    git -C "${dir}" submodule sync --recursive
    git -C "${dir}" submodule update --init --recursive
  fi
}

mkdir -p "${SOURCES_DIR}"

clone_or_update "${LIBOTE_REPO}" "${LIBOTE_COMMIT}" "${SOURCES_DIR}/libOTe" true
clone_or_update "${LIBOQS_REPO}" "${LIBOQS_COMMIT}" "${SOURCES_DIR}/liboqs" false

printf 'libOTe=%s\n' "${LIBOTE_COMMIT}"
printf 'liboqs=%s\n' "${LIBOQS_COMMIT}"
