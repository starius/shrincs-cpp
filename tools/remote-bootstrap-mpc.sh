#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"

if [[ ! -d "${ROOT_DIR}/.sources/libOTe/.git" || ! -d "${ROOT_DIR}/.sources/liboqs/.git" ]]; then
  echo "Missing local sources. Run tools/fetch-mpc-sources.sh first." >&2
  exit 1
fi

rsync -az --delete \
  "${ROOT_DIR}/.sources/" \
  "${REMOTE}:${REMOTE_DIR}/.sources/"

ssh "${REMOTE}" "
  set -euo pipefail
  cd '${REMOTE_DIR}'
  rm -rf .build/liboqs
  mkdir -p .build/liboqs .deps
  cmake -S .sources/liboqs -B .build/liboqs -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_MINIMAL_BUILD='KEM_ml_kem_768' \
    -DOQS_DIST_BUILD=OFF \
    -DOQS_OPT_TARGET=auto \
    -DCMAKE_INSTALL_PREFIX='${REMOTE_DIR}/.deps'
  cmake --build .build/liboqs
  cmake --install .build/liboqs
"
