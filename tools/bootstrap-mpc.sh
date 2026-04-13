#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARALLEL="${MPC_BUILD_PARALLEL:-2}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

require_nix_develop

if [[ ! -d "${ROOT_DIR}/.sources/libOTe/.git" || ! -d "${ROOT_DIR}/.sources/liboqs/.git" ]]; then
  echo "Missing local sources. Run tools/fetch-mpc-sources.sh first." >&2
  exit 1
fi

cd "${ROOT_DIR}"
rm -rf .build/liboqs
mkdir -p .build/liboqs .deps

cmake -S .sources/liboqs -B .build/liboqs -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=OFF \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_MINIMAL_BUILD='KEM_ml_kem_768' \
  -DOQS_DIST_BUILD=OFF \
  -DOQS_OPT_TARGET=auto \
  -DCMAKE_INSTALL_PREFIX="${ROOT_DIR}/.deps"
cmake --build .build/liboqs
cmake --install .build/liboqs

cd "${ROOT_DIR}/.sources/libOTe"
rm -rf "${ROOT_DIR}/.deps/libote" out/build/linux out/install/linux

python3 build.py --par="${PARALLEL}" --install="${ROOT_DIR}/.deps/libote" \
  -DENABLE_PIC=OFF \
  -DENABLE_BOOST=OFF \
  -DENABLE_OPENSSL=OFF \
  -DENABLE_MR_KYBER=ON \
  -DENABLE_KOS=ON \
  -DENABLE_IKNP=OFF \
  -DENABLE_DELTA_KOS=OFF \
  -DENABLE_SILENTOT=OFF \
  -DENABLE_SOFTSPOKEN_OT=OFF \
  -DENABLE_OOS=OFF \
  -DENABLE_KKRT=OFF \
  -DENABLE_SILENT_VOLE=OFF \
  -DENABLE_FOLEAGE=OFF \
  -DENABLE_REGULAR_DPF=OFF \
  -DENABLE_TERNARY_DPF=OFF \
  -DENABLE_SPARSE_DPF=OFF \
  -DFETCH_SODIUM=OFF \
  -DFETCH_RELIC=OFF \
  -DFETCH_BOOST=OFF

if [[ -d "${ROOT_DIR}/.deps/libote/lib64/cmake" ]]; then
  mkdir -p "${ROOT_DIR}/.deps/libote/lib/cmake"
  ln -sfn ../../lib64/cmake/coproto "${ROOT_DIR}/.deps/libote/lib/cmake/coproto"
  ln -sfn ../../lib64/cmake/cryptoTools "${ROOT_DIR}/.deps/libote/lib/cmake/cryptoTools"
  ln -sfn ../../lib64/cmake/libOTe "${ROOT_DIR}/.deps/libote/lib/cmake/libOTe"
  ln -sfn ../../lib64/cmake/macoro "${ROOT_DIR}/.deps/libote/lib/cmake/macoro"
fi
