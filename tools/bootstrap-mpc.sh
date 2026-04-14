#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARALLEL="${MPC_BUILD_PARALLEL:-2}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

require_nix_develop

PROFILE="$(shrincs_libote_base_ot_profile)"
PREFIX_DIR="$(shrincs_libote_prefix)"

case "${PROFILE}" in
  mr_kyber)
    BASE_OT_FLAGS=(
      -DENABLE_MR=OFF
      -DENABLE_MR_KYBER=ON
      -DENABLE_SODIUM=OFF
      -DFETCH_SODIUM=OFF
      -DENABLE_RELIC=OFF
      -DFETCH_RELIC=OFF
    )
    ;;
  mr)
    BASE_OT_FLAGS=(
      -DENABLE_MR=ON
      -DENABLE_MR_KYBER=OFF
      -DENABLE_SODIUM=ON
      -DFETCH_SODIUM=ON
      -DENABLE_RELIC=OFF
      -DFETCH_RELIC=OFF
      -DENABLE_SSE=OFF
      -DENABLE_AVX=OFF
      -DENABLE_AVX2=OFF
      -DENABLE_AVX512=OFF
      -DENABLE_BMI2=OFF
      -DENABLE_PORTABLE_AES=ON
      -DENABLE_ARM_AES=OFF
    )
    ;;
esac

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
rm -rf "${PREFIX_DIR}" out/build/linux out/install/linux

python3 build.py --par="${PARALLEL}" --install="${PREFIX_DIR}" \
  -DENABLE_PIC=OFF \
  -DENABLE_BOOST=ON \
  -DENABLE_OPENSSL=ON \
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
  -DFETCH_BOOST=ON \
  "${BASE_OT_FLAGS[@]}"

if [[ -d "${PREFIX_DIR}/lib64/cmake" ]]; then
  mkdir -p "${PREFIX_DIR}/lib/cmake"
  ln -sfn ../../lib64/cmake/coproto "${PREFIX_DIR}/lib/cmake/coproto"
  ln -sfn ../../lib64/cmake/cryptoTools "${PREFIX_DIR}/lib/cmake/cryptoTools"
  ln -sfn ../../lib64/cmake/libOTe "${PREFIX_DIR}/lib/cmake/libOTe"
  ln -sfn ../../lib64/cmake/macoro "${PREFIX_DIR}/lib/cmake/macoro"
fi

printf '%s\n' "${PROFILE}" > "${PREFIX_DIR}/.shrincs-base-ot-profile"
