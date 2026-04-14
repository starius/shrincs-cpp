#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARALLEL="${MPC_BUILD_PARALLEL:-2}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

require_nix_develop

PROFILE="$(shrincs_libote_base_ot_profile)"
PREFIX_DIR="$(shrincs_libote_silent_prefix)"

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

if [[ ! -d "${ROOT_DIR}/.sources/libOTe/.git" ]]; then
  echo "Missing local libOTe source. Run tools/fetch-mpc-sources.sh first." >&2
  exit 1
fi

cd "${ROOT_DIR}/.sources/libOTe"

if [[ ! -d out/coproto/.git ]]; then
  coproto_meta="$(python3 - <<'PY'
from pathlib import Path
import re

text = Path('cryptoTools/thirdparty/getCoproto.cmake').read_text()
repo = re.search(r'^\s*set\(GIT_REPOSITORY\s+"([^"]+)"\)', text, re.MULTILINE)
tag = re.search(r'^\s*set\(GIT_TAG\s+"([^"]+)"\s*\)', text, re.MULTILINE)
if repo is None or tag is None:
    raise SystemExit('failed to parse coproto repo/tag')

print(repo.group(1))
print(tag.group(1))
PY
)"
  coproto_repo="$(printf '%s\n' "${coproto_meta}" | sed -n '1p')"
  coproto_tag="$(printf '%s\n' "${coproto_meta}" | sed -n '2p')"
  git clone "${coproto_repo}" out/coproto
  if ! git -C out/coproto show-ref --tags "${coproto_tag}" --quiet; then
    git -C out/coproto fetch >/dev/null
  fi
  git -C out/coproto checkout "${coproto_tag}" >/dev/null
fi

python3 - <<'PY'
from pathlib import Path


def replace_once(path_str, needle, replacement, marker):
    path = Path(path_str)
    with path.open('r', newline='') as handle:
        text = handle.read()

    if marker in text:
        return
    if needle not in text:
        raise SystemExit(f'failed to find expected block in {path_str}')

    with path.open('w', newline='') as handle:
        handle.write(text.replace(needle, replacement, 1))


def patch_coproto_cmakelists(path_str):
    path = Path(path_str)
    if not path.exists():
        return

    with path.open('r', newline='') as handle:
        text = handle.read()

    if 'COPROTO_BUILD_FRONTEND' in text:
        return

    dq = chr(34)
    coproto_line = f'add_subdirectory ({dq}coproto{dq})'
    tests_line = f'add_subdirectory ({dq}tests{dq})'
    frontend_line = f'add_subdirectory ({dq}frontend{dq})'

    lines = text.splitlines(keepends=True)
    for idx in range(len(lines) - 2):
        if (
            lines[idx].strip() == coproto_line
            and lines[idx + 1].strip() == tests_line
            and lines[idx + 2].strip() == frontend_line
        ):
            newline = '\r\n' if lines[idx].endswith('\r\n') else '\n'
            lines[idx:idx + 3] = [
                f'{coproto_line}{newline}',
                f'option(COPROTO_BUILD_TESTS {dq}Build coproto upstream tests{dq} ON){newline}',
                f'if(COPROTO_BUILD_TESTS){newline}',
                f'    {tests_line}{newline}',
                f'endif(){newline}',
                f'option(COPROTO_BUILD_FRONTEND {dq}Build coproto upstream frontend examples{dq} ON){newline}',
                f'if(COPROTO_BUILD_FRONTEND){newline}',
                f'    {frontend_line}{newline}',
                f'endif(){newline}',
            ]
            with path.open('w', newline='') as handle:
                handle.write(''.join(lines))
            return

    raise SystemExit(f'failed to find expected block in {path_str}')


def patch_get_coproto_cmake(path_str):
    path = Path(path_str)
    with path.open('r', newline='') as handle:
        text = handle.read()

    if 'COPROTO_CURRENT_HEAD' in text:
        return

    dq = chr(34)
    dl = chr(36)
    lb = chr(123)
    rb = chr(125)
    git_var = f'{dl}{lb}GIT{rb}'
    git_tag_var = f'{dl}{lb}GIT_TAG{rb}'
    clone_var = f'{dl}{lb}CLONE_DIR{rb}'
    checkout_cmd_var = f'{dl}{lb}CHECKOUT_CMD{rb}'
    checkout_line = f'run(NAME {dq}Checkout {git_tag_var} {dq} CMD {checkout_cmd_var}  WD {clone_var})'

    lines = text.splitlines(keepends=True)
    for idx, line in enumerate(lines):
        if line.strip() != checkout_line:
            continue

        newline = '\r\n' if line.endswith('\r\n') else '\n'
        lines[idx:idx + 1] = [
            f'execute_process({newline}',
            f'    COMMAND {git_var} rev-parse HEAD{newline}',
            f'    WORKING_DIRECTORY {clone_var}{newline}',
            f'    OUTPUT_VARIABLE COPROTO_CURRENT_HEAD{newline}',
            f'    OUTPUT_STRIP_TRAILING_WHITESPACE{newline}',
            f'){newline}',
            f'if(NOT COPROTO_CURRENT_HEAD STREQUAL {dq}{git_tag_var}{dq}){newline}',
            f'    {checkout_line}{newline}',
            f'endif(){newline}',
        ]
        with path.open('w', newline='') as handle:
            handle.write(''.join(lines))
        return

    raise SystemExit(f'failed to find expected block in {path_str}')


replace_once(
    'CMakeLists.txt',
    (
        'add_subdirectory(libOTe)\r\n'
        'add_subdirectory(libOTe_Tests)\r\n'
        '\r\n'
        '#############################################\r\n'
        '#              Build Frontend               #\r\n'
        '#############################################\r\n'
        'add_subdirectory(frontend)\r\n'
    ),
    (
        'add_subdirectory(libOTe)\r\n'
        'option(LIBOTE_BUILD_TESTS "Build libOTe upstream tests" ON)\r\n'
        'if(LIBOTE_BUILD_TESTS)\r\n'
        '\tadd_subdirectory(libOTe_Tests)\r\n'
        'endif()\r\n'
        '\r\n'
        '#############################################\r\n'
        '#              Build Frontend               #\r\n'
        '#############################################\r\n'
        'option(LIBOTE_BUILD_FRONTEND "Build libOTe upstream frontend examples" ON)\r\n'
        'if(LIBOTE_BUILD_FRONTEND)\r\n'
        '\tadd_subdirectory(frontend)\r\n'
        'endif()\r\n'
    ),
    'LIBOTE_BUILD_FRONTEND',
)

replace_once(
    'cmake/install.cmake',
    (
        'set(exportLibs \n'
        '    "libOTe;libOTe_Tests;")\n'
    ),
    (
        'set(exportLibs "libOTe;")\n'
        'if(LIBOTE_BUILD_TESTS)\n'
        '    set(exportLibs "${exportLibs}libOTe_Tests;")\n'
        'endif()\n'
    ),
    'set(exportLibs "libOTe;")',
)

replace_once(
    'cmake/install.cmake',
    (
        '# install test headers\n'
        'install(\n'
        '    DIRECTORY ${CMAKE_CURRENT_LIST_DIR}/../libOTe_Tests/ \n'
        '    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libOTe_Tests \n'
        '    FILES_MATCHING PATTERN "*.h")\n'
    ),
    (
        'if(LIBOTE_BUILD_TESTS)\n'
        '    # install test headers\n'
        '    install(\n'
        '        DIRECTORY ${CMAKE_CURRENT_LIST_DIR}/../libOTe_Tests/ \n'
        '        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/libOTe_Tests \n'
        '        FILES_MATCHING PATTERN "*.h")\n'
        'endif()\n'
    ),
    'if(LIBOTE_BUILD_TESTS)\n    # install test headers',
)

replace_once(
    'cryptoTools/CMakeLists.txt',
    (
        'add_subdirectory(cryptoTools)\r\n'
        'add_subdirectory(tests_cryptoTools)\r\n'
        'add_subdirectory(frontend_cryptoTools)\r\n'
    ),
    (
        'add_subdirectory(cryptoTools)\r\n'
        'option(CRYPTOTOOLS_BUILD_TESTS "Build cryptoTools upstream tests" ON)\r\n'
        'if(CRYPTOTOOLS_BUILD_TESTS)\r\n'
        '    add_subdirectory(tests_cryptoTools)\r\n'
        'endif()\r\n'
        'option(CRYPTOTOOLS_BUILD_FRONTEND "Build cryptoTools upstream frontend examples" ON)\r\n'
        'if(CRYPTOTOOLS_BUILD_FRONTEND)\r\n'
        '    add_subdirectory(frontend_cryptoTools)\r\n'
        'endif()\r\n'
    ),
    'CRYPTOTOOLS_BUILD_FRONTEND',
)

replace_once(
    'cryptoTools/cmake/install.cmake',
    (
        '# install library\n'
        'install(\n'
        '    TARGETS cryptoTools tests_cryptoTools\n'
        '    DESTINATION ${CMAKE_INSTALL_LIBDIR}\n'
        '    EXPORT cryptoToolsTargets)\n'
    ),
    (
        'set(cryptoToolsExportTargets "cryptoTools")\n'
        'if(CRYPTOTOOLS_BUILD_TESTS)\n'
        '    set(cryptoToolsExportTargets "${cryptoToolsExportTargets};tests_cryptoTools")\n'
        'endif()\n'
        '\n'
        '# install library\n'
        'install(\n'
        '    TARGETS ${cryptoToolsExportTargets}\n'
        '    DESTINATION ${CMAKE_INSTALL_LIBDIR}\n'
        '    EXPORT cryptoToolsTargets)\n'
    ),
    'set(cryptoToolsExportTargets "cryptoTools")',
)

replace_once(
    'cryptoTools/cmake/install.cmake',
    (
        '# tests_cryptoTools headers\n'
        'install(\n'
        '    DIRECTORY "${CMAKE_CURRENT_LIST_DIR}/../tests_cryptoTools"\n'
        '    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/"\n'
        '    FILES_MATCHING PATTERN "*.h")\n'
    ),
    (
        'if(CRYPTOTOOLS_BUILD_TESTS)\n'
        '    # tests_cryptoTools headers\n'
        '    install(\n'
        '        DIRECTORY "${CMAKE_CURRENT_LIST_DIR}/../tests_cryptoTools"\n'
        '        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/"\n'
        '        FILES_MATCHING PATTERN "*.h")\n'
        'endif()\n'
    ),
    'if(CRYPTOTOOLS_BUILD_TESTS)\n    # tests_cryptoTools headers',
)

patch_get_coproto_cmake('cryptoTools/thirdparty/getCoproto.cmake')
patch_coproto_cmakelists('out/coproto/CMakeLists.txt')
PY

rm -rf "${PREFIX_DIR}"
rm -rf out/build/linux out/install/linux

python3 build.py --par="${PARALLEL}" --install="${PREFIX_DIR}" \
  -DLIBOTE_BUILD_TESTS=OFF \
  -DLIBOTE_BUILD_FRONTEND=OFF \
  -DCRYPTOTOOLS_BUILD_TESTS=OFF \
  -DCRYPTOTOOLS_BUILD_FRONTEND=OFF \
  -DCOPROTO_BUILD_TESTS=OFF \
  -DCOPROTO_BUILD_FRONTEND=OFF \
  -DMACORO_TESTS=OFF \
  -DENABLE_PIC=OFF \
  -DENABLE_BOOST=ON \
  -DENABLE_OPENSSL=ON \
  -DENABLE_KOS=ON \
  -DENABLE_SILENTOT=ON \
  -DENABLE_IKNP=OFF \
  -DENABLE_DELTA_KOS=OFF \
  -DENABLE_SOFTSPOKEN_OT=ON \
  -DENABLE_OOS=OFF \
  -DENABLE_KKRT=OFF \
  -DENABLE_SILENT_VOLE=OFF \
  -DENABLE_FOLEAGE=OFF \
  -DENABLE_REGULAR_DPF=OFF \
  -DENABLE_TERNARY_DPF=OFF \
  -DENABLE_SPARSE_DPF=OFF \
  -DFETCH_BOOST=ON \
  "${BASE_OT_FLAGS[@]}"

test -f "${PREFIX_DIR}/lib64/liblibOTe.a"
test -f "${PREFIX_DIR}/lib64/cmake/libOTe/libOTeConfig.cmake"

mkdir -p "${PREFIX_DIR}/lib/cmake"
ln -sfn ../../lib64/cmake/coproto "${PREFIX_DIR}/lib/cmake/coproto"
ln -sfn ../../lib64/cmake/cryptoTools "${PREFIX_DIR}/lib/cmake/cryptoTools"
ln -sfn ../../lib64/cmake/libOTe "${PREFIX_DIR}/lib/cmake/libOTe"
ln -sfn ../../lib64/cmake/macoro "${PREFIX_DIR}/lib/cmake/macoro"
printf '%s\n' "${PROFILE}" > "${PREFIX_DIR}/.shrincs-base-ot-profile"
