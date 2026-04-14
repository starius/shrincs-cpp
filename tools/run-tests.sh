#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILTER="${1:-}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

require_nix_develop
PARAMSET_DEFINE="$(shrincs_paramset_compile_define)"
PARAMSET_LOWER="$(shrincs_paramset_lower)"
TEST_BIN="${ROOT_DIR}/bin/run_tests-${PARAMSET_LOWER}"

cd "${ROOT_DIR}"
mkdir -p bin
"${CXX:-c++}" -g -Wall -Wno-deprecated-declarations src/*.cpp tests/tests.cpp \
  -I include -o "${TEST_BIN}" -lgtest -lpthread -fsanitize=address \
  -fno-omit-frame-pointer -lssl -lcrypto "-D${PARAMSET_DEFINE}"

if [[ -n "${FILTER}" ]]; then
  exec "${TEST_BIN}" --gtest_filter="${FILTER}"
fi

exec "${TEST_BIN}"
