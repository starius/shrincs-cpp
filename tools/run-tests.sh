#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILTER="${1:-}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

require_nix_develop

cd "${ROOT_DIR}"
mkdir -p bin
"${CXX:-c++}" -g -Wall -Wno-deprecated-declarations src/*.cpp tests/tests.cpp \
  -I include -o bin/run_tests -lgtest -lpthread -fsanitize=address \
  -fno-omit-frame-pointer -lssl -lcrypto -DSHRINCS_L

if [[ -n "${FILTER}" ]]; then
  exec "${ROOT_DIR}/bin/run_tests" --gtest_filter="${FILTER}"
fi

exec "${ROOT_DIR}/bin/run_tests"
