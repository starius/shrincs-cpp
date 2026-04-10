#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
FILTER="${1:-}"

"${ROOT_DIR}/tools/remote-sync.sh"

REMOTE_BUILD="cd ${REMOTE_DIR} && mkdir -p bin && g++ -g -Wall -Wno-deprecated-declarations src/*.cpp tests/tests.cpp -I include -o bin/run_tests -lgtest -lpthread -fsanitize=address -fno-omit-frame-pointer -lssl -lcrypto -DSHRINCS_L"

if [[ -n "${FILTER}" ]]; then
  printf -v FILTER_ESCAPED '%q' "${FILTER}"
  exec ssh "${REMOTE}" "${REMOTE_BUILD} && ./bin/run_tests --gtest_filter=${FILTER_ESCAPED}"
else
  exec ssh "${REMOTE}" "${REMOTE_BUILD} && ./bin/run_tests"
fi
