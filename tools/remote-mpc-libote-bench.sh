#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
ITERS="${1:-3}"
MESSAGE_HEX="${2:-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}"
REMOTE_RANGE_EXPORT=""

if [[ -n "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE:-}" ]]; then
  printf -v REMOTE_RANGE_EXPORT "export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=%q" "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE}"
fi

"${ROOT_DIR}/tools/remote-sync.sh"

if ! ssh "${REMOTE}" "[ -f '${REMOTE_DIR}/.deps/libote-silent/lib/liblibOTe.a' ]"; then
  "${ROOT_DIR}/tools/remote-bootstrap-libote-silent.sh"
fi

ssh "${REMOTE}" "
  set -euo pipefail
  cd '${REMOTE_DIR}'
  ${REMOTE_RANGE_EXPORT}

  rm -rf .build/mpc_prf_msg_gmw .build/mpc_simulator_libote
  cmake -S tools/mpc_prf_msg_gmw -B .build/mpc_prf_msg_gmw -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_prf_msg_gmw

  cmake -S tools/mpc_simulator_libote -B .build/mpc_simulator_libote -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_simulator_libote

  PRF_BIN='./.build/mpc_prf_msg_gmw/mpc_prf_msg_gmw'
  SIM_BIN='./.build/mpc_simulator_libote/mpc_simulator_libote'

  PRF_SUM=0
  SETUP_SUM=0
  SIGN_SUM=0

  echo '== prf_msg =='
  for i in \$(seq 1 '${ITERS}'); do
    OUT=\$("\${PRF_BIN}" prf-smoke)
    TOTAL=\$(printf '%s\n' \"\${OUT}\" | awk -F= '/^total_ms=/{print \$2}')
    if [[ -z \"\${TOTAL}\" ]]; then
      echo 'failed to parse prf_msg total_ms' >&2
      exit 1
    fi
    PRF_SUM=\$((PRF_SUM + TOTAL))
    echo \"run=\${i} total_ms=\${TOTAL}\"
  done
  echo \"avg_total_ms=\$((PRF_SUM / ${ITERS}))\"

  echo '== setup =='
  for i in \$(seq 1 '${ITERS}'); do
    STATE_DIR=\"/tmp/mpc-libote-bench-setup-\${i}\"
    rm -rf \"\${STATE_DIR}\"
    START=\$(date +%s%3N)
    \"\${SIM_BIN}\" setup \"\${STATE_DIR}\" >/tmp/mpc-libote-setup.out
    END=\$(date +%s%3N)
    ELAPSED=\$((END - START))
    SETUP_SUM=\$((SETUP_SUM + ELAPSED))
    echo \"run=\${i} total_ms=\${ELAPSED}\"
  done
  echo \"avg_total_ms=\$((SETUP_SUM / ${ITERS}))\"

  echo '== sign =='
  for i in \$(seq 1 '${ITERS}'); do
    STATE_DIR=\"/tmp/mpc-libote-bench-sign-\${i}\"
    rm -rf \"\${STATE_DIR}\"
    \"\${SIM_BIN}\" setup \"\${STATE_DIR}\" >/tmp/mpc-libote-sign-setup.out
    START=\$(date +%s%3N)
    \"\${SIM_BIN}\" sign \"\${STATE_DIR}\" \"sid-bench-\${i}\" '${MESSAGE_HEX}' >/tmp/mpc-libote-sign.out
    END=\$(date +%s%3N)
    ELAPSED=\$((END - START))
    SIGN_SUM=\$((SIGN_SUM + ELAPSED))
    echo \"run=\${i} total_ms=\${ELAPSED}\"
  done
  echo \"avg_total_ms=\$((SIGN_SUM / ${ITERS}))\"
"
