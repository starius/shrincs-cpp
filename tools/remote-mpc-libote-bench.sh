#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
ITERS="${1:-3}"
MESSAGE_HEX="${2:-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}"
REMOTE_RANGE_EXPORT=""
REMOTE_TOP_RANGE_EXPORT=""
REMOTE_THREADS_EXPORT=""

if ! [[ "${ITERS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "remote-mpc-libote-bench expects a positive integer warm-run count" >&2
  exit 1
fi

if [[ -n "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE:-}" ]]; then
  printf -v REMOTE_RANGE_EXPORT "export SHRINCS_LIBOTE_STATEFUL_Q_RANGE=%q" "${SHRINCS_LIBOTE_STATEFUL_Q_RANGE}"
fi
if [[ -n "${SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE:-}" ]]; then
  printf -v REMOTE_TOP_RANGE_EXPORT "export SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE=%q" "${SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE}"
fi
if [[ -n "${SHRINCS_LIBOTE_SETUP_THREADS:-}" ]]; then
  printf -v REMOTE_THREADS_EXPORT "export SHRINCS_LIBOTE_SETUP_THREADS=%q" "${SHRINCS_LIBOTE_SETUP_THREADS}"
fi

"${ROOT_DIR}/tools/remote-sync.sh"

if ! ssh "${REMOTE}" "[ -f '${REMOTE_DIR}/.deps/libote-silent/lib/liblibOTe.a' ]"; then
  "${ROOT_DIR}/tools/remote-bootstrap-libote-silent.sh"
fi

ssh "${REMOTE}" "
  set -euo pipefail
  cd '${REMOTE_DIR}'
  ${REMOTE_RANGE_EXPORT}
  ${REMOTE_TOP_RANGE_EXPORT}
  ${REMOTE_THREADS_EXPORT}
  Q_RANGE=\${SHRINCS_LIBOTE_STATEFUL_Q_RANGE:-207}
  TOP_Q_RANGE=\${SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE:-4096}
  SETUP_THREADS=\${SHRINCS_LIBOTE_SETUP_THREADS:-8}

  extract_metric() {
    local output=\"\$1\"
    local key=\"\$2\"
    local value
    value=\$(printf '%s\n' \"\${output}\" | awk -F= -v key=\"\${key}\" '\$1 == key {print \$2}')
    if [[ -z \"\${value}\" ]]; then
      echo \"failed to parse \${key}\" >&2
      exit 1
    fi
    printf '%s' \"\${value}\"
  }

  rm -rf .build/mpc_prf_msg_gmw .build/mpc_simulator_libote .build/mpc_stateful_leaf_gmw
  cmake -S tools/mpc_prf_msg_gmw -B .build/mpc_prf_msg_gmw -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_prf_msg_gmw

  cmake -S tools/mpc_stateful_leaf_gmw -B .build/mpc_stateful_leaf_gmw -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_stateful_leaf_gmw

  cmake -S tools/mpc_simulator_libote -B .build/mpc_simulator_libote -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_simulator_libote

  PRF_BIN='./.build/mpc_prf_msg_gmw/mpc_prf_msg_gmw'
  LEAF_BIN='./.build/mpc_stateful_leaf_gmw/mpc_stateful_leaf_gmw'
  SIM_BIN='./.build/mpc_simulator_libote/mpc_simulator_libote'

  echo \"build_type=Release\"
  echo \"warm_samples=${ITERS}\"
  echo \"stateful_q_range=\${Q_RANGE}\"
  echo \"top_xmss_leaf_range=\${TOP_Q_RANGE}\"
  echo \"setup_threads=\${SETUP_THREADS}\"

  echo '== prf_msg =='
  PRF_COLD_OUT=\$("\${PRF_BIN}" prf-smoke)
  PRF_COLD_TOTAL=\$(extract_metric \"\${PRF_COLD_OUT}\" 'total_ms')
  PRF_COLD_TRIPLE=\$(extract_metric \"\${PRF_COLD_OUT}\" 'triple_generation_ms')
  PRF_COLD_CIRCUIT=\$(extract_metric \"\${PRF_COLD_OUT}\" 'circuit_eval_ms')
  PRF_COLD_BASE_BYTES=\$(extract_metric \"\${PRF_COLD_OUT}\" 'base_ot_network_bytes')
  PRF_COLD_TRIPLE_BYTES=\$(extract_metric \"\${PRF_COLD_OUT}\" 'triple_ot_network_bytes')
  PRF_COLD_TOTAL_BYTES=\$(extract_metric \"\${PRF_COLD_OUT}\" 'total_network_bytes')
  echo \"cold_total_ms=\${PRF_COLD_TOTAL}\"
  echo \"cold_triple_generation_ms=\${PRF_COLD_TRIPLE}\"
  echo \"cold_circuit_eval_ms=\${PRF_COLD_CIRCUIT}\"
  echo \"cold_base_ot_network_bytes=\${PRF_COLD_BASE_BYTES}\"
  echo \"cold_triple_ot_network_bytes=\${PRF_COLD_TRIPLE_BYTES}\"
  echo \"cold_total_network_bytes=\${PRF_COLD_TOTAL_BYTES}\"

  PRF_SUM=0
  PRF_TRIPLE_SUM=0
  PRF_CIRCUIT_SUM=0
  PRF_BASE_BYTES_SUM=0
  PRF_TRIPLE_BYTES_SUM=0
  PRF_TOTAL_BYTES_SUM=0
  PRF_MIN=''
  PRF_MAX=0
  for i in \$(seq 1 '${ITERS}'); do
    OUT=\$("\${PRF_BIN}" prf-smoke)
    TOTAL=\$(extract_metric \"\${OUT}\" 'total_ms')
    TRIPLE=\$(extract_metric \"\${OUT}\" 'triple_generation_ms')
    CIRCUIT=\$(extract_metric \"\${OUT}\" 'circuit_eval_ms')
    BASE_BYTES=\$(extract_metric \"\${OUT}\" 'base_ot_network_bytes')
    TRIPLE_BYTES=\$(extract_metric \"\${OUT}\" 'triple_ot_network_bytes')
    TOTAL_BYTES=\$(extract_metric \"\${OUT}\" 'total_network_bytes')
    PRF_SUM=\$((PRF_SUM + TOTAL))
    PRF_TRIPLE_SUM=\$((PRF_TRIPLE_SUM + TRIPLE))
    PRF_CIRCUIT_SUM=\$((PRF_CIRCUIT_SUM + CIRCUIT))
    PRF_BASE_BYTES_SUM=\$((PRF_BASE_BYTES_SUM + BASE_BYTES))
    PRF_TRIPLE_BYTES_SUM=\$((PRF_TRIPLE_BYTES_SUM + TRIPLE_BYTES))
    PRF_TOTAL_BYTES_SUM=\$((PRF_TOTAL_BYTES_SUM + TOTAL_BYTES))
    if [[ -z \"\${PRF_MIN}\" || \${TOTAL} -lt \${PRF_MIN} ]]; then
      PRF_MIN=\${TOTAL}
    fi
    if [[ \${TOTAL} -gt \${PRF_MAX} ]]; then
      PRF_MAX=\${TOTAL}
    fi
    echo \"warm_run=\${i} total_ms=\${TOTAL} triple_generation_ms=\${TRIPLE} circuit_eval_ms=\${CIRCUIT} total_network_bytes=\${TOTAL_BYTES}\"
  done
  PRF_WARM_AVG_TOTAL_MS=\$((PRF_SUM / ${ITERS}))
  PRF_WARM_AVG_TOTAL_BYTES=\$((PRF_TOTAL_BYTES_SUM / ${ITERS}))
  echo \"warm_avg_total_ms=\${PRF_WARM_AVG_TOTAL_MS}\"
  echo \"warm_min_total_ms=\${PRF_MIN}\"
  echo \"warm_max_total_ms=\${PRF_MAX}\"
  echo \"warm_avg_triple_generation_ms=\$((PRF_TRIPLE_SUM / ${ITERS}))\"
  echo \"warm_avg_circuit_eval_ms=\$((PRF_CIRCUIT_SUM / ${ITERS}))\"
  echo \"warm_avg_base_ot_network_bytes=\$((PRF_BASE_BYTES_SUM / ${ITERS}))\"
  echo \"warm_avg_triple_ot_network_bytes=\$((PRF_TRIPLE_BYTES_SUM / ${ITERS}))\"
  echo \"warm_avg_total_network_bytes=\${PRF_WARM_AVG_TOTAL_BYTES}\"

  echo '== leaf_batch =='
  LEAF_Q=1
  echo \"leaf_q=\${LEAF_Q}\"
  LEAF_COLD_OUT=\$("\${LEAF_BIN}" leaf-smoke \"\${LEAF_Q}\")
  LEAF_COLD_TOTAL=\$(extract_metric \"\${LEAF_COLD_OUT}\" 'total_ms')
  LEAF_COLD_TOTAL_BYTES=\$(extract_metric \"\${LEAF_COLD_OUT}\" 'total_network_bytes')
  LEAF_COLD_BASE_BYTES=\$(extract_metric \"\${LEAF_COLD_OUT}\" 'base_ot_network_bytes')
  LEAF_COLD_TRIPLE_BYTES=\$(extract_metric \"\${LEAF_COLD_OUT}\" 'triple_ot_network_bytes')
  echo \"cold_total_ms=\${LEAF_COLD_TOTAL}\"
  echo \"cold_base_ot_network_bytes=\${LEAF_COLD_BASE_BYTES}\"
  echo \"cold_triple_ot_network_bytes=\${LEAF_COLD_TRIPLE_BYTES}\"
  echo \"cold_total_network_bytes=\${LEAF_COLD_TOTAL_BYTES}\"

  LEAF_SUM=0
  LEAF_BASE_BYTES_SUM=0
  LEAF_TRIPLE_BYTES_SUM=0
  LEAF_TOTAL_BYTES_SUM=0
  LEAF_MIN=''
  LEAF_MAX=0
  for i in \$(seq 1 '${ITERS}'); do
    OUT=\$("\${LEAF_BIN}" leaf-smoke \"\${LEAF_Q}\")
    TOTAL=\$(extract_metric \"\${OUT}\" 'total_ms')
    BASE_BYTES=\$(extract_metric \"\${OUT}\" 'base_ot_network_bytes')
    TRIPLE_BYTES=\$(extract_metric \"\${OUT}\" 'triple_ot_network_bytes')
    TOTAL_BYTES=\$(extract_metric \"\${OUT}\" 'total_network_bytes')
    LEAF_SUM=\$((LEAF_SUM + TOTAL))
    LEAF_BASE_BYTES_SUM=\$((LEAF_BASE_BYTES_SUM + BASE_BYTES))
    LEAF_TRIPLE_BYTES_SUM=\$((LEAF_TRIPLE_BYTES_SUM + TRIPLE_BYTES))
    LEAF_TOTAL_BYTES_SUM=\$((LEAF_TOTAL_BYTES_SUM + TOTAL_BYTES))
    if [[ -z \"\${LEAF_MIN}\" || \${TOTAL} -lt \${LEAF_MIN} ]]; then
      LEAF_MIN=\${TOTAL}
    fi
    if [[ \${TOTAL} -gt \${LEAF_MAX} ]]; then
      LEAF_MAX=\${TOTAL}
    fi
    echo \"warm_run=\${i} total_ms=\${TOTAL} total_network_bytes=\${TOTAL_BYTES}\"
  done
  LEAF_WARM_AVG_TOTAL_MS=\$((LEAF_SUM / ${ITERS}))
  LEAF_WARM_AVG_TOTAL_BYTES=\$((LEAF_TOTAL_BYTES_SUM / ${ITERS}))
  echo \"warm_avg_total_ms=\${LEAF_WARM_AVG_TOTAL_MS}\"
  echo \"warm_min_total_ms=\${LEAF_MIN}\"
  echo \"warm_max_total_ms=\${LEAF_MAX}\"
  echo \"warm_avg_base_ot_network_bytes=\$((LEAF_BASE_BYTES_SUM / ${ITERS}))\"
  echo \"warm_avg_triple_ot_network_bytes=\$((LEAF_TRIPLE_BYTES_SUM / ${ITERS}))\"
  echo \"warm_avg_total_network_bytes=\${LEAF_WARM_AVG_TOTAL_BYTES}\"
  echo \"warm_avg_total_network_bytes_range_estimate=\$((LEAF_WARM_AVG_TOTAL_BYTES * Q_RANGE))\"

  echo '== setup =='
  SETUP_COLD_DIR='/tmp/mpc-libote-bench-setup-cold'
  rm -rf \"\${SETUP_COLD_DIR}\"
  SETUP_START=\$(date +%s%3N)
  \"\${SIM_BIN}\" setup \"\${SETUP_COLD_DIR}\" >/tmp/mpc-libote-setup-cold.out
  SETUP_END=\$(date +%s%3N)
  SETUP_COLD_TOTAL=\$((SETUP_END - SETUP_START))
  echo \"cold_total_ms=\${SETUP_COLD_TOTAL}\"

  SETUP_SUM=0
  SETUP_MIN=''
  SETUP_MAX=0
  for i in \$(seq 1 '${ITERS}'); do
    STATE_DIR=\"/tmp/mpc-libote-bench-setup-warm-\${i}\"
    rm -rf \"\${STATE_DIR}\"
    START=\$(date +%s%3N)
    \"\${SIM_BIN}\" setup \"\${STATE_DIR}\" >/tmp/mpc-libote-setup.out
    END=\$(date +%s%3N)
    ELAPSED=\$((END - START))
    SETUP_SUM=\$((SETUP_SUM + ELAPSED))
    if [[ -z \"\${SETUP_MIN}\" || \${ELAPSED} -lt \${SETUP_MIN} ]]; then
      SETUP_MIN=\${ELAPSED}
    fi
    if [[ \${ELAPSED} -gt \${SETUP_MAX} ]]; then
      SETUP_MAX=\${ELAPSED}
    fi
    echo \"warm_run=\${i} total_ms=\${ELAPSED}\"
  done
  echo \"warm_avg_total_ms=\$((SETUP_SUM / ${ITERS}))\"
  echo \"warm_min_total_ms=\${SETUP_MIN}\"
  echo \"warm_max_total_ms=\${SETUP_MAX}\"
  echo \"offline_leaf_network_bytes_reference=\$((LEAF_WARM_AVG_TOTAL_BYTES * Q_RANGE))\"

  echo '== sign =='
  SIGN_COLD_DIR='/tmp/mpc-libote-bench-sign-cold'
  rm -rf \"\${SIGN_COLD_DIR}\"
  \"\${SIM_BIN}\" setup \"\${SIGN_COLD_DIR}\" >/tmp/mpc-libote-sign-cold-setup.out
  SIGN_START=\$(date +%s%3N)
  \"\${SIM_BIN}\" sign \"\${SIGN_COLD_DIR}\" 'sid-bench-cold' '${MESSAGE_HEX}' >/tmp/mpc-libote-sign-cold.out
  SIGN_END=\$(date +%s%3N)
  SIGN_COLD_TOTAL=\$((SIGN_END - SIGN_START))
  echo \"cold_total_ms=\${SIGN_COLD_TOTAL}\"

  SIGN_SUM=0
  SIGN_MIN=''
  SIGN_MAX=0
  for i in \$(seq 1 '${ITERS}'); do
    STATE_DIR=\"/tmp/mpc-libote-bench-sign-warm-\${i}\"
    rm -rf \"\${STATE_DIR}\"
    \"\${SIM_BIN}\" setup \"\${STATE_DIR}\" >/tmp/mpc-libote-sign-setup.out
    START=\$(date +%s%3N)
    \"\${SIM_BIN}\" sign \"\${STATE_DIR}\" \"sid-bench-\${i}\" '${MESSAGE_HEX}' >/tmp/mpc-libote-sign.out
    END=\$(date +%s%3N)
    ELAPSED=\$((END - START))
    SIGN_SUM=\$((SIGN_SUM + ELAPSED))
    if [[ -z \"\${SIGN_MIN}\" || \${ELAPSED} -lt \${SIGN_MIN} ]]; then
      SIGN_MIN=\${ELAPSED}
    fi
    if [[ \${ELAPSED} -gt \${SIGN_MAX} ]]; then
      SIGN_MAX=\${ELAPSED}
    fi
    echo \"warm_run=\${i} total_ms=\${ELAPSED}\"
  done
  echo \"warm_avg_total_ms=\$((SIGN_SUM / ${ITERS}))\"
  echo \"warm_min_total_ms=\${SIGN_MIN}\"
  echo \"warm_max_total_ms=\${SIGN_MAX}\"
  echo \"online_prf_msg_network_bytes_reference=\${PRF_WARM_AVG_TOTAL_BYTES}\"
"
