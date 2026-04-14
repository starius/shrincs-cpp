#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ITERS="${1:-3}"
MESSAGE_HEX="${2:-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

if ! [[ "${ITERS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "mpc-libote-bench expects a positive integer warm-run count" >&2
  exit 1
fi

extract_metric() {
  local output="$1"
  local key="$2"
  local value

  value="$(printf '%s\n' "${output}" | awk -F= -v key="${key}" '$1 == key {print $2}')"
  if [[ -z "${value}" ]]; then
    echo "failed to parse ${key}" >&2
    exit 1
  fi
  printf '%s' "${value}"
}

emit_setup_metrics() {
  local prefix="$1"
  local output="$2"
  echo "${prefix}setup_total_ms_reported=$(extract_metric "${output}" 'setup_total_ms')"
  echo "${prefix}stateful_wots_ms=$(extract_metric "${output}" 'stateful_wots_ms')"
  echo "${prefix}public_sl_ms=$(extract_metric "${output}" 'public_sl_ms')"
  echo "${prefix}public_assembly_ms=$(extract_metric "${output}" 'public_assembly_ms')"
}

ensure_libote_silent
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_prf_msg_gmw" \
  "${ROOT_DIR}/.build/mpc_prf_msg_gmw" \
  "${ROOT_DIR}/.deps/libote-silent"
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_stateful_leaf_gmw" \
  "${ROOT_DIR}/.build/mpc_stateful_leaf_gmw" \
  "${ROOT_DIR}/.deps/libote-silent"
rebuild_release_tool \
  "${ROOT_DIR}/tools/mpc_simulator_libote" \
  "${ROOT_DIR}/.build/mpc_simulator_libote" \
  "${ROOT_DIR}/.deps/libote-silent"

PRF_BUILD_DIR="$(shrincs_paramset_cmake_build_dir "${ROOT_DIR}/.build/mpc_prf_msg_gmw")"
LEAF_BUILD_DIR="$(shrincs_paramset_cmake_build_dir "${ROOT_DIR}/.build/mpc_stateful_leaf_gmw")"
SIM_BUILD_DIR="$(shrincs_paramset_cmake_build_dir "${ROOT_DIR}/.build/mpc_simulator_libote")"
PRF_BIN="${PRF_BUILD_DIR}/mpc_prf_msg_gmw"
LEAF_BIN="${LEAF_BUILD_DIR}/mpc_stateful_leaf_gmw"
SIM_BIN="${SIM_BUILD_DIR}/mpc_simulator_libote"
Q_RANGE="${SHRINCS_LIBOTE_STATEFUL_Q_RANGE:-$(shrincs_paramset_stateful_q_range_default)}"
TOP_Q_RANGE="${SHRINCS_LIBOTE_TOP_XMSS_LEAF_RANGE:-$(shrincs_paramset_top_xmss_leaf_range_default)}"
SETUP_THREADS="${SHRINCS_LIBOTE_SETUP_THREADS:-8}"

echo "paramset=$(shrincs_paramset)"
echo "build_type=Release"
echo "warm_samples=${ITERS}"
echo "stateful_q_range=${Q_RANGE}"
echo "top_xmss_leaf_range=${TOP_Q_RANGE}"
echo "setup_threads=${SETUP_THREADS}"

echo '== prf_msg =='
PRF_COLD_OUT="$("${PRF_BIN}" prf-smoke)"
PRF_COLD_TOTAL="$(extract_metric "${PRF_COLD_OUT}" 'total_ms')"
PRF_COLD_BASE_OT_MS="$(extract_metric "${PRF_COLD_OUT}" 'base_ot_ms')"
PRF_COLD_TRIPLE_EXPAND_MS="$(extract_metric "${PRF_COLD_OUT}" 'triple_ot_expand_ms')"
PRF_COLD_TRIPLE_MATERIALIZE_MS="$(extract_metric "${PRF_COLD_OUT}" 'triple_materialize_ms')"
PRF_COLD_TRIPLE="$(extract_metric "${PRF_COLD_OUT}" 'triple_generation_ms')"
PRF_COLD_CIRCUIT="$(extract_metric "${PRF_COLD_OUT}" 'circuit_eval_ms')"
PRF_COLD_BASE_BYTES="$(extract_metric "${PRF_COLD_OUT}" 'base_ot_network_bytes')"
PRF_COLD_TRIPLE_BYTES="$(extract_metric "${PRF_COLD_OUT}" 'triple_ot_network_bytes')"
PRF_COLD_TOTAL_BYTES="$(extract_metric "${PRF_COLD_OUT}" 'total_network_bytes')"
echo "cold_total_ms=${PRF_COLD_TOTAL}"
echo "cold_base_ot_ms=${PRF_COLD_BASE_OT_MS}"
echo "cold_triple_ot_expand_ms=${PRF_COLD_TRIPLE_EXPAND_MS}"
echo "cold_triple_materialize_ms=${PRF_COLD_TRIPLE_MATERIALIZE_MS}"
echo "cold_triple_generation_ms=${PRF_COLD_TRIPLE}"
echo "cold_circuit_eval_ms=${PRF_COLD_CIRCUIT}"
echo "cold_base_ot_network_bytes=${PRF_COLD_BASE_BYTES}"
echo "cold_triple_ot_network_bytes=${PRF_COLD_TRIPLE_BYTES}"
echo "cold_total_network_bytes=${PRF_COLD_TOTAL_BYTES}"

PRF_SUM=0
PRF_BASE_OT_MS_SUM=0
PRF_TRIPLE_EXPAND_MS_SUM=0
PRF_TRIPLE_MATERIALIZE_MS_SUM=0
PRF_TRIPLE_SUM=0
PRF_CIRCUIT_SUM=0
PRF_BASE_BYTES_SUM=0
PRF_TRIPLE_BYTES_SUM=0
PRF_TOTAL_BYTES_SUM=0
PRF_MIN=''
PRF_MAX=0
for i in $(seq 1 "${ITERS}"); do
  OUT="$("${PRF_BIN}" prf-smoke)"
  TOTAL="$(extract_metric "${OUT}" 'total_ms')"
  BASE_OT_MS="$(extract_metric "${OUT}" 'base_ot_ms')"
  TRIPLE_EXPAND_MS="$(extract_metric "${OUT}" 'triple_ot_expand_ms')"
  TRIPLE_MATERIALIZE_MS="$(extract_metric "${OUT}" 'triple_materialize_ms')"
  TRIPLE="$(extract_metric "${OUT}" 'triple_generation_ms')"
  CIRCUIT="$(extract_metric "${OUT}" 'circuit_eval_ms')"
  BASE_BYTES="$(extract_metric "${OUT}" 'base_ot_network_bytes')"
  TRIPLE_BYTES="$(extract_metric "${OUT}" 'triple_ot_network_bytes')"
  TOTAL_BYTES="$(extract_metric "${OUT}" 'total_network_bytes')"
  PRF_SUM=$((PRF_SUM + TOTAL))
  PRF_BASE_OT_MS_SUM=$((PRF_BASE_OT_MS_SUM + BASE_OT_MS))
  PRF_TRIPLE_EXPAND_MS_SUM=$((PRF_TRIPLE_EXPAND_MS_SUM + TRIPLE_EXPAND_MS))
  PRF_TRIPLE_MATERIALIZE_MS_SUM=$((PRF_TRIPLE_MATERIALIZE_MS_SUM + TRIPLE_MATERIALIZE_MS))
  PRF_TRIPLE_SUM=$((PRF_TRIPLE_SUM + TRIPLE))
  PRF_CIRCUIT_SUM=$((PRF_CIRCUIT_SUM + CIRCUIT))
  PRF_BASE_BYTES_SUM=$((PRF_BASE_BYTES_SUM + BASE_BYTES))
  PRF_TRIPLE_BYTES_SUM=$((PRF_TRIPLE_BYTES_SUM + TRIPLE_BYTES))
  PRF_TOTAL_BYTES_SUM=$((PRF_TOTAL_BYTES_SUM + TOTAL_BYTES))
  if [[ -z "${PRF_MIN}" || ${TOTAL} -lt ${PRF_MIN} ]]; then
    PRF_MIN=${TOTAL}
  fi
  if [[ ${TOTAL} -gt ${PRF_MAX} ]]; then
    PRF_MAX=${TOTAL}
  fi
  printf '%s total_ms=%s base_ot_ms=%s triple_ot_expand_ms=%s ' \
    "warm_run=${i}" "${TOTAL}" "${BASE_OT_MS}" "${TRIPLE_EXPAND_MS}"
  printf '%s triple_generation_ms=%s circuit_eval_ms=%s ' \
    "triple_materialize_ms=${TRIPLE_MATERIALIZE_MS}" "${TRIPLE}" "${CIRCUIT}"
  printf '%s\n' "total_network_bytes=${TOTAL_BYTES}"
done
PRF_WARM_AVG_TOTAL_MS=$((PRF_SUM / ITERS))
PRF_WARM_AVG_TOTAL_BYTES=$((PRF_TOTAL_BYTES_SUM / ITERS))
echo "warm_avg_total_ms=${PRF_WARM_AVG_TOTAL_MS}"
echo "warm_min_total_ms=${PRF_MIN}"
echo "warm_max_total_ms=${PRF_MAX}"
echo "warm_avg_base_ot_ms=$((PRF_BASE_OT_MS_SUM / ITERS))"
echo "warm_avg_triple_ot_expand_ms=$((PRF_TRIPLE_EXPAND_MS_SUM / ITERS))"
echo "warm_avg_triple_materialize_ms=$((PRF_TRIPLE_MATERIALIZE_MS_SUM / ITERS))"
echo "warm_avg_triple_generation_ms=$((PRF_TRIPLE_SUM / ITERS))"
echo "warm_avg_circuit_eval_ms=$((PRF_CIRCUIT_SUM / ITERS))"
echo "warm_avg_base_ot_network_bytes=$((PRF_BASE_BYTES_SUM / ITERS))"
echo "warm_avg_triple_ot_network_bytes=$((PRF_TRIPLE_BYTES_SUM / ITERS))"
echo "warm_avg_total_network_bytes=${PRF_WARM_AVG_TOTAL_BYTES}"

echo '== leaf_batch =='
LEAF_Q=1
echo "leaf_q=${LEAF_Q}"
LEAF_COLD_OUT="$("${LEAF_BIN}" leaf-smoke "${LEAF_Q}")"
LEAF_COLD_TOTAL="$(extract_metric "${LEAF_COLD_OUT}" 'total_ms')"
LEAF_COLD_BASE_OT_MS="$(extract_metric "${LEAF_COLD_OUT}" 'base_ot_ms')"
LEAF_COLD_TRIPLE_EXPAND_MS="$(extract_metric "${LEAF_COLD_OUT}" 'triple_ot_expand_ms')"
LEAF_COLD_TRIPLE_MATERIALIZE_MS="$(extract_metric "${LEAF_COLD_OUT}" 'triple_materialize_ms')"
LEAF_COLD_TRIPLE_GENERATION_MS="$(extract_metric "${LEAF_COLD_OUT}" 'triple_generation_ms')"
LEAF_COLD_CIRCUIT_MS="$(extract_metric "${LEAF_COLD_OUT}" 'circuit_eval_ms')"
LEAF_COLD_TOTAL_BYTES="$(extract_metric "${LEAF_COLD_OUT}" 'total_network_bytes')"
LEAF_COLD_BASE_BYTES="$(extract_metric "${LEAF_COLD_OUT}" 'base_ot_network_bytes')"
LEAF_COLD_TRIPLE_BYTES="$(extract_metric "${LEAF_COLD_OUT}" 'triple_ot_network_bytes')"
echo "cold_total_ms=${LEAF_COLD_TOTAL}"
echo "cold_base_ot_ms=${LEAF_COLD_BASE_OT_MS}"
echo "cold_triple_ot_expand_ms=${LEAF_COLD_TRIPLE_EXPAND_MS}"
echo "cold_triple_materialize_ms=${LEAF_COLD_TRIPLE_MATERIALIZE_MS}"
echo "cold_triple_generation_ms=${LEAF_COLD_TRIPLE_GENERATION_MS}"
echo "cold_circuit_eval_ms=${LEAF_COLD_CIRCUIT_MS}"
echo "cold_base_ot_network_bytes=${LEAF_COLD_BASE_BYTES}"
echo "cold_triple_ot_network_bytes=${LEAF_COLD_TRIPLE_BYTES}"
echo "cold_total_network_bytes=${LEAF_COLD_TOTAL_BYTES}"

LEAF_SUM=0
LEAF_BASE_OT_MS_SUM=0
LEAF_TRIPLE_EXPAND_MS_SUM=0
LEAF_TRIPLE_MATERIALIZE_MS_SUM=0
LEAF_TRIPLE_GENERATION_MS_SUM=0
LEAF_CIRCUIT_MS_SUM=0
LEAF_BASE_BYTES_SUM=0
LEAF_TRIPLE_BYTES_SUM=0
LEAF_TOTAL_BYTES_SUM=0
LEAF_MIN=''
LEAF_MAX=0
for i in $(seq 1 "${ITERS}"); do
  OUT="$("${LEAF_BIN}" leaf-smoke "${LEAF_Q}")"
  TOTAL="$(extract_metric "${OUT}" 'total_ms')"
  BASE_OT_MS="$(extract_metric "${OUT}" 'base_ot_ms')"
  TRIPLE_EXPAND_MS="$(extract_metric "${OUT}" 'triple_ot_expand_ms')"
  TRIPLE_MATERIALIZE_MS="$(extract_metric "${OUT}" 'triple_materialize_ms')"
  TRIPLE_GENERATION_MS="$(extract_metric "${OUT}" 'triple_generation_ms')"
  CIRCUIT_MS="$(extract_metric "${OUT}" 'circuit_eval_ms')"
  BASE_BYTES="$(extract_metric "${OUT}" 'base_ot_network_bytes')"
  TRIPLE_BYTES="$(extract_metric "${OUT}" 'triple_ot_network_bytes')"
  TOTAL_BYTES="$(extract_metric "${OUT}" 'total_network_bytes')"
  LEAF_SUM=$((LEAF_SUM + TOTAL))
  LEAF_BASE_OT_MS_SUM=$((LEAF_BASE_OT_MS_SUM + BASE_OT_MS))
  LEAF_TRIPLE_EXPAND_MS_SUM=$((LEAF_TRIPLE_EXPAND_MS_SUM + TRIPLE_EXPAND_MS))
  LEAF_TRIPLE_MATERIALIZE_MS_SUM=$((LEAF_TRIPLE_MATERIALIZE_MS_SUM + TRIPLE_MATERIALIZE_MS))
  LEAF_TRIPLE_GENERATION_MS_SUM=$((LEAF_TRIPLE_GENERATION_MS_SUM + TRIPLE_GENERATION_MS))
  LEAF_CIRCUIT_MS_SUM=$((LEAF_CIRCUIT_MS_SUM + CIRCUIT_MS))
  LEAF_BASE_BYTES_SUM=$((LEAF_BASE_BYTES_SUM + BASE_BYTES))
  LEAF_TRIPLE_BYTES_SUM=$((LEAF_TRIPLE_BYTES_SUM + TRIPLE_BYTES))
  LEAF_TOTAL_BYTES_SUM=$((LEAF_TOTAL_BYTES_SUM + TOTAL_BYTES))
  if [[ -z "${LEAF_MIN}" || ${TOTAL} -lt ${LEAF_MIN} ]]; then
    LEAF_MIN=${TOTAL}
  fi
  if [[ ${TOTAL} -gt ${LEAF_MAX} ]]; then
    LEAF_MAX=${TOTAL}
  fi
  printf '%s total_ms=%s base_ot_ms=%s triple_ot_expand_ms=%s ' \
    "warm_run=${i}" "${TOTAL}" "${BASE_OT_MS}" "${TRIPLE_EXPAND_MS}"
  printf '%s triple_generation_ms=%s circuit_eval_ms=%s ' \
    "triple_materialize_ms=${TRIPLE_MATERIALIZE_MS}" \
    "${TRIPLE_GENERATION_MS}" "${CIRCUIT_MS}"
  printf '%s\n' "total_network_bytes=${TOTAL_BYTES}"
done
LEAF_WARM_AVG_TOTAL_MS=$((LEAF_SUM / ITERS))
LEAF_WARM_AVG_TOTAL_BYTES=$((LEAF_TOTAL_BYTES_SUM / ITERS))
echo "warm_avg_total_ms=${LEAF_WARM_AVG_TOTAL_MS}"
echo "warm_min_total_ms=${LEAF_MIN}"
echo "warm_max_total_ms=${LEAF_MAX}"
echo "warm_avg_base_ot_ms=$((LEAF_BASE_OT_MS_SUM / ITERS))"
echo "warm_avg_triple_ot_expand_ms=$((LEAF_TRIPLE_EXPAND_MS_SUM / ITERS))"
echo "warm_avg_triple_materialize_ms=$((LEAF_TRIPLE_MATERIALIZE_MS_SUM / ITERS))"
echo "warm_avg_triple_generation_ms=$((LEAF_TRIPLE_GENERATION_MS_SUM / ITERS))"
echo "warm_avg_circuit_eval_ms=$((LEAF_CIRCUIT_MS_SUM / ITERS))"
echo "warm_avg_base_ot_network_bytes=$((LEAF_BASE_BYTES_SUM / ITERS))"
echo "warm_avg_triple_ot_network_bytes=$((LEAF_TRIPLE_BYTES_SUM / ITERS))"
echo "warm_avg_total_network_bytes=${LEAF_WARM_AVG_TOTAL_BYTES}"
echo "warm_avg_total_network_bytes_range_estimate=$((LEAF_WARM_AVG_TOTAL_BYTES * Q_RANGE))"

echo '== setup =='
SETUP_COLD_DIR='/tmp/mpc-libote-bench-setup-cold'
SETUP_COLD_OUT_FILE='/tmp/mpc-libote-setup-cold.out'
rm -rf "${SETUP_COLD_DIR}"
SETUP_START=$(date +%s%3N)
"${SIM_BIN}" setup "${SETUP_COLD_DIR}" >"${SETUP_COLD_OUT_FILE}"
SETUP_END=$(date +%s%3N)
SETUP_COLD_TOTAL=$((SETUP_END - SETUP_START))
echo "cold_total_ms=${SETUP_COLD_TOTAL}"
emit_setup_metrics "cold_" "$(cat "${SETUP_COLD_OUT_FILE}")"

SETUP_SUM=0
SETUP_MIN=''
SETUP_MAX=0
for i in $(seq 1 "${ITERS}"); do
  STATE_DIR="/tmp/mpc-libote-bench-setup-warm-${i}"
  SETUP_OUT_FILE="/tmp/mpc-libote-setup-warm-${i}.out"
  rm -rf "${STATE_DIR}"
  START=$(date +%s%3N)
  "${SIM_BIN}" setup "${STATE_DIR}" >"${SETUP_OUT_FILE}"
  END=$(date +%s%3N)
  ELAPSED=$((END - START))
  SETUP_SUM=$((SETUP_SUM + ELAPSED))
  if [[ -z "${SETUP_MIN}" || ${ELAPSED} -lt ${SETUP_MIN} ]]; then
    SETUP_MIN=${ELAPSED}
  fi
  if [[ ${ELAPSED} -gt ${SETUP_MAX} ]]; then
    SETUP_MAX=${ELAPSED}
  fi
  echo "warm_run=${i} total_ms=${ELAPSED}"
  emit_setup_metrics "warm_run_${i}_" "$(cat "${SETUP_OUT_FILE}")"
done
echo "warm_avg_total_ms=$((SETUP_SUM / ITERS))"
echo "warm_min_total_ms=${SETUP_MIN}"
echo "warm_max_total_ms=${SETUP_MAX}"
echo "offline_leaf_network_bytes_reference=$((LEAF_WARM_AVG_TOTAL_BYTES * Q_RANGE))"

echo '== sign =='
SIGN_COLD_DIR='/tmp/mpc-libote-bench-sign-cold'
rm -rf "${SIGN_COLD_DIR}"
"${SIM_BIN}" setup "${SIGN_COLD_DIR}" >/tmp/mpc-libote-sign-cold-setup.out
SIGN_START=$(date +%s%3N)
"${SIM_BIN}" sign "${SIGN_COLD_DIR}" 'sid-bench-cold' "${MESSAGE_HEX}" >/tmp/mpc-libote-sign-cold.out
SIGN_END=$(date +%s%3N)
SIGN_COLD_TOTAL=$((SIGN_END - SIGN_START))
echo "cold_total_ms=${SIGN_COLD_TOTAL}"

SIGN_SUM=0
SIGN_MIN=''
SIGN_MAX=0
for i in $(seq 1 "${ITERS}"); do
  STATE_DIR="/tmp/mpc-libote-bench-sign-warm-${i}"
  rm -rf "${STATE_DIR}"
  "${SIM_BIN}" setup "${STATE_DIR}" >/tmp/mpc-libote-sign-setup.out
  START=$(date +%s%3N)
  "${SIM_BIN}" sign "${STATE_DIR}" "sid-bench-${i}" "${MESSAGE_HEX}" >/tmp/mpc-libote-sign.out
  END=$(date +%s%3N)
  ELAPSED=$((END - START))
  SIGN_SUM=$((SIGN_SUM + ELAPSED))
  if [[ -z "${SIGN_MIN}" || ${ELAPSED} -lt ${SIGN_MIN} ]]; then
    SIGN_MIN=${ELAPSED}
  fi
  if [[ ${ELAPSED} -gt ${SIGN_MAX} ]]; then
    SIGN_MAX=${ELAPSED}
  fi
  echo "warm_run=${i} total_ms=${ELAPSED}"
done
echo "warm_avg_total_ms=$((SIGN_SUM / ITERS))"
echo "warm_min_total_ms=${SIGN_MIN}"
echo "warm_max_total_ms=${SIGN_MAX}"
echo "online_prf_msg_network_bytes_reference=${PRF_WARM_AVG_TOTAL_BYTES}"
