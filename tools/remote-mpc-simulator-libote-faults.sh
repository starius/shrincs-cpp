#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"
STATE_BASE="${1:-/tmp/mpc-sim-libote-faults}"
MESSAGE_HEX="${2:-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}"
REMOTE_RANGE_EXPORT=""
REMOTE_TOP_RANGE_EXPORT=""
REMOTE_THREADS_EXPORT=""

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
  rm -rf .build/mpc_simulator_libote
  cmake -S tools/mpc_simulator_libote -B .build/mpc_simulator_libote -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH='${REMOTE_DIR}/.deps/libote-silent'
  cmake --build .build/mpc_simulator_libote

  BIN='./.build/mpc_simulator_libote/mpc_simulator_libote'

  echo '== duplicate-sid =='
  DUP_DIR='${STATE_BASE}-duplicate'
  rm -rf \"\${DUP_DIR}\"
  \"\${BIN}\" setup \"\${DUP_DIR}\"
  \"\${BIN}\" sign \"\${DUP_DIR}\" 'sid-duplicate' '${MESSAGE_HEX}'
  if \"\${BIN}\" sign \"\${DUP_DIR}\" 'sid-duplicate' '${MESSAGE_HEX}' >/tmp/mpc-libote-dup.out 2>/tmp/mpc-libote-dup.err; then
    echo 'duplicate sid replay unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-dup.err
  grep -q 'Session id already exists' /tmp/mpc-libote-dup.err
  DUP_INSPECT=\$("\${BIN}" inspect \"\${DUP_DIR}\")
  printf '%s\n' \"\${DUP_INSPECT}\"
  printf '%s\n' \"\${DUP_INSPECT}\" | grep -q '^next_q_party0=2$'
  printf '%s\n' \"\${DUP_INSPECT}\" | grep -q '^next_q_party1=2$'
  printf '%s\n' \"\${DUP_INSPECT}\" | grep -q '^sessions_party0=1$'
  printf '%s\n' \"\${DUP_INSPECT}\" | grep -q '^sessions_party1=1$'

  echo '== rollback-mismatch =='
  ROLLBACK_DIR='${STATE_BASE}-rollback'
  rm -rf \"\${ROLLBACK_DIR}\"
  \"\${BIN}\" setup \"\${ROLLBACK_DIR}\"
  cp \"\${ROLLBACK_DIR}/party0.log\" \"\${ROLLBACK_DIR}/party0.log.setup\"
  \"\${BIN}\" sign \"\${ROLLBACK_DIR}\" 'sid-good' '${MESSAGE_HEX}'
  cp \"\${ROLLBACK_DIR}/party0.log.setup\" \"\${ROLLBACK_DIR}/party0.log\"
  if \"\${BIN}\" sign \"\${ROLLBACK_DIR}\" 'sid-after-rollback' '${MESSAGE_HEX}' >/tmp/mpc-libote-rollback.out 2>/tmp/mpc-libote-rollback.err; then
    echo 'rollback mismatch unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-rollback.err
  grep -q 'Party state logs disagree on session history' /tmp/mpc-libote-rollback.err
  ROLLBACK_INSPECT=\$("\${BIN}" inspect \"\${ROLLBACK_DIR}\")
  printf '%s\n' \"\${ROLLBACK_INSPECT}\"
  printf '%s\n' \"\${ROLLBACK_INSPECT}\" | grep -q '^next_q_party0=1$'
  printf '%s\n' \"\${ROLLBACK_INSPECT}\" | grep -q '^next_q_party1=2$'

  echo '== transcript-history-mismatch =='
  HISTORY_DIR='${STATE_BASE}-history'
  rm -rf \"\${HISTORY_DIR}\"
  \"\${BIN}\" setup \"\${HISTORY_DIR}\"
  HISTORY_SIGN_OUT=\$("\${BIN}" sign \"\${HISTORY_DIR}\" 'sid-history-good' '${MESSAGE_HEX}')
  printf '%s\n' \"\${HISTORY_SIGN_OUT}\"
  TRANSCRIPT_HASH=\$(printf '%s\n' \"\${HISTORY_SIGN_OUT}\" | awk -F= '/^transcript_hash=/{print \$2}')
  if [[ -z \"\${TRANSCRIPT_HASH}\" ]]; then
    echo 'failed to extract transcript hash for history-mismatch scenario' >&2
    exit 1
  fi
  ZERO_HASH=\$(printf '0%.0s' \$(seq 1 \${#TRANSCRIPT_HASH}))
  sed -i \"0,/\${TRANSCRIPT_HASH}/s//\${ZERO_HASH}/\" \"\${HISTORY_DIR}/party0.log\"
  if \"\${BIN}\" sign \"\${HISTORY_DIR}\" 'sid-history-next' '${MESSAGE_HEX}' >/tmp/mpc-libote-history.out 2>/tmp/mpc-libote-history.err; then
    echo 'history mismatch unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-history.err
  grep -q 'Party state logs disagree on session history' /tmp/mpc-libote-history.err
  HISTORY_INSPECT=\$("\${BIN}" inspect \"\${HISTORY_DIR}\")
  printf '%s\n' \"\${HISTORY_INSPECT}\"
  printf '%s\n' \"\${HISTORY_INSPECT}\" | grep -q '^next_q_party0=2$'
  printf '%s\n' \"\${HISTORY_INSPECT}\" | grep -q '^next_q_party1=2$'

  echo '== malformed-transcript-line =='
  MALFORMED_TRANSCRIPT_DIR='${STATE_BASE}-malformed-transcript'
  rm -rf \"\${MALFORMED_TRANSCRIPT_DIR}\"
  \"\${BIN}\" setup \"\${MALFORMED_TRANSCRIPT_DIR}\"
  \"\${BIN}\" sign \"\${MALFORMED_TRANSCRIPT_DIR}\" 'sid-malformed-good' '${MESSAGE_HEX}'
  sed -i 's/^transcript sid-malformed-good .*/transcript sid-malformed-good/' \"\${MALFORMED_TRANSCRIPT_DIR}/party0.log\"
  if \"\${BIN}\" sign \"\${MALFORMED_TRANSCRIPT_DIR}\" 'sid-malformed-next' '${MESSAGE_HEX}' >/tmp/mpc-libote-malformed-transcript.out 2>/tmp/mpc-libote-malformed-transcript.err; then
    echo 'malformed transcript line unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-malformed-transcript.err
  grep -q 'Malformed transcript line in state log' /tmp/mpc-libote-malformed-transcript.err
  if grep -q 'sid-malformed-next' \"\${MALFORMED_TRANSCRIPT_DIR}/party0.log\"; then
    echo 'malformed transcript scenario unexpectedly appended a new session' >&2
    exit 1
  fi

  echo '== malformed-reservation-line =='
  MALFORMED_RESERVATION_DIR='${STATE_BASE}-malformed-reservation'
  rm -rf \"\${MALFORMED_RESERVATION_DIR}\"
  \"\${BIN}\" setup \"\${MALFORMED_RESERVATION_DIR}\"
  \"\${BIN}\" sign \"\${MALFORMED_RESERVATION_DIR}\" 'sid-reservation-good' '${MESSAGE_HEX}'
  sed -i 's/^reserved sid-reservation-good .*/reserved sid-reservation-good/' \"\${MALFORMED_RESERVATION_DIR}/party0.log\"
  if \"\${BIN}\" sign \"\${MALFORMED_RESERVATION_DIR}\" 'sid-reservation-next' '${MESSAGE_HEX}' >/tmp/mpc-libote-malformed-reservation.out 2>/tmp/mpc-libote-malformed-reservation.err; then
    echo 'malformed reservation line unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-malformed-reservation.err
  grep -q 'Malformed reservation line in state log' /tmp/mpc-libote-malformed-reservation.err
  if grep -q 'sid-reservation-next' \"\${MALFORMED_RESERVATION_DIR}/party0.log\"; then
    echo 'malformed reservation scenario unexpectedly appended a new session' >&2
    exit 1
  fi

  echo '== malformed-terminal-line =='
  MALFORMED_TERMINAL_DIR='${STATE_BASE}-malformed-terminal'
  rm -rf \"\${MALFORMED_TERMINAL_DIR}\"
  \"\${BIN}\" setup \"\${MALFORMED_TERMINAL_DIR}\"
  \"\${BIN}\" sign \"\${MALFORMED_TERMINAL_DIR}\" 'sid-terminal-good' '${MESSAGE_HEX}'
  sed -i 's/^consumed sid-terminal-good$/consumed/' \"\${MALFORMED_TERMINAL_DIR}/party0.log\"
  if \"\${BIN}\" sign \"\${MALFORMED_TERMINAL_DIR}\" 'sid-terminal-next' '${MESSAGE_HEX}' >/tmp/mpc-libote-malformed-terminal.out 2>/tmp/mpc-libote-malformed-terminal.err; then
    echo 'malformed terminal line unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-malformed-terminal.err
  grep -q 'Malformed terminal line in state log' /tmp/mpc-libote-malformed-terminal.err
  if grep -q 'sid-terminal-next' \"\${MALFORMED_TERMINAL_DIR}/party0.log\"; then
    echo 'malformed terminal scenario unexpectedly appended a new session' >&2
    exit 1
  fi

  echo '== repeated-key-metadata =='
  REPEATED_KEY_DIR='${STATE_BASE}-repeated-key'
  rm -rf \"\${REPEATED_KEY_DIR}\"
  \"\${BIN}\" setup \"\${REPEATED_KEY_DIR}\"
  printf '%s\n' 'key repeated-key' >> \"\${REPEATED_KEY_DIR}/party0.log\"
  if \"\${BIN}\" sign \"\${REPEATED_KEY_DIR}\" 'sid-repeated-key' '${MESSAGE_HEX}' >/tmp/mpc-libote-repeated-key.out 2>/tmp/mpc-libote-repeated-key.err; then
    echo 'repeated key metadata unexpectedly succeeded' >&2
    exit 1
  fi
  cat /tmp/mpc-libote-repeated-key.err
  grep -q 'State log repeats key metadata' /tmp/mpc-libote-repeated-key.err
  if grep -q 'sid-repeated-key' \"\${REPEATED_KEY_DIR}/party0.log\"; then
    echo 'repeated key metadata scenario unexpectedly appended a new session' >&2
    exit 1
  fi

  echo '== wrong-share-burn =='
  BURN_DIR='${STATE_BASE}-wrong-share'
  rm -rf \"\${BURN_DIR}\"
  \"\${BIN}\" setup \"\${BURN_DIR}\"
  BURN_OUT=\$("\${BIN}" wrong-share-burn \"\${BURN_DIR}\" 'sid-burn' '${MESSAGE_HEX}')
  printf '%s\n' \"\${BURN_OUT}\"
  printf '%s\n' \"\${BURN_OUT}\" | grep -q '^party0_status=burned$'
  printf '%s\n' \"\${BURN_OUT}\" | grep -q '^party1_status=burned$'
  printf '%s\n' \"\${BURN_OUT}\" | grep -q '^party0_next_q=2$'
  printf '%s\n' \"\${BURN_OUT}\" | grep -q '^party1_next_q=2$'
"
