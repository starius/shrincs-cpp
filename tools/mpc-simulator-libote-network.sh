#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat >&2 <<'EOF'
Usage:
  mpc-simulator-libote-network.sh \
    <remote-addr> <cert> <key> <peer-cert> \
    <simulator-command> [simulator-args...]

This is a thin wrapper around mpc-simulator-libote.sh that enables the
TLS-backed remote triple-worker transport.
EOF
}

if [[ $# -lt 5 ]]; then
  usage
  exit 1
fi

remote_addr="$1"
cert_path="$2"
key_path="$3"
peer_cert_path="$4"
shift 4

if [[ ! -f "${cert_path}" ]]; then
  echo "Missing local certificate: ${cert_path}" >&2
  exit 1
fi

if [[ ! -f "${key_path}" ]]; then
  echo "Missing local key: ${key_path}" >&2
  exit 1
fi

if [[ ! -f "${peer_cert_path}" ]]; then
  echo "Missing pinned peer certificate: ${peer_cert_path}" >&2
  exit 1
fi

export SHRINCS_LIBOTE_REMOTE_ADDR="${remote_addr}"
export SHRINCS_LIBOTE_TLS_CERT="${cert_path}"
export SHRINCS_LIBOTE_TLS_KEY="${key_path}"
export SHRINCS_LIBOTE_TLS_PEER_CERT="${peer_cert_path}"

exec "${ROOT_DIR}/tools/mpc-simulator-libote.sh" "$@"
