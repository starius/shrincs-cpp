#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=tools/libote-local-common.sh
source "${ROOT_DIR}/tools/libote-local-common.sh"

usage() {
  cat >&2 <<'EOF'
Usage:
  mpc-libote-tls-certs.sh <directory> [days]

Generates two self-signed certificates for the network-backed libOTe
triple-worker flow:
  coordinator.crt / coordinator.key
  worker.crt / worker.key

The generated certificates are meant to be pinned explicitly by path.
EOF
}

generate_pair() {
  local out_dir="$1"
  local name="$2"
  local days="$3"
  local cert_path="${out_dir}/${name}.crt"
  local key_path="${out_dir}/${name}.key"

  if [[ -e "${cert_path}" || -e "${key_path}" ]]; then
    echo "Refusing to overwrite existing file(s) for ${name} in ${out_dir}." >&2
    exit 1
  fi

  openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
    -keyout "${key_path}" \
    -out "${cert_path}" \
    -days "${days}" \
    -subj "/CN=${name}" \
    >/dev/null 2>&1
}

main() {
  require_nix_develop

  if [[ $# -lt 1 || $# -gt 2 ]]; then
    usage
    exit 1
  fi

  local out_dir="$1"
  local days="${2:-365}"

  mkdir -p "${out_dir}"
  generate_pair "${out_dir}" "coordinator" "${days}"
  generate_pair "${out_dir}" "worker" "${days}"

  printf 'coordinator_cert=%s\n' "${out_dir}/coordinator.crt"
  printf 'coordinator_key=%s\n' "${out_dir}/coordinator.key"
  printf 'worker_cert=%s\n' "${out_dir}/worker.crt"
  printf 'worker_key=%s\n' "${out_dir}/worker.key"
}

main "$@"
