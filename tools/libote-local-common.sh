#!/usr/bin/env bash
set -euo pipefail

TOOLS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${TOOLS_DIR}/.." && pwd)"

shrincs_libote_base_ot_profile() {
  local raw="${SHRINCS_LIBOTE_BASE_OT_PROFILE:-}"
  local lower

  if [[ -z "${raw}" ]]; then
    case "$(uname -m)" in
      x86_64|amd64)
        raw="mr_kyber"
        ;;
      *)
        raw="mr"
        ;;
    esac
  fi

  lower="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    mr_kyber|mr)
      printf '%s\n' "${lower}"
      ;;
    *)
      echo "SHRINCS_LIBOTE_BASE_OT_PROFILE must be 'mr_kyber' or 'mr'." >&2
      exit 1
      ;;
  esac
}

shrincs_libote_cpu_accel_profile() {
  local raw="${SHRINCS_LIBOTE_CPU_ACCEL_PROFILE:-auto}"
  local lower

  lower="$(printf '%s' "${raw}" | tr '[:upper:]' '[:lower:]')"
  case "${lower}" in
    auto|portable|x86|arm)
      printf '%s\n' "${lower}"
      ;;
    *)
      echo \
        "SHRINCS_LIBOTE_CPU_ACCEL_PROFILE must be 'auto', 'portable'," \
        "'x86', or 'arm'." >&2
      exit 1
      ;;
  esac
}

shrincs_libote_variant_suffix() {
  local suffix=""

  case "$(shrincs_libote_base_ot_profile)" in
    mr_kyber)
      ;;
    *)
      suffix="-$(shrincs_libote_base_ot_profile)"
      ;;
  esac

  case "$(shrincs_libote_cpu_accel_profile)" in
    auto)
      ;;
    *)
      suffix="${suffix}-$(shrincs_libote_cpu_accel_profile)"
      ;;
  esac

  printf '%s\n' "${suffix}"
}

shrincs_libote_profile_suffix() {
  shrincs_libote_variant_suffix
}

shrincs_libote_silent_prefix() {
  printf '%s/.deps/libote-silent%s\n' \
    "${ROOT_DIR}" \
    "$(shrincs_libote_profile_suffix)"
}

shrincs_libote_prefix() {
  printf '%s/.deps/libote%s\n' \
    "${ROOT_DIR}" \
    "$(shrincs_libote_profile_suffix)"
}

shrincs_libote_emit_base_ot_flags() {
  case "$(shrincs_libote_base_ot_profile)" in
    mr_kyber)
      cat <<'EOF'
-DENABLE_MR=OFF
-DENABLE_MR_KYBER=ON
-DENABLE_SODIUM=OFF
-DFETCH_SODIUM=OFF
-DENABLE_RELIC=OFF
-DFETCH_RELIC=OFF
EOF
      ;;
    mr)
      cat <<'EOF'
-DENABLE_MR=ON
-DENABLE_MR_KYBER=OFF
-DENABLE_SODIUM=ON
-DFETCH_SODIUM=ON
-DENABLE_RELIC=OFF
-DFETCH_RELIC=OFF
EOF
      ;;
  esac
}

shrincs_libote_emit_cpu_accel_flags() {
  local arch
  arch="$(uname -m)"

  case "$(shrincs_libote_cpu_accel_profile)" in
    auto)
      case "${arch}" in
        x86_64|amd64)
          cat <<'EOF'
-DENABLE_PORTABLE_AES=OFF
-DENABLE_ARM_AES=OFF
EOF
          ;;
        aarch64|arm64)
          cat <<'EOF'
-DENABLE_SSE=OFF
-DENABLE_AVX=OFF
-DENABLE_AVX2=OFF
-DENABLE_AVX512=OFF
-DENABLE_BMI2=OFF
-DENABLE_PORTABLE_AES=OFF
-DENABLE_ARM_AES=ON
EOF
          ;;
        *)
          cat <<'EOF'
-DENABLE_SSE=OFF
-DENABLE_AVX=OFF
-DENABLE_AVX2=OFF
-DENABLE_AVX512=OFF
-DENABLE_BMI2=OFF
-DENABLE_PORTABLE_AES=ON
-DENABLE_ARM_AES=OFF
EOF
          ;;
      esac
      ;;
    portable)
      cat <<'EOF'
-DENABLE_SSE=OFF
-DENABLE_AVX=OFF
-DENABLE_AVX2=OFF
-DENABLE_AVX512=OFF
-DENABLE_BMI2=OFF
-DENABLE_PORTABLE_AES=ON
-DENABLE_ARM_AES=OFF
EOF
      ;;
    x86)
      case "${arch}" in
        x86_64|amd64)
          cat <<'EOF'
-DENABLE_PORTABLE_AES=OFF
-DENABLE_ARM_AES=OFF
EOF
          ;;
        *)
          echo \
            "SHRINCS_LIBOTE_CPU_ACCEL_PROFILE=x86 requires an x86_64 host." \
            >&2
          exit 1
          ;;
      esac
      ;;
    arm)
      case "${arch}" in
        aarch64|arm64)
          cat <<'EOF'
-DENABLE_SSE=OFF
-DENABLE_AVX=OFF
-DENABLE_AVX2=OFF
-DENABLE_AVX512=OFF
-DENABLE_BMI2=OFF
-DENABLE_PORTABLE_AES=OFF
-DENABLE_ARM_AES=ON
EOF
          ;;
        *)
          echo \
            "SHRINCS_LIBOTE_CPU_ACCEL_PROFILE=arm requires an arm64 host." \
            >&2
          exit 1
          ;;
      esac
      ;;
  esac
}

shrincs_paramset() {
  local raw="${SHRINCS_PARAMSET:-L}"
  local upper

  upper="$(printf '%s' "${raw}" | tr '[:lower:]' '[:upper:]')"
  case "${upper}" in
    L|B)
      printf '%s\n' "${upper}"
      ;;
    *)
      echo "SHRINCS_PARAMSET must be 'L' or 'B'." >&2
      exit 1
      ;;
  esac
}

shrincs_paramset_lower() {
  printf '%s\n' "$(shrincs_paramset | tr '[:upper:]' '[:lower:]')"
}

shrincs_paramset_compile_define() {
  printf 'SHRINCS_%s\n' "$(shrincs_paramset)"
}

shrincs_paramset_cmake_build_dir() {
  local base_dir="$1"
  printf '%s-%s\n' "${base_dir}" "$(shrincs_paramset_lower)"
}

shrincs_paramset_stateful_q_range_default() {
  case "$(shrincs_paramset)" in
    L)
      printf '207\n'
      ;;
    B)
      printf '159\n'
      ;;
  esac
}

shrincs_paramset_top_xmss_leaf_range_default() {
  printf '4096\n'
}

require_nix_develop() {
  if [[ -n "${IN_NIX_SHELL:-}" ]]; then
    return 0
  fi

  echo "Run this command under 'nix develop' or 'nix develop -c ...'." >&2
  exit 1
}

prefix_has_archive() {
  local prefix="$1"
  local archive_name="$2"

  [[ -f "${prefix}/lib/${archive_name}" || -f "${prefix}/lib64/${archive_name}" ]]
}

prefix_has_cmake_config() {
  local prefix="$1"
  local package_name="$2"

  [[ -f "${prefix}/lib/cmake/${package_name}/${package_name}Config.cmake" ||
     -f "${prefix}/lib64/cmake/${package_name}/${package_name}Config.cmake" ]]
}

ensure_libote_silent() {
  require_nix_develop

  local prefix
  prefix="$(shrincs_libote_silent_prefix)"

  if ! prefix_has_archive "${prefix}" "liblibOTe.a" ||
     ! prefix_has_cmake_config "${prefix}" "libOTe"; then
    "${ROOT_DIR}/tools/bootstrap-libote-silent.sh"
  fi
}

ensure_libote() {
  require_nix_develop

  local prefix
  prefix="$(shrincs_libote_prefix)"

  if ! prefix_has_archive "${prefix}" "liblibOTe.a"; then
    "${ROOT_DIR}/tools/bootstrap-mpc.sh"
  fi
}

rebuild_release_tool() {
  local source_dir="$1"
  local build_dir
  local prefix_path="$3"

  require_nix_develop
  build_dir="$(shrincs_paramset_cmake_build_dir "$2")"

  rm -rf "${build_dir}"
  cmake -S "${source_dir}" -B "${build_dir}" -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="${prefix_path}" \
    -DSHRINCS_PARAMSET="$(shrincs_paramset)"
  cmake --build "${build_dir}"
}
