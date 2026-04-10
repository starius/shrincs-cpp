#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="${SHRINCS_REMOTE:-shrinks-dev}"
REMOTE_DIR="${SHRINCS_REMOTE_DIR:-/root/shrincs-cpp}"

rsync -az --delete \
  --exclude '.git' \
  --exclude '.sources' \
  --exclude '.build' \
  --exclude '.deps' \
  --exclude '2203.pdf' \
  --exclude '2290.pdf' \
  "${ROOT_DIR}/" \
  "${REMOTE}:${REMOTE_DIR}/"
