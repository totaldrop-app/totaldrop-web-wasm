#!/bin/sh
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Isolated sub-platform artifact & provenance verifier for `web-wasm32-baseline-wasm32` (ADR 0020).

set -eu

UNIT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$UNIT_DIR/../../.." && pwd)
RECIPE="$UNIT_DIR/RECIPE.toml"
WORKFLOW="$REPO_ROOT/.github/workflows/pkg-wasm32-baseline-wasm32.yml"

if [ "${1:-}" = "--check-recipe" ]; then
  [ -f "$RECIPE" ] || { echo "missing $RECIPE" >&2; exit 1; }
  [ -f "$WORKFLOW" ] || { echo "missing workflow $WORKFLOW" >&2; exit 1; }
  sh -n "$UNIT_DIR/build.sh"
  sh -n "$UNIT_DIR/verify.sh"
  if grep -Eq 'id-token:[[:space:]]*write|attestations:[[:space:]]*write|actions/attest-build-provenance|tags:' "$WORKFLOW"; then
    echo "unsafe release tag or OIDC/attestation trigger active in shelved workflow $WORKFLOW" >&2
    exit 1
  fi
  echo "verify check ok: web-wasm32-baseline-wasm32"
  exit 0
fi

ART_DIR="${1:?usage: verify.sh [--check-recipe | <artifact-dir>]}"
[ -f "$ART_DIR/totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz" ] || { echo "missing artifact $ART_DIR/totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz" >&2; exit 1; }
[ -s "$ART_DIR/totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz" ] || { echo "empty artifact $ART_DIR/totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz" >&2; exit 1; }
[ -f "$ART_DIR/SHA256SUMS" ] || { echo "missing $ART_DIR/SHA256SUMS" >&2; exit 1; }
(cd "$ART_DIR" && sha256sum -c SHA256SUMS)

members=$(tar -tzf "$ART_DIR/totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz")
old_ifs=$IFS
IFS='
'
set -f
for entry in $members; do
  case "$entry" in
    /*|..|../*|*/..|*/../*)
      echo "unsafe path in totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz: $entry" >&2
      exit 1
      ;;
  esac
done
set +f
IFS=$old_ifs
printf '%s\n' "$members" | grep -Eq '/wasm/[^/]+\.wasm$' || { echo "missing wasm/*.wasm in totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz" >&2; exit 1; }
printf '%s\n' "$members" | grep -q 'LICENSES/' || { echo "missing LICENSES/ in totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz" >&2; exit 1; }
echo "artifact verified: $ART_DIR/totaldrop-web-wasm-0.3.0-beta.6-baseline.tar.gz"
