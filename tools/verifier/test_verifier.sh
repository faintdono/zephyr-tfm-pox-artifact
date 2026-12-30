#!/usr/bin/env bash
#
# test_verifier.sh - regression suite for the PoX token verifier.
#
# Takes one GOOD token (verified end-to-end by the device demo),
# synthesizes a family of tampered tokens from it, and asserts the
# verifier's verdict on each:
#   - the good token verifies (positive control)
#   - every tampered token is rejected (exit != 0)
#
# COSE re-signing uses the same dev IAK as keys/private_key.pem, so a
# tampered payload still carries a structurally valid outer signature
# and only the claim-level and reference checks can catch it.
#
# Usage:
#   tools/verifier/test_verifier.sh [good_token.cbor]
#     default: build/tokens/token_att.cbor
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$(cd "$HERE/../.." && pwd)"
GOOD="${1:-$APP_DIR/build/tokens/token_att.cbor}"
[ -f "$GOOD" ] || { echo "good token not found: $GOOD (run tools/pox demo first)" >&2; exit 1; }

# Reuse verify.sh's venv (it bootstraps deps on first use).
[ -x "$HERE/.venv/bin/python3" ] || "$HERE/verify.sh" "$GOOD" >/dev/null 2>&1 || true
PY="$HERE/.venv/bin/python3"
[ -x "$PY" ] || PY=python3

exec "$PY" "$HERE/test_verifier.py" "$GOOD" "$HERE"
