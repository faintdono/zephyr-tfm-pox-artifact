#!/usr/bin/env bash
#
# verify.sh - verify a PoX/IAT token dumped by the demo.
#
# Runs the bundled iat-verifier (modified for the PoX claim set) with
# the dev keys from keys/:
#   keys/private_key.pem     COSE signing key (IAK == standalone PoX
#                            partition key in the dev build) - check_iat
#                            derives the public half for verification
#   keys/pox_verifier_pub.pem  session-auth verifier public key;
#                            selects the PoX claim set
#   keys/symmetric_key.bin   HMAC-SHA256 key for COSE_Mac0 tokens
#                            (TF-M's dummy symmetric IAK == symmetric PoX
#                            partition key in the dev build); used
#                            automatically when the token is a COSE_Mac0
#
# Usage:
#   tools/verifier/verify.sh <token.cbor> --elf <zephyr.elf>
#                            --function <name> --output <hex> [--input <hex>]
#                            [extra check_iat args]
#
# A PoX token is only checked against a reference for the attested
# function: --elf with --function (or --faddr). --input also pins the
# input; without it the token's own INPUT_VALUE is reported. --output
# is the output received from the non-secure side; EXECUTION_VALUE must
# equal it, value and length.
# --nonce <hex> pins CHALLENGE to the nonce the verifier sent, and each
# --measurement <hex> names the SHA-256 of an image the verifier built
# (tools/pox demo reads them from the flashed hex); SW_COMPONENTS must
# report exactly those.
# --no-pox-reference checks the format alone.
#
# Python dependencies (cbor2, pycose, cryptography) are installed
# automatically into tools/verifier/.venv on first run.
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
TOKEN="${1:?usage: verify.sh <token.cbor> [extra args]}"
shift

# --- python with deps: prefer our venv, else a python that already ---
# --- has them, else bootstrap the venv (one-time). -------------------
# cbor2 pinned <6: pycose 1.1.0 cannot parse COSE messages against
# cbor2 6.x (changed tag handling). The check also rejects a stale
# venv holding cbor2 6.x so it gets rebuilt.
DEPS='import cbor2, pycose, cryptography, ecdsa, yaml, yaml_include, elftools; from importlib.metadata import version; assert int(version("cbor2").split(".")[0]) < 6'
PKGS=('cbor2<6' pycose cryptography ecdsa pyyaml pyyaml-include pyelftools)
VENV_PY="$HERE/.venv/bin/python3"
if [ -x "$VENV_PY" ] && "$VENV_PY" -c "$DEPS" 2>/dev/null; then
    PY="$VENV_PY"
elif python3 -c "$DEPS" 2>/dev/null; then
    PY="$(command -v python3)"
else
    echo ">>> bootstrapping $HERE/.venv (${PKGS[*]})" >&2
    python3 -m venv "$HERE/.venv"
    "$VENV_PY" -m pip -q install --upgrade pip
    "$VENV_PY" -m pip -q install "${PKGS[@]}"
    PY="$VENV_PY"
fi

# COSE_Mac0 (CBOR tag 17, first byte 0xD1) is verified with the
# symmetric key; COSE_Sign1 (tag 18, 0xD2) with the ECDSA key.
if [ "$(head -c1 "$TOKEN" | od -An -tx1 | tr -d ' \n')" = "d1" ]; then
    KEYARGS=(-m mac -k "$HERE/keys/symmetric_key.bin")
else
    KEYARGS=(-k "$HERE/keys/private_key.pem")
fi

PYTHONPATH="$HERE" exec "$PY" "$HERE/scripts/check_iat" \
    -t PSA-IoT-Profile1-token \
    "${KEYARGS[@]}" \
    --pox-key "$HERE/keys/pox_verifier_pub.pem" \
    -p \
    "$@" \
    "$TOKEN"
