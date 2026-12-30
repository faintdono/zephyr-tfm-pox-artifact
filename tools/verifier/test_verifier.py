#!/usr/bin/env python3
"""Regression suite for the PoX token verifier.

Synthesizes tampered tokens from one good token and asserts the
verifier accepts the good one and rejects every tampered one.

Invoked via test_verifier.sh (which supplies the venv). Args:
    test_verifier.py <good_token.cbor> <verifier_dir>
"""

import subprocess
import sys
import tempfile
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import load_pem_private_key

# CBOR claim labels (must match tfm_attest_iat_defs.h / pox_common.h).
FADDR = -75012
INPUT_VALUE = -75014
OUTPUT_VALUE = -75016
SEQ = -65541
# Labels of older token layouts; a current token must not carry them.
RETIRED_BOOT_EPOCH = -65539
RETIRED_FUNC_HASH = -75013
RETIRED_INPUT_HASH = -75015
RETIRED_SESS_SIG = -65540
CHALLENGE = -75008
SW_COMPONENTS = -75006
MEASUREMENT_VALUE = 2

GOOD = Path(sys.argv[1])
HERE = Path(sys.argv[2])
IAK = load_pem_private_key((HERE / "keys" / "private_key.pem").read_bytes(),
                           password=None)


def raw_sign(key, data):
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# --- take the good token apart -------------------------------------------
_tag = cbor2.loads(GOOD.read_bytes())
if _tag.tag != 18:
    sys.exit("expected a COSE_Sign1 (tag 18) token: the suite re-signs "
             "tampered tokens with the IAK, so pass a token from an "
             "asymmetric demo run")
PROTECTED, UNPROT, GOOD_PAYLOAD, _ = _tag.value
BASE = cbor2.loads(GOOD_PAYLOAD)


def build_token(payload_map, *, resign_cose=True, break_cose=False):
    """Encode payload_map and wrap it as COSE_Sign1."""
    payload = cbor2.dumps(payload_map)
    if resign_cose:
        tbs = cbor2.dumps(["Signature1", PROTECTED, b"", payload])
        sig = raw_sign(IAK, tbs)
    else:
        sig = _tag.value[3]  # keep the original signature -> will mismatch
    if break_cose:
        sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    return cbor2.dumps(cbor2.CBORTag(18, [PROTECTED, UNPROT, payload, sig]))


def run_verifier(token_bytes, references=True, input_reference=True,
                 output=None, nonce=None, measurements=None):
    """Return check_iat's exit code (0 = accepted). The PoX references
    are the good token's own values: these cases test the checks, not
    a particular build."""
    with tempfile.NamedTemporaryFile(suffix=".cbor", delete=False) as f:
        f.write(token_bytes)
        path = f.name
    cmd = [sys.executable, str(HERE / "scripts" / "check_iat"),
           "-t", "PSA-IoT-Profile1-token",
           "-k", str(HERE / "keys" / "private_key.pem"),
           "--pox-key", str(HERE / "keys" / "pox_verifier_pub.pem")]
    if references:
        cmd += ["--faddr", "{:x}".format(BASE[FADDR])]
        if input_reference:
            cmd += ["--input", BASE[INPUT_VALUE].hex()]
        # The output the verifier received: the good token's own value
        # unless a case says otherwise; "" means none given.
        out = BASE[OUTPUT_VALUE] if output is None else output
        if out != b"":
            cmd += ["--output", out.hex()]
    if nonce is not None:
        cmd += ["--nonce", nonce.hex()]
    for d in measurements or []:
        cmd += ["--measurement", d.hex()]
    cmd.append(path)
    env = {"PYTHONPATH": str(HERE)}
    import os
    env = {**os.environ, **env}
    r = subprocess.run(cmd, capture_output=True, env=env)
    Path(path).unlink(missing_ok=True)
    return r.returncode


# --- cases: (name, token_bytes, expect_accept) ---------------------------
cases = []

# 0. positive control: the good token, unaltered.
cases.append(("good token (positive control)", GOOD.read_bytes(), True))

# 1. a token from a build that still bound a boot epoch (retired label).
m = dict(BASE); m[RETIRED_BOOT_EPOCH] = 1
cases.append(("retired POX_BOOT_EPOCH present", build_token(m), False))

# 2. sequence number above INT64_MAX (the device stores at most that).
m = dict(BASE); m[SEQ] = 1 << 63
cases.append(("POX_SEQ above INT64_MAX", build_token(m), False))

# 3. non-positive sequence number.
m = dict(BASE); m[SEQ] = 0
cases.append(("POX_SEQ zero", build_token(m), False))

# 4. broken outer COSE signature (flip a byte in the signature).
cases.append(("broken COSE_Sign1 signature",
              build_token(dict(BASE), break_cose=True), False))

# 5. payload tampered without re-signing the COSE envelope.
m = dict(BASE); m[FADDR] = (BASE[FADDR] + 8) & 0xFFFFFFFF
cases.append(("payload edited, COSE not re-signed",
              build_token(m, resign_cose=False), False))

# 6. Another function ran: the address is not the one the verifier
#    expects. F's code has no claim of its own (SW_COMPONENTS covers
#    it), so this reference check is what ties the token to F.
m = dict(BASE); m[FADDR] = (BASE[FADDR] + 4) & 0xFFFFFFFF
cases.append(("FUNCTION_ADDRESS differs from reference", build_token(m), False))

# 7. FUNCTION_ADDRESS claim removed.
m = dict(BASE); del m[FADDR]
cases.append(("missing FUNCTION_ADDRESS", build_token(m), False))

# 8. Good token but no references supplied: a PoX check without a
#    function reference must refuse instead of passing on format alone.
cases.append(("good token, no PoX references given", GOOD.read_bytes(), False,
              {"references": False}))

# 9. INPUT_VALUE altered (input substituted): caught by the input
#    reference.
m = dict(BASE); m[INPUT_VALUE] = bytes([BASE[INPUT_VALUE][0] ^ 0xFF]) + BASE[INPUT_VALUE][1:]
cases.append(("INPUT_VALUE differs from reference", build_token(m), False))

# 10. Good token, function reference only: the verifier did not choose
#     the input and reads it from INPUT_VALUE.
cases.append(("good token, input taken from INPUT_VALUE", GOOD.read_bytes(), True,
              {"input_reference": False}))

# 11. INPUT_VALUE claim removed: every token must say what F ran on.
m = dict(BASE); del m[INPUT_VALUE]
cases.append(("missing INPUT_VALUE", build_token(m), False,
              {"input_reference": False}))

# 12. INPUT_VALUE longer than the device ever emits.
m = dict(BASE); m[INPUT_VALUE] = bytes(65)
cases.append(("INPUT_VALUE over 64 bytes", build_token(m), False,
              {"input_reference": False}))

# 13-15. Claims of older token layouts: a current device never emits
#        them, so their presence marks a token from an old build.
for label, name in ((RETIRED_FUNC_HASH, "FUNCTION_HASH"),
                    (RETIRED_INPUT_HASH, "INPUT_HASH"),
                    (RETIRED_SESS_SIG, "POX_SESSION_SIGNATURE")):
    m = dict(BASE); m[label] = bytes(64 if label == RETIRED_SESS_SIG else 32)
    cases.append((f"retired claim {name} present", build_token(m), False))


# 16. Output substituted: the token attests a value other than the one
#     the verifier received.
m = dict(BASE); m[OUTPUT_VALUE] = bytes([BASE[OUTPUT_VALUE][0] ^ 0xFF]) + BASE[OUTPUT_VALUE][1:]
cases.append(("EXECUTION_VALUE differs from received output", build_token(m), False))

# 17. Truncated output: the caller chose a shorter attested length, so
#     only a prefix of what the verifier received is attested.
m = dict(BASE); m[OUTPUT_VALUE] = BASE[OUTPUT_VALUE][:1]
cases.append(("EXECUTION_VALUE shorter than received output", build_token(m), False,
              {"output": BASE[OUTPUT_VALUE] + b"\x00"}))

# 18. EXECUTION_VALUE claim removed.
m = dict(BASE); del m[OUTPUT_VALUE]
cases.append(("missing EXECUTION_VALUE", build_token(m), False))

# 19. EXECUTION_VALUE longer than the device ever emits.
m = dict(BASE); m[OUTPUT_VALUE] = bytes(33)
cases.append(("EXECUTION_VALUE over 32 bytes", build_token(m), False,
              {"output": bytes(33)}))

# 20. Good token but no received output given: refuse.
cases.append(("good token, no received output given", GOOD.read_bytes(), False,
              {"output": b""}))


# 21-24. Freshness and boot state: CHALLENGE must equal the nonce the
#        verifier sent, and SW_COMPONENTS must report exactly the
#        reference measurements of the images it built.
GOOD_NONCE = BASE[CHALLENGE]
GOOD_MEAS = [c[MEASUREMENT_VALUE] for c in BASE[SW_COMPONENTS]]
other_nonce = bytes([GOOD_NONCE[0] ^ 0x01]) + GOOD_NONCE[1:]
unknown = bytes([GOOD_MEAS[0][0] ^ 0x01]) + GOOD_MEAS[0][1:]
cases.append(("good token, challenge and measurements match", GOOD.read_bytes(), True,
              {"nonce": GOOD_NONCE, "measurements": GOOD_MEAS}))
cases.append(("CHALLENGE differs from the nonce sent", GOOD.read_bytes(), False,
              {"nonce": other_nonce, "measurements": GOOD_MEAS}))
cases.append(("SW_COMPONENTS reports an unknown measurement", GOOD.read_bytes(), False,
              {"nonce": GOOD_NONCE, "measurements": [unknown] + GOOD_MEAS[1:]}))
cases.append(("SW_COMPONENTS lacks a reference measurement", GOOD.read_bytes(), False,
              {"nonce": GOOD_NONCE, "measurements": GOOD_MEAS + [unknown]}))


# --- run ------------------------------------------------------------------
print("=== PoX verifier regression suite ===")
print(f"good token: {GOOD}")
print(f"{len(cases)} cases (1 positive control, {len(cases) - 1} tampered)\n")

passed = 0
for name, tok, expect_accept, *opts in cases:
    rc = run_verifier(tok, **(opts[0] if opts else {}))
    accepted = (rc == 0)
    ok = (accepted == expect_accept)
    verdict = "accept" if accepted else "reject"
    want = "accept" if expect_accept else "reject"
    print(f"  {name:52s} want:{want:6s} got:{verdict:6s} "
          f"{'PASS' if ok else 'FAIL'}")
    passed += ok

total = len(cases)
print(f"\n=== verifier regression: {passed}/{total} passed ===")
sys.exit(0 if passed == total else 1)
