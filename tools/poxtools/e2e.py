"""e2e.py - end-to-end Verifier check of the no-auth adversary runs.

After `tools/pox demo --no-auth [--symmetric]`, build/demo.log holds, for
each path (A: dedicated partition, B: IA extension):
  - the token of the honest run (harvested by tokens.py), and
  - the tokens the device returned for the redirected request (S3: faddr
    changed to sample_function2) and the substituted input (S4: input 11
    instead of 10), printed by pox_test.c as "e2e S3 A cbor (N bytes):".

This script runs the Verifier on those device-issued tokens:
  T1  redirected token vs. the Verifier's reference (sample_function1)  -> reject
  T5  substituted-input token vs. the requested input (10)             -> reject
  T6  honest token vs. an altered / truncated received output          -> reject
  T7  honest token vs. a new challenge                                 -> reject
Each T1/T5 token is also verified against what the device really ran
(control, accept), which shows the reject comes from that one claim.

Usage (from the app directory, with the launcher's python):
    PYTHONPATH=tools python3 -m poxtools.e2e
"""
import re
import subprocess
import sys
from pathlib import Path

from . import creds, env, tokens

VERIFY = str(env.TOOLS / "verifier" / "verify.sh")
REQ_INPUT = (10).to_bytes(4, "little").hex()
SUB_INPUT = (11).to_bytes(4, "little").hex()
# pox_test.c: the adversary runs use each path's second nonce.
ADV_NONCE = {"A": creds.NONCE2, "B": creds.NONCE4}
RUN_NONCE = {"A": creds.NONCE, "B": creds.NONCE3}


def adversary_tokens(log):
    """{(id, path): (token bytes, received output bytes)}"""
    lines = Path(log).read_bytes().decode("utf-8", "replace").splitlines()
    found, i = {}, 0
    while i < len(lines):
        m = re.search(r"e2e (S\d+) ([AB]) out \((\d+) bytes\):((?: [0-9A-F]{2})*)", lines[i])
        if not m:
            i += 1
            continue
        out = bytes(int(x, 16) for x in m.group(4).split())
        c = re.search(r"e2e (S\d+) ([AB]) cbor \((\d+) bytes\):", lines[i + 1])
        if not c or c.group(1, 2) != m.group(1, 2):
            sys.exit(f"e2e: no token after {lines[i]!r}")
        n, data, j = int(c.group(3)), bytearray(), i + 2
        while len(data) < n and j < len(lines):
            data += bytes(int(x, 16) for x in re.findall(r"\b([0-9A-F]{2})\b", lines[j]))
            j += 1
        found[m.group(1, 2)] = (bytes(data[:n]), out)
        i = j
    return found


def main():
    log = env.BUILD_DIR / "demo.log"
    elf = env.BUILD_DIR / "zephyr" / "zephyr.elf"
    outdir = env.BUILD_DIR / "tokens"
    meas = []
    for d in tokens.boot_measurements(env.MERGED_HEX):
        meas += ["--measurement", d.hex()]

    def verify(tok, function, input_hex, out, nonce):
        r = subprocess.run([VERIFY, str(tok), "--elf", str(elf),
                            "--function", function, "--input", input_hex,
                            "--output", out.hex(), "--nonce", nonce.hex()] + meas,
                           capture_output=True, text=True)
        why = [l for l in (r.stdout + r.stderr).splitlines() if l.strip()]
        return r.returncode == 0, (why[-1].strip() if why else "")

    cases = []   # (name, token path, function, input, output, nonce, expect accept)
    adv = adversary_tokens(log)
    for path in ("A", "B"):
        for sid in ("S3", "S4"):
            if (sid, path) not in adv:
                sys.exit(f"e2e: no {sid} token for path {path} in {log} "
                         "(needs a --no-auth demo build)")
        t3, o3 = adv[("S3", path)]
        t4, o4 = adv[("S4", path)]
        p3 = outdir / f"e2e_S3_{path}.cbor"
        p4 = outdir / f"e2e_S4_{path}.cbor"
        p3.write_bytes(t3)
        p4.write_bytes(t4)
        n = ADV_NONCE[path]
        cases += [
            (f"T1 {path}: redirected token vs reference F", p3,
             "sample_function1", REQ_INPUT, o3, n, False),
            (f"T1 {path}: control, vs the function that ran", p3,
             "sample_function2", REQ_INPUT, o3, n, True),
            (f"T5 {path}: substituted-input token vs requested input", p4,
             "sample_function1", REQ_INPUT, o4, n, False),
            (f"T5 {path}: control, vs the input that ran", p4,
             "sample_function1", SUB_INPUT, o4, n, True),
        ]
    good = dict(zip(("A", "B"), zip(tokens.extract(log, outdir), tokens.outputs(log))))
    # extract() clears token_*.cbor only; the e2e_* files written above stay.
    for path, (tok, out) in good.items():
        n = RUN_NONCE[path]
        altered = bytes([out[0] ^ 0x01]) + out[1:]
        cases += [
            (f"T6 {path}: control, honest token and output", tok,
             "sample_function1", REQ_INPUT, out, n, True),
            (f"T6 {path}: received output altered", tok,
             "sample_function1", REQ_INPUT, altered, n, False),
            (f"T6 {path}: received output longer than attested", tok,
             "sample_function1", REQ_INPUT, out + b"\x00", n, False),
            (f"T7 {path}: earlier token for a new challenge", tok,
             "sample_function1", REQ_INPUT, out, ADV_NONCE[path], False),
        ]

    print("=== end-to-end Verifier check (device-issued tokens) ===")
    passed = 0
    for name, tok, fn, inp, out, nonce, expect in cases:
        ok, why = verify(tok, fn, inp, out, nonce)
        good_case = ok == expect
        passed += good_case
        print(f"  {name:52s} want:{'accept' if expect else 'reject'} "
              f"got:{'accept' if ok else 'reject'} {'PASS' if good_case else 'FAIL'}"
              + (f"\n      {why}" if not ok else ""))
    print(f"=== e2e: {passed}/{len(cases)} passed ===")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
