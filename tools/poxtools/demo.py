"""demo.py - end-to-end PoX demonstration, on QEMU or on the LPC55S69.

  [1/4] VERIFIER  the build signs the request transcript with the
                  verifier's private key (creds.sign) and embeds the
                  credentials; the device holds only the public half.
  [2/4] PROVER    run the image: QEMU, or erase + flash + capture the
                  first boot on hardware. The NS app runs the function
                  through both PoX paths, then the security test.
  [3/4] PROVER    show what the secure side did and the adversarial
                  scenarios it rejected.
  [4/4] VERIFIER  extract the tokens from the console hex dumps and
                  verify them offline (COSE signature, claim formats,
                  function address and input against references).

Usage: tools/pox demo [--hw] [--no-build] [-v] [build options]
  --hw        run on the LPC55S69 instead of QEMU
  --no-build  reuse the existing build
  -v, -vv     verbose: full build output, request material, device
              console, token hexdumps, decoded claim sets
  e.g. tools/pox demo --no-auth | --case | --pristine

Returns 0 when every security scenario passed and every token
verified. Artifacts: build/demo.log, build/tokens/token_*.cbor.
"""

import argparse
import re
import subprocess
import tempfile

from . import build, creds, env, hw, qemu, resync, tokens
from .env import PoxError

DONE_RE = r"PoX security test: (\d+)/(\d+) scenarios passed"


def hr():
    print("─" * 60)


def say(title):
    print(f"\n\033[1m{title}\033[0m")
    hr()


def _build(cfg, verbose):
    if verbose:
        build.build(cfg)
        return
    # Quiet: west output to a file, progress lines to the terminal. A
    # failed build must stop the demo - piping through a filter once
    # masked the failure and demoed the PREVIOUS image unnoticed.
    with tempfile.NamedTemporaryFile("w", prefix="pox_build_", suffix=".log",
                                     delete=False) as f:
        try:
            build.build(cfg, out=f)
        except subprocess.CalledProcessError:
            f.flush()
            errs = [l for l in open(f.name, errors="replace")
                    if re.search(r"error|FAILED", l, re.I)][:10]
            print("".join(errs), end="")
            raise PoxError(f"build failed - full log: {f.name}")


def run(cfg, use_hw=False, do_build=True, verbose=False):
    """Run the demo; returns 0 on success, 1 on any failure."""
    logf = env.BUILD_DIR / "demo.log"
    token_dir = env.BUILD_DIR / "tokens"
    probe = hw.probe() if use_hw else None

    # ------------------------------------------------------------- verifier
    say("[1/4] VERIFIER — issue an authorization")
    if do_build:
        _build(cfg, verbose)
    else:
        print("  (--no-build: reusing the credentials already embedded)")
    d = lambda n: creds.define(n)
    print(f"  transcript version : v{d('POX_TEST_CREDS_TRANSCRIPT_VERSION')}")
    print(f"  bound function     : sample_function1 @ {d('POX_TEST_CREDS_FADDR')}")
    print("  signed with        : verifier private key (RFC 6979 P-256 test vector)")
    print("  device holds       : the PUBLIC half only — it cannot forge this")
    if verbose:
        print("\n  --- request material (src/pox_test_creds.h) ---")
        creds.show()

    # --------------------------------------------------------------- prover
    logf.unlink(missing_ok=True)
    if use_hw:
        say(f"[2/4] PROVER — flash {env.BOARD_HW} and execute under authorization")
        print("  erase (resets the ITS request counter) -> flash -> capture the run")
        # A demo build emits no benchmark CSV: no scenario expectation.
        rc = hw.capture(probe, env.MERGED_HEX, logf, 240, done="scenarios passed",
                        expect="", stall=120)
        if rc != hw.OK:
            raise PoxError("hardware capture failed - see the message above")
    else:
        say(f"[2/4] PROVER — run on QEMU ({env.BOARD_QEMU})")
        if not qemu.capture(logf, DONE_RE, 180, fail_re="FAIL: no token"):
            raise PoxError(f"demo did not finish - see {env.rel(logf)}")
    if not logf.exists() or logf.stat().st_size == 0:
        raise PoxError(f"no capture written to {logf}")
    text = logf.read_bytes().decode(errors="replace").replace("\0", "")
    m = re.search(DONE_RE, text)
    if not m:
        raise PoxError(f"device did not complete the run - see {env.rel(logf)}")
    print(f"  console: {env.rel(logf)}")
    if verbose:
        print("\n  --- device console ---")
        print(text)
        print("  --- end device console ---")

    # ------------------------------------------------- what the device did
    say("[3/4] PROVER — what the secure side did")
    run_part = text.split("PoX security test")[0]
    run_part = run_part[run_part.find("PoX function run"):] if "PoX function run" in run_part else ""
    shown = [l.strip() for l in run_part.splitlines()
             if re.search(r"function|path:|output|token \(", l)]
    for l in shown[:12]:
        print(f"  {l}")
    print()
    sec = text[text.find("PoX security test"):]
    for l in sec.splitlines():
        if re.search(r"--- path:|\[[SX]\d+\].*status:", l):
            print(f"  {l.strip()}")
    result = m.group(0)
    print(f"  {result}")
    rc = 0
    passed, total = int(m.group(1)), int(m.group(2))
    if passed != total:   # anything short of all is a security regression
        env.warn(f"{total - passed} security scenario(s) failed")
        rc = 1

    # ------------------------------------------------------------- verifier
    say("[4/4] VERIFIER — verify the returned tokens offline")
    # References the PoX claims are checked against: where the function
    # sits in the verifier's build (this ELF), and the input pox_test.c
    # sends (int 10, little-endian). The function's code is covered by
    # the boot measurement in SW_COMPONENTS, not by a claim of its own.
    elf = env.BUILD_DIR / "zephyr" / "zephyr.elf"
    input_hex = (10).to_bytes(4, "little").hex()
    print(f"  reference build           : {env.rel(elf)}")
    print(f"  expected function address : 0x{build.faddr_from_elf():08X}")
    print(f"  expected input            : {input_hex}")
    # Freshness: each token must carry the challenge this verifier put in
    # its request (pox_test.c: NONCE for the standalone path, NONCE3 for
    # the attestation path). Boot state: SW_COMPONENTS must report the
    # SHA-256 of each image this verifier built and flashed.
    nonces = {"token_standalone": creds.NONCE, "token_att": creds.NONCE3}
    measurements = tokens.boot_measurements(env.MERGED_HEX)
    for d in measurements:
        print(f"  reference measurement     : {d.hex()}")
    # The output each token must attest, value and length: what the NSPE
    # received, as the device log reports it per path.
    for t, out in zip(tokens.extract(logf, token_dir), tokens.outputs(logf)):
        print(f"  {t.name}: received output {out.hex()} ({len(out)} bytes)")
        verify = [str(env.TOOLS / "verifier" / "verify.sh"), str(t),
                  "--elf", str(elf), "--function", "sample_function1",
                  "--input", input_hex, "--output", out.hex(),
                  "--nonce", nonces[t.stem].hex()]
        for d in measurements:
            verify += ["--measurement", d.hex()]
        if verbose:
            print(f"\n  ── {t.name} ──")
            subprocess.run(["od", "-A", "d", "-t", "x1", str(t)])
            ok = subprocess.run(verify).returncode == 0
        else:
            r = subprocess.run(verify, capture_output=True, text=True)
            ok = r.returncode == 0
            if not ok:
                print("\n".join((r.stdout + r.stderr).splitlines()[-15:]))
        if ok:
            kind = "MAC" if t.read_bytes()[:1] == b"\xd1" else "signature"
            print(f"  {t.name}: VERIFIED (COSE {kind}, claims, challenge, "
                  f"boot measurements, function address, input, output)")
        else:
            print(f"  {t.name}: VERIFICATION FAILED")
            rc = 1

    # S19: the device's counter replies. Checked here, not on the device:
    # the reply passes through the NS app, so only the token key's
    # signature or tag makes it trustworthy. After S6 each path holds the
    # seq of its post-reboot request.
    if not cfg.noauth and cfg.seqquery:
        want = {"A": creds.POST_REBOOT_SEQ[5], "A2": creds.POST_REBOOT_SEQ[5],
                "B": creds.POST_REBOOT_SEQ[6], "B2": creds.POST_REBOOT_SEQ[6]}
        got = resync.replies(logf)
        if sorted(n for n, _ in got) != sorted(want):
            print(f"  counter replies: expected {sorted(want)}, got "
                  f"{sorted(n for n, _ in got)}")
            rc = 1
        for name, reply in got:
            try:
                seq = resync.verify_reply(reply, creds.QUERY_NONCE,
                                          cfg.symmetric)
                nxt = resync.resync(reply, creds.QUERY_NONCE, cfg.symmetric)
            except resync.ResyncError as e:
                print(f"  counter reply ({name}): REJECTED ({e})")
                rc = 1
                continue
            ok = seq == want.get(name)
            print(f"  counter reply ({name}): {'VERIFIED' if ok else 'WRONG'} "
                  f"(COSE {'MAC' if cfg.symmetric else 'signature'}, nonce, "
                  f"seq {seq}, expected {want.get(name)}; next seq {nxt})")
            rc |= 0 if ok else 1

    say("SUMMARY")
    print(f"  target   : {env.BOARD_HW if use_hw else 'QEMU ' + env.BOARD_QEMU}")
    print(f"  security : {result}")
    print(f"  tokens   : {'all VERIFIED' if rc == 0 else 'see failures above'} ({env.rel(token_dir)}/)")
    print(f"  result   : {'PASS' if rc == 0 else 'FAIL'}")
    return rc


def main(argv):
    ap = argparse.ArgumentParser(prog="pox demo", add_help=False)
    ap.add_argument("--hw", action="store_true")
    ap.add_argument("--no-build", dest="build", action="store_false")
    ap.add_argument("-v", "-vv", dest="verbose", action="store_true")
    a, rest = ap.parse_known_args(argv)
    cfg = build.parse((["--hw"] if a.hw else []) + rest)
    return run(cfg, use_hw=a.hw, do_build=a.build, verbose=a.verbose)
