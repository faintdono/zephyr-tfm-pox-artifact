"""regress.py - `pox test` (full retest) and `pox bench` (QEMU benchmark)."""

import re
import shutil
import subprocess
import sys

from . import build, env, parse_bench, qemu
from .env import log


def test(use_hw=False):
    """QEMU demo without request authentication (and the hw demo), then
    the default authenticated QEMU demo last, so the tree ends with the
    checked-in credentials (sample.yaml / twister expect them) and
    authenticated tokens for the verifier suite. Each step runs as its
    own `pox` process with output to build-test/<n>.log - outside
    build/, because a board switch makes the build pristine and would
    delete a log being written inside it."""
    logdir = env.APP_DIR / "build-test"
    shutil.rmtree(logdir, ignore_errors=True)
    logdir.mkdir()
    pox = [sys.executable, "-m", "poxtools"]
    steps = [("unit tests", pox + ["unit"]),
             ("qemu demo no-auth (--no-auth)", pox + ["demo", "--no-auth"])]
    if use_hw:
        steps.append(("hw demo auth (LPC55S69)", pox + ["demo", "--hw"]))
    steps += [("qemu demo auth + counter query (--seq-query)",
               pox + ["demo", "--seq-query"]),
              ("qemu demo auth", pox + ["demo"]),
              ("verifier regression", [env.TOOLS / "verifier" / "test_verifier.sh",
                                       env.BUILD_DIR / "tokens" / "token_att.cbor"])]

    results, rc = [], 0
    for n, (label, cmd) in enumerate(steps, 1):
        out = logdir / f"{n}.log"
        log(f"test {n}: {label} (log: {env.rel(out)})")
        with open(out, "w") as f:
            ok = subprocess.run([str(c) for c in cmd], stdout=f, stderr=subprocess.STDOUT,
                                cwd=env.TOOLS).returncode == 0
        for line in out.read_text(errors="replace").splitlines():
            if re.match(r"  (security|result) +:|=== verifier regression|Ran \d+ tests|OK$|FAILED", line):
                print(f"      {line.strip()}")
        results.append(f"PASS  {label}" if ok else f"FAIL  {label}  -> {env.rel(out)}")
        rc |= not ok
    print("\n=== pox test summary ===")
    for r in results:
        print(f"  {r}")
    return int(rc)


def unit(argv):
    """Run tools/poxtools/tests (stdlib unittest)."""
    import unittest
    suite = unittest.defaultTestLoader.discover(
        str(env.TOOLS / "poxtools" / "tests"), top_level_dir=str(env.TOOLS))
    ok = unittest.TextTestRunner(verbosity=2 if "-v" in argv else 1).run(suite).wasSuccessful()
    return 0 if ok else 1


def bench(argv):
    cfg = build.parse(["--bench", *argv])
    build.build(cfg)
    logf = env.BUILD_DIR / "bench_qemu.log"
    log(f"running benchmark on QEMU (log: {env.rel(logf)})")
    if not qemu.capture(logf, "=== PoX benchmark done ===", 600):
        return 1
    parse_bench.main([str(logf)])
    return 0
