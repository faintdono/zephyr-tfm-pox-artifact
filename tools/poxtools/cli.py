"""cli.py - `tools/pox <command>`: one entry point for building,
testing and measuring. Each command lives in its own module; this file
only dispatches."""

import glob
import os
import subprocess
import sys

from . import env
from .env import PoxError

USAGE = """\
usage: tools/pox <command> [options]

Everyday
  unit                    Unit tests of the tooling itself (seconds, no board).
  test [--hw]             Retest everything: unit tests, QEMU demo without
                          request authentication (security scenarios +
                          offline token verification), --hw adds an
                          authenticated demo on the LPC55S69, then the
                          authenticated QEMU demo and the verifier
                          regression suite. Leaves the tree in default auth.
  demo [--hw] [opts]      Build, run, harvest tokens, verify them offline.
                          opts: --no-auth | --case | --no-build | -v | build opts
  build [opts]            west build + automatic credential re-signing.
                          `tools/pox build --help` lists the options.

Measurement
  bench [build opts]      QEMU latency benchmark: build --bench, capture,
                          print statistics (relative numbers only).
  image <name> [-o DIR] [build opts]
                          HW: build an LPC55S69 benchmark image (--iters 300)
                          into a campaign folder (default results/<today>).
  capture <name>... [-o DIR] [--timeout S]
                          HW: flash saved image(s), capture, integrity check,
                          write .meta.txt sidecars. Stops on probe failure.
  ram [--hw]              Peak secure-stack usage of a `build --ram` image.
  footprint               LoC added to TF-M and static memory per partition.
  analyze                 Regenerate the paper's latency tables.
  parse <log> [--compare <log2>]
                          Statistics for one benchmark console log.

Utilities
  verify <token.cbor> --elf ELF --function NAME [--input HEX]
                          Offline token verification against the reference
                          build and the input sent.
  sign --faddr A [...]    Re-sign test credentials by hand.
  env                     Show resolved paths and tools.

`tools/pox <command> --help` shows a command's details.
Docs: README.md, BENCHMARKING.md."""


def _env():
    from . import creds
    rows = [("APP_DIR", env.APP_DIR), ("BUILD_DIR", env.BUILD_DIR),
            ("ZEPHYR_WORKSPACE", env.WORKSPACE), ("TFM_DIR", env.TFM_DIR),
            ("ZEPHYR_SDK_INSTALL_DIR", env.SDK_DIR),
            ("ZEPHYR_TOOLCHAIN_VARIANT", os.environ["ZEPHYR_TOOLCHAIN_VARIANT"]),
            ("west", env.west()), ("python", sys.executable),
            ("BOARD_QEMU", env.BOARD_QEMU), ("BOARD_HW", env.BOARD_HW)]
    import shutil
    rows.append(("qemu-system-arm", shutil.which("qemu-system-arm") or "MISSING"))
    pyocd = os.environ.get("POX_PYOCD", str(env.APP_DIR / ".pyocd-venv/bin/pyocd"))
    rows.append(("pyocd", pyocd + ("" if os.access(pyocd, os.X_OK) else " (MISSING)")))
    rows.append(("serial port", os.environ.get("POX_HW_PORT")
                 or " ".join(glob.glob("/dev/cu.usbmodem*")) or "none"))
    rows.append(("creds (test)", f"v{creds.define('POX_TEST_CREDS_TRANSCRIPT_VERSION')} "
                                 f"faddr {creds.define('POX_TEST_CREDS_FADDR')}"))
    for k, v in rows:
        print(f"  {k:<24} {v}")
    return 0


def _help(module):
    print(module.__doc__.strip())
    return 0


def dispatch(cmd, args):
    wants_help = any(a in ("-h", "--help") for a in args)
    if cmd == "test":
        from . import regress
        if wants_help:
            return _help(regress)
        return regress.test(use_hw="--hw" in args)
    if cmd == "unit":
        from . import regress
        return regress.unit(args)
    if cmd == "demo":
        from . import demo
        return _help(demo) if wants_help else demo.main(args)
    if cmd == "build":
        from . import build
        return _help(build) if wants_help else build.main(args)
    if cmd == "bench":
        from . import regress, build
        return _help(build) if wants_help else regress.bench(args)
    if cmd in ("image", "capture"):
        from . import campaign
        return _help(campaign) if wants_help else campaign.main(cmd, args)
    if cmd == "ram":
        from . import peak_ram
        return peak_ram.main(args)
    if cmd == "footprint":
        from . import footprint
        return footprint.main(args)
    if cmd == "analyze":
        from . import analyze
        return _help(analyze) if wants_help else analyze.main()
    if cmd == "parse":
        from . import parse_bench
        return parse_bench.main(args)
    if cmd == "verify":
        return subprocess.run([str(env.TOOLS / "verifier" / "verify.sh"), *args]).returncode
    if cmd == "sign":
        from . import creds
        return creds.main(args)
    if cmd == "env":
        return _env()
    if cmd in ("help", "-h", "--help"):
        print(USAGE)
        return 0
    print(f"unknown command: {cmd}\n\n{USAGE}", file=sys.stderr)
    return 2


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    cmd, args = (argv[0], argv[1:]) if argv else ("help", [])
    try:
        rc = dispatch(cmd, args)
    except PoxError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        rc = 1
    except subprocess.CalledProcessError as e:
        print(f"ERROR: command failed (rc={e.returncode}): {' '.join(map(str, e.cmd))}",
              file=sys.stderr)
        rc = 1
    except KeyboardInterrupt:
        rc = 130
    sys.exit(rc or 0)
