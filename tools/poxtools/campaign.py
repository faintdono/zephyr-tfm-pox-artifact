"""campaign.py - hardware measurement campaign: build images, then
capture them, with every artifact and its provenance in one folder.

Building and capturing are separate on purpose: images are built once,
and captures fail for hardware reasons (stale probe session, degraded
VCOM) that need a USB replug, not a rebuild.

  tools/pox image <name> [-o DIR] [build options]
      Build an LPC55S69 benchmark image (--hw --bench --pristine,
      --iters 300 unless given, plus your options) and save into DIR:
        images/<name>.hex       the image, flashed by `capture`
        images/<name>.creds/    the credential headers it embeds
        images/<name>.cmd       the build command (copied into .meta.txt)
        <name>_build.out        build log
        <name>_size.txt         secure image size
  tools/pox capture <name>... [-o DIR] [--timeout S]
      For each name: erase + flash images/<name>.hex, capture the first
      boot to <name>.log, check integrity, write <name>.log.meta.txt.
      Stops at the first probe/flash failure (replug the USB cable,
      then re-run the remaining names).

DIR defaults to $POX_CAMPAIGN, else results/<today>. Every step appends
a timestamped line to DIR/RUNLOG.md. Put a one-line campaign
description in DIR/CAMPAIGN.txt; it is copied into each .meta.txt.

The capture files themselves stay byte-exact: the integrity check and
parse_bench match on line prefixes ("CSV,", "BENCH "), so timestamps
live in RUNLOG.md and the .meta.txt sidecars.
"""

import argparse
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import build, creds, env, hw
from .env import PoxError, log


def _outdir(o):
    d = Path(o or os.environ.get("POX_CAMPAIGN") or env.APP_DIR / "results" / time.strftime("%F"))
    (d / "images").mkdir(parents=True, exist_ok=True)
    return d.resolve()


def _runlog(d, event, detail=""):
    with open(d / "RUNLOG.md", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} | {event:<16} | {detail}\n")


def image(name, out, opts):
    argv = ["--hw", "--bench", "--pristine"]
    if "--iters" not in opts:
        argv += ["--iters", "300"]
    argv += opts
    cfg = build.parse(argv)
    cmd = "tools/pox build " + " ".join(argv)
    build_out = out / f"{name}_build.out"
    log(f"building {name}: {cmd}  (log: {env.rel(build_out)})")
    _runlog(out, "image-start", f"{name}: {cmd}")
    with open(build_out, "w") as f:
        try:
            faddr = build.build(cfg, out=f)
        except (subprocess.CalledProcessError, PoxError) as e:
            _runlog(out, "image-FAILED", name)
            errs = [l for l in open(build_out, errors="replace")
                    if re.search(r"error:|undefined reference|ERROR", l)][:5]
            print("".join(errs), end="")
            raise PoxError(f"build failed - see {build_out}") from e
    img = out / "images"
    shutil.copy(env.MERGED_HEX, img / f"{name}.hex")
    (img / f"{name}.creds").mkdir(exist_ok=True)
    shutil.copy(env.CREDS_H, img / f"{name}.creds")
    shutil.copy(env.BENCH_CREDS_H, img / f"{name}.creds")
    (img / f"{name}.cmd").write_text(cmd + "\n")
    size = subprocess.run([env.sdk_tool("size"), env.TFM_S_ELF], capture_output=True,
                          text=True, check=True).stdout
    (out / f"{name}_size.txt").write_text(size)
    _runlog(out, "image-ok", f"{name} faddr=0x{faddr:08X}")
    log(f"{name}: {env.rel(img / (name + '.hex'))} (faddr 0x{faddr:08X})")
    return 0


def _capture_one(p, out, name, timeout):
    hexf = out / "images" / f"{name}.hex"
    logf = out / f"{name}.log"
    if not hexf.exists():
        raise PoxError(f"missing {hexf} - run: tools/pox image {name} -o {env.rel(out)} ...")
    cmdf = out / "images" / f"{name}.cmd"
    buildcmd = cmdf.read_text().strip() if cmdf.exists() else "unknown"
    iters = creds.define_int("POX_BENCH_ITERS", out / "images" / f"{name}.creds" / "pox_bench_creds.h")

    if "--bench" in buildcmd or "--ram" in buildcmd:
        opts = dict(iters=iters or 0)
    else:   # demo/test image: no benchmark CSV
        opts = dict(done="scenarios passed", expect="")

    log(f"{name}: capture start (log: {env.rel(logf)})")
    _runlog(out, "capture-start", name)
    rc = hw.capture(p, hexf, logf, timeout, **opts)

    text = logf.read_text(errors="replace") if logf.exists() else ""
    cnt = lambda rx: len(re.findall(rx, text, re.M))
    csv, npass, nfail = cnt(r"^CSV,"), cnt(r"PASS\s*$"), cnt(r"FAIL\s*$")
    verdict = "OK" if rc == hw.OK else "SUSPECT"
    campaign = (out / "CAMPAIGN.txt").read_text().splitlines()[0] \
        if (out / "CAMPAIGN.txt").exists() else out.name
    cmake = subprocess.run(["cmake", "--version"], capture_output=True, text=True).stdout
    (out / f"{name}.log.meta.txt").write_text(f"""\
capture:    {name}.log
image:      {env.rel(hexf)}
campaign:   {campaign}
build cmd:  {buildcmd}
toolchain:  {env.SDK_DIR.name} via ZEPHYR_TOOLCHAIN_VARIANT={os.environ['ZEPHYR_TOOLCHAIN_VARIANT']} ({cmake.splitlines()[0] if cmake else 'cmake ?'})
tfm commit: {env.git_rev(env.TFM_DIR)}
app commit: {env.git_rev(env.APP_DIR)}
captured:   {time.strftime('%FT%T%z')}
capture rc: {rc}
samples:    {csv} CSV lines, {npass} PASS, {nfail} FAIL
integrity:  {verdict}
""")
    _runlog(out, f"capture-{verdict}", f"{name} rc={rc} csv={csv} pass={npass} fail={nfail}")
    log(f"{name}: {verdict} (rc={rc} csv={csv} pass={npass} fail={nfail})")
    return rc


def capture(names, out, timeout):
    p = hw.probe()
    bad = 0
    for name in names:
        rc = _capture_one(p, out, name, timeout)
        if rc == hw.PROBE_FAILED:
            raise PoxError(f"probe/flash failure on {name} - replug the board's "
                           "USB cable, then re-run")
        bad |= rc != hw.OK
    log(f"batch done; meta sidecars in {env.rel(out)}/")
    return int(bad)


def main(cmd, argv):
    ap = argparse.ArgumentParser(prog=f"pox {cmd}", add_help=False)
    ap.add_argument("-o", "--out")
    if cmd == "image":
        ap.add_argument("name")
        a, rest = ap.parse_known_args(argv)
        return image(a.name, _outdir(a.out), rest)
    ap.add_argument("--timeout", type=int, default=2400)
    ap.add_argument("names", nargs="+")
    a = ap.parse_args(argv)
    return capture(a.names, _outdir(a.out), a.timeout)
