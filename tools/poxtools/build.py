"""build.py - west build with the automatic credential re-sign cycle.

The verifier signature binds sample_function1's runtime address
(faddr), so any layout shift invalidates the embedded test
credentials. build() converges on a fixed point:

  1. west build
  2. nm -> actual faddr (| 1 for Thumb)
  3. if pox_test_creds.h does not match (faddr or transcript mode):
       re-sign with creds.sign(), incremental rebuild
  4. repeat until the address is stable

Build options (shared by `pox build`, `demo`, `bench` and `image`):

  default          auth: request authentication on (verifier-signed
                   requests, sequence number persisted in ITS)
  --no-auth        no-auth baseline: request authentication compiled OUT
                   (POX_REQUEST_AUTH=OFF); the security test then
                   demonstrates the attacks the auth build rejects
  --bench          also run the latency benchmark (POX_RUN_BENCHMARK=ON,
                   regenerates pox_bench_creds.h too)
  --iters N        benchmark sample count per scenario (default 50)
  --ram            peak-RAM build (POX_STACK_WATERMARKS=ON + secure
                   keepalive loop); measure with `pox ram`
  --case           end-to-end case study (POX_CASE_STUDY=ON): the
                   attested function measures the device's own firmware
  --beebs K        attested function = BEEBS kernel K (prime|crc32|search),
                   from third_party/beebs (POX_BEEBS)
  --app A          attested function = application A
                   (syringe|temp|ultrasonic), src/attest_apps.c (POX_APP)
  --symmetric      symmetric cryptography everywhere (POX_SYMMETRIC):
                   HMAC-SHA256 instead of ECDSA P-256 for the Initial
                   Attestation token, the dedicated partition's own
                   token, and (unless --no-auth) request authentication
  --irqprobe       NS-interrupt probe (POX_IRQ_PROBE=ON): the attested
                   function busy-spins ~20 ms and reports how many NS
                   interrupts were serviced, called directly vs. entered
                   through ns_execute(). Not combinable with --bench.
  --dmaprobe       DMA probe (POX_DMA_PROBE=ON, LPC55S69, needs --no-auth):
                   DMA0 loops a pattern into F's output buffer during
                   the request; checks F's view and the token's output
                   claim on every path. See src/dma_probe.h.
  --dmablock-off   build TF-M without DMA blocking (POX_DMA_BLOCK=OFF)
                   to reproduce the DMA attack. Research builds only.
  --iak-key        the dedicated partition signs its tokens with the IAK
                   instead of its own builtin key (POX_TOKEN_KEY_IAK).
                   Measures the cost of the separate key, nothing else.
  --seq-query      build the optional counter query (POX_SEQ_QUERY=ON,
                   auth builds only): S19 then expects signed replies
  --maskns-off     drop CONFIG_TFM_SECURE_THREAD_MASK_NS_INTERRUPT to
                   reproduce TF-M's stock default (POX_MASK_NS_IRQ=OFF).
                   Research builds only: the attested-output snapshot in
                   ns_execute() is racy without it. Used for the
                   stock-default arm of the IRQ probe.
  --hw             build for the LPC55S69 (--board $POX_HW_BOARD)
  --board B        default mps2/an521/cpu0/ns (QEMU)
  --conf F         extra Kconfig overlay
  --pristine       west build -p always (automatic when the board changes)
  --run            start QEMU after a successful build
"""

import argparse
import subprocess
from dataclasses import dataclass

from . import creds, env
from .env import PoxError, log

MAX_PASS = 5


@dataclass
class BuildConfig:
    board: str = env.BOARD_QEMU
    noauth: bool = False
    bench: bool = False
    iters: int = 50
    ram: bool = False
    case: bool = False
    beebs: str = ""
    app: str = ""
    symmetric: bool = False
    irqprobe: bool = False
    dmaprobe: bool = False
    dmablock: bool = True
    iakkey: bool = False
    maskns: bool = True
    seqquery: bool = False
    conf: str = ""
    pristine: bool = False
    run: bool = False
    argv: tuple = ()          # the options as given, for provenance records

    # Transcript version the credentials must bind (persistent sequence).
    tver = creds.TRANSCRIPT_VERSION

    def cmake_args(self):
        on = lambda b: "ON" if b else "OFF"
        # Always pass every mode flag explicitly: CMake caches options,
        # so an omitted flag would silently keep the previous build's
        # value (e.g. a --no-auth run leaving POX_REQUEST_AUTH=OFF in the
        # cache, or a --maskns-off build leaking into the next one).
        return [
            f"-DEXTRA_CONF_FILE={self.conf}",
            f"-DPOX_RUN_BENCHMARK={on(self.bench)}",
            f"-DPOX_REQUEST_AUTH={on(not self.noauth)}",
            f"-DPOX_CASE_STUDY={on(self.case)}",
            f"-DPOX_STACK_WATERMARKS={on(self.ram)}",
            f"-DPOX_IRQ_PROBE={on(self.irqprobe)}",
            f"-DPOX_DMA_PROBE={on(self.dmaprobe)}",
            f"-DPOX_DMA_BLOCK={on(self.dmablock)}",
            f"-DPOX_MASK_NS_IRQ={on(self.maskns)}",
            f"-DPOX_SYMMETRIC={on(self.symmetric)}",
            f"-DPOX_TOKEN_KEY_IAK={on(self.iakkey)}",
            f"-DPOX_SEQ_QUERY={on(self.seqquery and not self.noauth)}",
            f"-DPOX_BEEBS={self.beebs}",
            f"-DPOX_APP={self.app}",
        ]

    @property
    def mac_creds(self):
        """Request credentials are HMAC tags (32 B) rather than ECDSA
        signatures (64 B): symmetric build with request authentication."""
        return self.symmetric and not self.noauth

    def summary(self):
        return (f"board={self.board} bench={self.bench} noauth={self.noauth} "
                f"symmetric={self.symmetric} iters={self.iters}")


def parser():
    ap = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    a = ap.add_argument
    a("--no-auth", "--noauth", dest="noauth", action="store_true")
    a("--bench", action="store_true")
    a("--iters", type=int, default=50)
    a("--ram", action="store_true")
    a("--case", action="store_true")
    a("--beebs", default="")
    a("--app", default="")
    a("--symmetric", action="store_true")
    a("--irqprobe", action="store_true")
    a("--dmaprobe", action="store_true")
    a("--dmablock-off", dest="dmablock", action="store_false")
    a("--iak-key", dest="iakkey", action="store_true")
    a("--maskns-off", dest="maskns", action="store_false")
    a("--seq-query", dest="seqquery", action="store_true")
    a("--hw", action="store_true")
    a("--board", default=None)
    a("--conf", default="")
    a("--pristine", action="store_true")
    a("--run", action="store_true")
    return ap


def parse(argv):
    """Build options (list of strings) -> BuildConfig. Raises PoxError."""
    try:
        ns, rest = parser().parse_known_args(list(argv))
    except SystemExit:
        raise PoxError(f"bad build options: {' '.join(argv)}")
    if rest:
        raise PoxError(f"unknown build option(s): {' '.join(rest)}")
    board = ns.board or (env.BOARD_HW if ns.hw else env.BOARD_QEMU)
    del ns.hw, ns.board
    cfg = BuildConfig(board=board, argv=tuple(argv), **vars(ns))
    if cfg.beebs not in ("", "prime", "crc32", "search"):
        raise PoxError(f"--beebs must be prime, crc32 or search (got {cfg.beebs!r})")
    if cfg.app not in ("", "syringe", "temp", "ultrasonic"):
        raise PoxError(f"--app must be syringe, temp or ultrasonic (got {cfg.app!r})")
    if cfg.app and (cfg.beebs or cfg.case):
        raise PoxError("--app, --beebs and --case are mutually exclusive")
    if cfg.ram:
        cfg.bench = True   # keepalive loop lives at the end of the benchmark
    if cfg.irqprobe and cfg.bench:
        raise PoxError("--irqprobe cannot combine with --bench/--ram: the "
                       "probe makes the attested function ~20 ms")
    if cfg.dmaprobe and (cfg.bench or cfg.irqprobe or not cfg.noauth):
        raise PoxError("--dmaprobe needs --no-auth and a build of its own "
                       "(no --bench, --ram or --irqprobe)")
    if cfg.dmaprobe and cfg.board != env.BOARD_HW:
        raise PoxError("--dmaprobe drives the LPC55S69's DMA0: add --hw")
    return cfg


# --- steps -----------------------------------------------------------------

def _west_build(cfg, pristine, out):
    cmd = [env.west(), "build"]
    if pristine:
        cmd += ["-p", "always"]
    cmd += ["-b", cfg.board, env.APP_DIR, "-d", env.BUILD_DIR, "--", *cfg.cmake_args()]
    env.run(cmd, out=out, cwd=env.west_cwd())


def faddr_from_elf():
    """faddr | 1 of sample_function1, from nm."""
    elf = env.BUILD_DIR / "zephyr" / "zephyr.elf"
    nm = subprocess.run([env.sdk_tool("nm"), str(elf)], capture_output=True,
                        text=True, check=True).stdout
    for line in nm.splitlines():
        f = line.split()
        if len(f) == 3 and f[2] == "sample_function1":
            return int(f[0], 16) | 1   # Thumb bit
    raise PoxError(f"sample_function1 not in {elf}")


def creds_match(cfg, faddr):
    t, b = env.CREDS_H, env.BENCH_CREDS_H
    if creds.define_int("POX_TEST_CREDS_FADDR", t) != faddr:
        return False
    if creds.define_int("POX_TEST_CREDS_TRANSCRIPT_VERSION", t) != cfg.tver:
        return False
    if (creds.define_int("POX_TEST_CREDS_MAC", t) or 0) != int(cfg.mac_creds):
        return False
    if creds.define_int("POX_TEST_CREDS_INPUT_BOUND", t) != 1:
        return False
    if cfg.bench:
        if creds.define_int("POX_BENCH_CREDS_FADDR", b) != faddr:
            return False
        if creds.define_int("POX_BENCH_CREDS_TRANSCRIPT_VERSION", b) != cfg.tver:
            return False
        if (creds.define_int("POX_BENCH_CREDS_MAC", b) or 0) != int(cfg.mac_creds):
            return False
        if creds.define_int("POX_BENCH_CREDS_INPUT_BOUND", b) != 1:
            return False
        # Sample count must match too, or --iters would silently reuse
        # the previous run's credential set.
        if creds.define_int("POX_BENCH_ITERS", b) != cfg.iters:
            return False
    return True


def _sign(cfg, faddr, out):
    opts = f"--faddr 0x{faddr:08X}" \
        + (f" --bench {cfg.iters}" if cfg.bench else "") \
        + (" --mac" if cfg.mac_creds else "")
    log(f"re-signing credentials: pox sign {opts}", out)
    for line in creds.sign(faddr,
                           bench=cfg.iters if cfg.bench else 0,
                           mac=cfg.mac_creds):
        if out is not None:
            out.write(line + "\n")


def build(cfg, out=None):
    """Build and converge the credentials; returns the stable faddr.
    out: open file for the west/sign output (quiet mode), else terminal.
    The '>>>' progress lines always reach the terminal."""
    pristine = cfg.pristine
    # A board switch on an existing build tree makes west refuse to
    # build; go pristine automatically instead of failing.
    cache = env.BUILD_DIR / "CMakeCache.txt"
    if cache.exists():
        for line in cache.read_text(errors="replace").splitlines():
            if line.startswith("CACHED_BOARD:STRING="):
                cached = line.split("=", 1)[1]
                if cached != cfg.board:
                    log(f"board changed ({cached} -> {cfg.board}): pristine build", out)
                    pristine = True

    # Pre-pass for a mode switch: with a creds header signed for the
    # other mode the first build's requests cannot be encoded (and an
    # old-format header may not compile), so re-sign BEFORE it. The old
    # faddr is a placeholder to get a compilable header; the converge
    # loop below fixes it if it moved.
    if env.CREDS_H.exists() and (
            creds.define_int("POX_TEST_CREDS_TRANSCRIPT_VERSION") != cfg.tver
            or (creds.define_int("POX_TEST_CREDS_MAC") or 0) != int(cfg.mac_creds)
            or creds.define_int("POX_TEST_CREDS_INPUT_BOUND") != 1
            or creds.define_int("POX_TEST_CREDS_LAYOUT_SETS")
               != len(creds.LAYOUT_NONCES)):
        log(f"credential mode switch (want v{cfg.tver}, "
            f"{'HMAC' if cfg.mac_creds else 'ECDSA'}): pre-signing", out)
        _sign(cfg, creds.define_int("POX_TEST_CREDS_FADDR") or 0x00100001, out)

    # Converge on a fixed point: re-signing rewrites pox_bench_creds.h,
    # which can itself move sample_function1 when the credential arrays
    # change SIZE (e.g. --iters 50 -> 300 grows them by 250 sets). One
    # re-sign is enough only when the array dimensions are unchanged, so
    # iterate until the address stops moving. Each pass strictly shrinks
    # the remaining movement - the arrays are fixed-size once the sample
    # count settles - so this converges in 2-3 passes.
    log(f"build 1 ({cfg.summary()})", out)
    _west_build(cfg, pristine, out)
    faddr = faddr_from_elf()
    log(f"sample_function1 faddr = 0x{faddr:08X}", out)
    n = 1
    while not creds_match(cfg, faddr):
        n += 1
        if n > MAX_PASS:
            raise PoxError(f"credentials did not converge after {MAX_PASS} builds "
                           f"(last faddr 0x{faddr:08X}) - check for a build nondeterminism")
        _sign(cfg, faddr, out)
        log(f"build {n} (embed new credentials)", out)
        _west_build(cfg, False, out)   # incremental from here
        new = faddr_from_elf()
        if new != faddr:
            log(f"faddr moved 0x{faddr:08X} -> 0x{new:08X} (credential array resized); re-signing", out)
        faddr = new
    log(f"faddr stable at 0x{faddr:08X} - credentials converged after {n} build(s)", out)
    return faddr


def main(argv):
    cfg = parse(argv)
    build(cfg)
    if cfg.run:
        log("starting QEMU (CTRL+a, x to exit)")
        env.run([env.west(), "build", "-d", env.BUILD_DIR, "-t", "run"], cwd=env.west_cwd())
