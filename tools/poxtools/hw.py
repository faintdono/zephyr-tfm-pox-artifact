"""hw.py - LPC55S69 probe access: erase + flash + capture the first boot.

Two hardware facts drive this module:

 1. TF-M makes the flash controller Secure-only, so a plain
    `pyocd flash` faults. The unlock user script (tools/lpc55_unlock.py)
    forces the LPC5500 debug mailbox START_DBG_SESSION first
    (UM11126 51.6.1); every pyocd call passes it.
 2. ITS persists in flash, and the device stores the highest accepted
    request sequence number there. The pre-signed credentials start at
    seq 1, so they validate only after a chip erase - hence erase,
    flash, and capture that run. The security test reboots the device
    once itself (S6; so far checked only on QEMU, where NS noinit RAM
    survives the warm reset); do not reset it otherwise before the run
    completes.

capture() return codes: 0 capture complete, 2 probe/flash failure
(nothing captured; usually a USB replug fixes it), 3 capture
incomplete or suspect - re-run before using the numbers.
"""

import glob
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import env
from .env import PoxError, warn

OK, PROBE_FAILED, SUSPECT = 0, 2, 3

BENCH_SCENARIOS = "iat,func_direct,att_pox,pox_standalone"


@dataclass
class Probe:
    pyocd: str
    unlock: str
    port: str
    target: str = env.HW_TARGET

    def pyocd_cmd(self, *args):
        """[pyocd, sub, -t target, --script unlock, *rest]"""
        sub, *rest = args
        return [self.pyocd, sub, "-t", self.target, "--script", self.unlock, *rest]


def probe():
    """Locate pyocd, the unlock script and the board's serial port. The
    LPC-Link2 enumerates as one /dev/cu.usbmodem*; with several boards
    attached, set POX_HW_PORT."""
    pyocd = os.environ.get("POX_PYOCD", str(env.APP_DIR / ".pyocd-venv/bin/pyocd"))
    if not os.access(pyocd, os.X_OK):
        raise PoxError(f"pyocd not found at {pyocd} (see README: Running on hardware)")
    unlock = os.environ.get("POX_UNLOCK_SCRIPT", str(env.TOOLS / "lpc55_unlock.py"))
    port = os.environ.get("POX_HW_PORT")
    if not port:
        ports = sorted(glob.glob("/dev/cu.usbmodem*"))
        if not ports:
            raise PoxError("no /dev/cu.usbmodem* - board not connected? (or set POX_HW_PORT)")
        if len(ports) > 1:
            raise PoxError(f"several serial ports, set POX_HW_PORT to one of: {' '.join(ports)}")
        port = ports[0]
    return Probe(pyocd, unlock, port)


def check_integrity(text, done, expect=BENCH_SCENARIOS, iters=0):
    """Problems found in a capture ([] = OK). Serial loss corrupts
    results in ways that still parse, so verify the capture is complete
    rather than trusting a plausible log."""
    problems = []
    if done not in text:
        problems.append(f"run did not reach {done!r}")
    csv_lines = [l for l in text.splitlines() if l.startswith("CSV,")]
    malformed = [l for l in csv_lines if not re.fullmatch(r"CSV,[a-z_]+,\d+,\d+", l)]
    if malformed:
        problems.append(f"{len(malformed)} malformed CSV lines (serial loss)")
    counts = {}
    for l in csv_lines:
        counts[l.split(",")[1]] = counts.get(l.split(",")[1], 0) + 1
    if len(set(counts.values())) > 1:
        problems.append(f"uneven sample counts per scenario: {counts}")
    if iters and any(n != iters for n in counts.values()):
        problems.append(f"expected {iters} samples per scenario, got {counts}")
    # Equal counts are not enough: serial loss can drop a scenario
    # ENTIRELY, leaving a log that looks internally consistent. Not
    # gated on csv_lines: a capture that lost everything has none, and
    # gating here once reported "integrity: OK" for an empty log.
    missing = [x for x in expect.split(",") if x and x not in counts]
    if missing:
        problems.append(f"scenarios missing from capture: {missing} "
                        f"(got {sorted(counts) or 'nothing'})")
    if re.search(r"^BENCH [a-z]{1,4}_?[a-z]*=", text, re.M):
        problems.append("truncated BENCH line detected (serial loss)")
    return problems


def capture(p, hexfile, log, timeout, done="benchmark done",
            expect=BENCH_SCENARIOS, iters=0, stall=None):
    """Erase, flash hexfile, capture the first boot to log, check it.

    done: marker that ends the capture (benchmark builds print the
    benchmark banner; a functional/demo build ends after the security
    test). expect: CSV scenarios that must be present ('' for demo
    builds). iters: samples each scenario must have (0 = evenness only).
    """
    import serial   # only hardware commands need pyserial

    # report() prints only after a scenario's FULL iteration count, so
    # long silences are normal: at ~1 s per proof, n=300 means ~5 min of
    # quiet per PoX scenario. Keep the stall threshold well above that
    # or a healthy run gets killed mid-measurement.
    if stall is None:
        stall = int(os.environ.get("POX_HW_STALL", "900"))
    Path(log).parent.mkdir(parents=True, exist_ok=True)

    buf = bytearray()
    stop = threading.Event()
    s = serial.Serial(p.port, 115200, timeout=0.3, rtscts=False, dsrdtr=False)
    s.dtr = True          # LPC-Link2 VCOM stays mute until DTR/RTS are raised
    s.rts = True
    time.sleep(0.2)
    s.reset_input_buffer()

    def reader():
        # Drain non-blocking and as fast as possible. A blocking read()
        # with a timeout can sit idle while the OS serial buffer
        # overruns during a burst (300 CSV lines arrive back-to-back at
        # 115200), which silently loses whole scenarios - observed once
        # as a missing att_pox block plus a truncated "BENCH at_size=" line.
        while not stop.is_set():
            try:
                n = s.in_waiting
                if n:
                    d = s.read(n)
                    if d:
                        buf.extend(d)
                else:
                    time.sleep(0.002)
            except Exception:
                break

    def close():
        stop.set()
        t.join()
        s.close()

    t = threading.Thread(target=reader)
    t.start()

    # Chip erase resets the ITS request counter to 0; the flash that follows
    # leaves the device running - that run is the one we capture.
    #
    # Check both: a silently-failed flash leaves an ERASED chip, which
    # produces a capture of zero bytes - indistinguishable from firmware
    # that does not boot, and it has already been misread that way once.
    for step in (p.pyocd_cmd("erase", "--chip"), p.pyocd_cmd("flash", str(hexfile))):
        r = subprocess.run(step, capture_output=True, text=True)
        if r.returncode != 0:
            close()
            out = (r.stderr or "") + (r.stdout or "")
            print(f"ERROR: pyocd {step[1]} failed (rc={r.returncode})", file=sys.stderr)
            for line in out.strip().splitlines()[-3:]:
                print(f"  {line}", file=sys.stderr)
            if "already open" in out:
                print("  probe holds a stale session - unplug and replug the "
                      "board's USB cable to clear it", file=sys.stderr)
            return PROBE_FAILED

    # Discard everything received before the new image starts.
    #
    # The reader starts before erase/flash so a boot banner cannot be
    # missed, which also means it collects whatever the PREVIOUS
    # firmware was still transmitting during the erase - including its
    # done marker. The loop below breaks on that marker, so without this
    # the capture ends immediately and records the previous run's tail
    # as this run's result. The chip has just been erased and
    # reflashed, so nothing received above belongs to the image being
    # measured.
    del buf[:]
    s.reset_input_buffer()

    end = time.time() + timeout
    last_len, last_change = 0, time.time()
    while time.time() < end:
        if done.encode() in bytes(buf):
            break
        if len(buf) != last_len:
            last_len, last_change = len(buf), time.time()
        elif buf and time.time() - last_change > stall:
            warn(f"output stalled for {stall}s")
            break
        time.sleep(0.5)

    close()
    clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\x00", "", bytes(buf).decode(errors="replace"))
    Path(log).write_text(clean)
    print(f"    {env.rel(log)}: {len(buf)} bytes, {clean.count('CSV,')} CSV samples, "
          f"{clean.count('PASS')} PASS, {clean.count('FAIL')} FAIL")

    problems = check_integrity(clean, done, expect, iters)
    for msg in problems:
        warn(msg)
    print(f"    integrity: {'SUSPECT - re-run before using these numbers' if problems else 'OK'}")
    return SUSPECT if problems else OK


def commander(p, *cmds):
    """One `pyocd commander` session running cmds; returns its output."""
    args = []
    for c in cmds:
        args += ["-c", c]
    r = subprocess.run(p.pyocd_cmd("commander", *args), capture_output=True, text=True)
    return r.stdout + r.stderr
