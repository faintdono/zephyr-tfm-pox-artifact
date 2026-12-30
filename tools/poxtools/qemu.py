"""qemu.py - boot the built image under QEMU and capture the console."""

import re
import subprocess
import time

from . import env
from .env import PoxError, warn


def capture(log, done_re, timeout, fail_re=None, hexfile=env.MERGED_HEX):
    """Boot hexfile on mps2-an521, write the console to log, stop once
    done_re appears (QEMU never exits on its own: the NS app idles
    after the run). Returns True if done_re was seen."""
    if not hexfile.exists():
        raise PoxError(f"{hexfile} missing - build first")
    log.parent.mkdir(parents=True, exist_ok=True)
    done, fail = re.compile(done_re), re.compile(fail_re) if fail_re else None
    with open(log, "wb") as f:
        q = subprocess.Popen(
            ["qemu-system-arm", "-machine", "mps2-an521", "-cpu", "cortex-m33",
             "-nographic", "-m", "16", "-device", f"loader,file={hexfile}"],
            stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        try:
            deadline = time.time() + timeout
            while time.time() < deadline:
                text = log.read_bytes().decode(errors="replace")
                if done.search(text):
                    return True
                if fail and fail.search(text):
                    return False
                if q.poll() is not None:
                    warn(f"QEMU exited early - see {env.rel(log)}")
                    return False
                time.sleep(1)
            warn(f"'{done_re}' not seen within {timeout}s - see {env.rel(log)}")
            return False
        finally:
            q.kill()
            q.wait()
