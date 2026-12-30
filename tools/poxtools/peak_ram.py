"""peak_ram.py - peak RAM measurement for the TF-M secure side, without
touching TF-M.

Requires a build with -DPOX_STACK_WATERMARKS=ON (maps to upstream
TF-M's CONFIG_TFM_STACK_WATERMARKS): the SPM pre-fills every partition
stack with 0xdeadbeef at boot. TF-M's own dump_used_stacks() reporter
is never called in this tree, so this script measures the watermarks
from outside instead:

  1. locate the partition stack symbols (address + size) in tfm_s.elf
  2. boot the image under QEMU with a monitor socket
  3. wait for the benchmark/tests to finish on the console
  4. `memsave` each stack region through the QEMU monitor
     (memsave goes through the CPU and sees Secure memory;
     pmemsave uses the NS physical view and reads zeros)
  5. count still-watermarked words -> bytes actually used

Peak RAM = static (text/data/bss from `pox footprint`) + the stack
peaks reported here + NS-side stacks (the benchmark prints
"BENCH ns_stack: used=..." when CONFIG_INIT_STACKS is on).

On hardware (--hw) the same regions are read over CMSIS-DAP instead.
Two prerequisites there, both non-obvious:

  1. The image must be a `pox build --ram` (or `pox image ... --ram`)
     build, which pre-fills partition stacks with 0xdeadbeef AND
     compiles in the keepalive loop.
  2. The board must be sitting in that keepalive loop, so the CPU is in
     the Secure world. TF-M's SAU makes secure RAM unreadable to a
     non-secure debug attach; the mailbox unlock in
     tools/lpc55_unlock.py plus a Secure-world CPU is what makes these
     reads succeed ("Core 0: Running [Secure]" in pyocd status).

One artifact to correct for. The debug-mailbox unlock that every
attach issues makes the LPC55 ROM overwrite a fixed range of SRAM
(LPC55_UNLOCK_WINDOW, ~2.9 KB) with its own data, without resetting the
core. In current layouts that range falls inside tfm_sp_crypto_stack,
below the part the stack really uses. Read naively, it looks like a
stack used almost down to its limit. A watchpoint on the stack's lowest
word sees no firmware write after the watermark fill, and the same
build under QEMU (no unlock) or read in-run through gdb peaks at
~2.3 KB. So words inside the window are treated as unused, and the
report says so. If a stack's used part reaches the window, the report
flags that its true peak cannot be read this way.

Usage:
    pox ram [--build DIR] [--timeout S] [--done-marker STR]
    pox ram --hw [--elf FILE] [-o OUT.txt]
    pox ram --analyze DUMP:SYMBOL[@ADDR] ...   (offline, given raw dumps;
                                       with @ADDR, a dump taken over the
                                       LPC55 probe gets the unlock mask)
"""

import argparse
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WATERMARK = 0xDEADBEEF
from . import env, hw

DEFAULT_BUILD = env.BUILD_DIR
STACK_SYM_RE = re.compile(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[bB]\s+(\S*stack\S*)$")


def stack_symbols(elf):
    """[(name, addr, size)] for all partition/agent stacks in tfm_s.elf."""
    out = subprocess.run([env.sdk_tool("nm"), "-S", str(elf)],
                         capture_output=True, text=True, check=True).stdout
    stacks = []
    for line in out.splitlines():
        m = STACK_SYM_RE.match(line.strip())
        if m:
            stacks.append((m.group(3), int(m.group(1), 16), int(m.group(2), 16)))
    return sorted(stacks, key=lambda s: s[1])


def used_bytes(raw):
    """Stack grows down; contiguous watermark words from the BOTTOM
    (lowest address) are unused. Same rule as TF-M's used_stack()."""
    unused = 0
    for (word,) in struct.iter_unpack("<I", raw):
        if word != WATERMARK:
            break
        unused += 4
    return len(raw) - unused


# SRAM that the LPC55S69 ROM overwrites during the debug-mailbox unlock
# (module docstring). The range is absolute, not tied to any stack: two
# layouts with the Crypto stack 512 B apart (2026-10-28 at 0x30005908,
# 2026-11-15 at 0x30005708) both show the overwrite ending at
# 0x30006044, and the 2026-11-15 dump shows untouched watermark below
# 0x300057d8. Half-open, [lo, hi).
# 2026-12-16: with the Crypto stack at 0x30005388, the ROM's writes also
# show at 0x300054e8-0x30005664, below an intact watermark gap. Those
# words hold LPC55 ROM return addresses (0x1300xxxx) and no secure-flash
# ones, like the rest of the window, so the low edge moves down to
# 0x300054e8.
LPC55_UNLOCK_WINDOW = (0x300054E8, 0x30006044)


def unlock_window(addr, size, window=LPC55_UNLOCK_WINDOW):
    """(lo, hi) byte offsets, word-aligned, of the part of `window` that
    lies inside the stack [addr, addr + size); None if they do not
    overlap."""
    lo = max(window[0], addr) - addr
    hi = min(window[1], addr + size) - addr
    if lo >= hi:
        return None
    return lo - lo % 4, hi + (-hi) % 4


def used_bytes_masked(raw, win):
    """used_bytes() with the window's words treated as watermark.
    Returns (used, reaches): `reaches` is True when the used part of the
    stack starts exactly at the window's top, so it may extend into the
    window and the real peak cannot be read from this dump."""
    if not win:
        return used_bytes(raw), False
    lo, hi = win
    masked = raw[:lo] + struct.pack("<I", WATERMARK) * ((hi - lo) // 4) + raw[hi:]
    used = used_bytes(masked)
    return used, len(raw) - used == hi and hi < len(raw)


def drain(sock):
    out = b""
    while True:
        try:
            chunk = sock.recv(65536)
            if not chunk:
                break
            out += chunk
        except (TimeoutError, OSError):
            break
    return out


def monitor_cmd(sock, cmd, wait=0.15):
    """Send a monitor command, return its (echo-polluted) response."""
    sock.sendall(cmd.encode() + b"\n")
    time.sleep(wait)
    return drain(sock).decode(errors="replace")


def run_qemu(build, timeout, done_marker):
    hexfile = build / "zephyr" / "tfm_merged.hex"
    if not hexfile.exists():
        sys.exit(f"{hexfile} missing - build first")
    elf = build / "tfm" / "bin" / "tfm_s.elf"
    stacks = stack_symbols(elf)
    if not stacks:
        sys.exit("no *stack* symbols in tfm_s.elf")

    tmp = Path(tempfile.mkdtemp(prefix="pox_peak_ram_"))
    mon_sock = tmp / "monitor.sock"
    # cwd=tmp so memsave can be given short relative filenames: the
    # monitor's argument parser rejects long absolute paths
    # ("invalid char ... in expression").
    qemu = subprocess.Popen(
        ["qemu-system-arm", "-machine", "mps2-an521", "-cpu", "cortex-m33",
         "-nographic", "-m", "16",
         "-device", f"loader,file={hexfile}",
         "-monitor", "unix:monitor.sock,server,nowait"],
        cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    console = []
    deadline = time.time() + timeout
    done = False
    try:
        while time.time() < deadline:
            line = qemu.stdout.readline()
            if not line:
                break
            console.append(line)
            if done_marker in line:
                done = True
                break
        if not done:
            sys.exit(f"'{done_marker}' not seen within {timeout}s "
                     f"(last line: {console[-1].strip() if console else '<none>'})")

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(0.3)
        sock.connect(str(mon_sock))
        time.sleep(0.3)
        drain(sock)                   # banner + prompt

        # memsave reads through the CPU, so Secure RAM is only visible
        # while the CPU is in the Secure world. The NS keepalive loop
        # (POX_BENCH_RAM_KEEPALIVE) issues a secure call every 100 ms:
        # stop the machine, check whether PC landed in Secure code
        # (0x10000000..0x1FFFFFFF on AN521), and if so take every dump
        # from that one consistent halt; otherwise resume and retry.
        in_secure = False
        for _ in range(400):
            monitor_cmd(sock, "stop")
            regs = monitor_cmd(sock, "info registers")
            m = re.search(r"R15=([0-9a-fA-F]{8})", regs)
            if m and 0x10000000 <= int(m.group(1), 16) < 0x20000000:
                in_secure = True
                break
            monitor_cmd(sock, "cont", wait=0.05)
        if not in_secure:
            sys.exit("could not halt the CPU in the Secure world - was "
                     "the image built with `pox build --ram`?")

        results = []
        for name, addr, size in stacks:
            dump = tmp / f"{name}.bin"
            monitor_cmd(sock, f"memsave 0x{addr:x} 0x{size:x} {dump.name}")
            for _ in range(20):
                if dump.exists() and dump.stat().st_size == size:
                    break
                time.sleep(0.05)
            if dump.exists() and dump.stat().st_size == size:
                results.append((name, addr, size,
                                used_bytes(dump.read_bytes())))
            else:
                results.append((name, addr, size, None))
        monitor_cmd(sock, "quit")
        return results, console
    finally:
        if qemu.poll() is None:
            qemu.kill()


def report(results, clobbered=None):
    """clobbered: {name: ((lo, hi), reaches)} from the hardware path."""
    clobbered = clobbered or {}
    print(f"{'stack':<38} {'addr':>10} {'size':>7} {'used':>7} {'used%':>6}")
    for name, addr, size, used in results:
        note = ""
        if clobbered.get(name):
            (lo, hi), reaches = clobbered[name]
            note = (f"  (0x{addr + lo:08x}-0x{addr + hi:08x}, {hi - lo} B, "
                    "overwritten by the probe unlock, treated as unused")
            note += ("; used part reaches it, true peak may be higher)"
                     if reaches else ")")
        if used is None:
            print(f"{name:<38} 0x{addr:08x} {size:>7} {'DUMP FAILED':>14}")
        elif used == size:
            # fully used OR watermarking was off: warn
            print(f"{name:<38} 0x{addr:08x} {size:>7} {used:>7}   100%"
                  "  <- overflow or POX_STACK_WATERMARKS was OFF")
        else:
            print(f"{name:<38} 0x{addr:08x} {size:>7} {used:>7} "
                  f"{100 * used // size:>5}%{note}")


def run_hw(elf, out):
    """Read every partition stack over the probe from one halt-free
    commander session and report; output also written to out."""
    p = hw.probe()
    if not elf.exists():
        sys.exit(f"missing {elf} - build with `pox build --hw --ram`")
    state = [l for l in hw.commander(p, "status").splitlines() if "Core 0" in l]
    print("\n".join(state))
    if not any("Secure" in l for l in state):
        sys.exit("ERROR: CPU is not in the Secure world - secure RAM will read "
                 "as zeros or fault. Flash a --ram build and let it reach the "
                 "keepalive loop first.")
    stacks = stack_symbols(elf)
    tmp = Path(tempfile.mkdtemp(prefix="pox_peak_ram_hw_"))
    # One pyocd session dumps them all, so every region is read from the
    # same execution state rather than one attach per stack.
    hw.commander(p, *[f"savemem 0x{a:x} 0x{s:x} {tmp / n}.bin" for n, a, s in stacks])
    results = []
    clobbered = {}
    for name, addr, size in stacks:
        dump = tmp / f"{name}.bin"
        if dump.exists() and dump.stat().st_size:
            raw = dump.read_bytes()
            win = unlock_window(addr, size)
            used, reaches = used_bytes_masked(raw, win)
            if win:
                clobbered[name] = (win, reaches)
            results.append((name, addr, size, used))
        else:
            print(f"WARNING: no dump for {name} (addr 0x{addr:x} size 0x{size:x})",
                  file=sys.stderr)
            results.append((name, addr, size, None))
    if all(r[3] is None for r in results):
        sys.exit("ERROR: no stack regions could be read")
    import contextlib, io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        report(results, clobbered)
    print(buf.getvalue(), end="")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(buf.getvalue())
    print(f"wrote {env.rel(out)}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pox ram", description=__doc__.splitlines()[0])
    ap.add_argument("--hw", action="store_true",
                    help="read the stacks from the LPC55S69 over the probe")
    ap.add_argument("--elf", type=Path, default=env.TFM_S_ELF,
                    help="secure image (--hw; default build/tfm/bin/tfm_s.elf)")
    ap.add_argument("-o", "--out", type=Path,
                    default=env.APP_DIR / "results" / "peak_ram_lpc.txt",
                    help="report file (--hw)")
    ap.add_argument("--build", type=Path, default=DEFAULT_BUILD,
                    help=f"app build dir (default {DEFAULT_BUILD})")
    ap.add_argument("--timeout", type=int, default=240,
                    help="seconds to wait for the done marker (default 240)")
    ap.add_argument("--done-marker", default="=== PoX benchmark done ===",
                    help="console line that ends the run (use e.g. "
                         "'All PoX tests' for a no-benchmark build)")
    ap.add_argument("--analyze", nargs="+", metavar="DUMP:NAME",
                    help="offline mode: analyze raw stack dumps from a "
                         "debug probe instead of running QEMU")
    ap.add_argument("--console-log", type=Path,
                    help="also save the QEMU console output here "
                         "(e.g. results/qemu_ram.log)")
    args = ap.parse_args(argv)

    if args.hw:
        run_hw(args.elf, args.out)
        return

    if args.analyze:
        results, clobbered = [], {}
        for spec in args.analyze:
            path, _, name = spec.partition(":")
            name, _, at = name.partition("@")
            name = name or path
            raw = Path(path).read_bytes()
            addr = int(at, 0) if at else 0
            win = unlock_window(addr, len(raw)) if at else None
            used, reaches = used_bytes_masked(raw, win)
            if win:
                clobbered[name] = (win, reaches)
            results.append((name, addr, len(raw), used))
        report(results, clobbered)
        return

    results, console = run_qemu(args.build, args.timeout, args.done_marker)
    if args.console_log:
        args.console_log.parent.mkdir(parents=True, exist_ok=True)
        args.console_log.write_text("".join(console))
    ns = [l for l in console if "BENCH ns_stack" in l]
    report(results)
    if ns:
        print("\nNS side (from console):")
        for l in ns:
            print("  " + l.strip())
    print("\nAdd static text/data/bss from `pox footprint` for total "
          "peak RAM; QEMU values are exact for stacks (memory state, "
          "not timing).")

