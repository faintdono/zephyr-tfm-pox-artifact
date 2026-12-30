"""env.py - paths, toolchain discovery and process helpers.

One place for everything the other modules need to find. All of it is
overridable through the environment; `tools/pox env` prints the
resolved values.

    ZEPHYR_WORKSPACE       west workspace           (~/zephyrproject)
    ZEPHYR_SDK_INSTALL_DIR Zephyr SDK               (newest ~/zephyr-sdk-*)
    POX_TFM_DIR            TF-M tree (PoX branch)   (<workspace>/modules/tee/tf-m/trusted-firmware-m)
    POX_BUILD_DIR          app build directory      (<app>/build)
    POX_HW_BOARD           hardware board           (lpcxpresso55s69/lpc55s69/cpu0/ns)
    POX_PYOCD              pyocd binary             (<app>/.pyocd-venv/bin/pyocd)
    POX_UNLOCK_SCRIPT      pyocd user script        (tools/lpc55_unlock.py)
    POX_HW_PORT            board serial port        (the only /dev/cu.usbmodem*)
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
APP_DIR = TOOLS.parent
BUILD_DIR = Path(os.environ.get("POX_BUILD_DIR", APP_DIR / "build"))
CREDS_H = APP_DIR / "src" / "pox_test_creds.h"
BENCH_CREDS_H = APP_DIR / "src" / "pox_bench_creds.h"
MERGED_HEX = BUILD_DIR / "zephyr" / "tfm_merged.hex"
TFM_S_ELF = BUILD_DIR / "tfm" / "bin" / "tfm_s.elf"

WORKSPACE = Path(os.environ.get("ZEPHYR_WORKSPACE", Path.home() / "zephyrproject"))
TFM_DIR = Path(os.environ.get(
    "POX_TFM_DIR", WORKSPACE / "modules/tee/tf-m/trusted-firmware-m"))

BOARD_QEMU = "mps2/an521/cpu0/ns"
BOARD_HW = os.environ.get("POX_HW_BOARD", "lpcxpresso55s69/lpc55s69/cpu0/ns")
HW_TARGET = "lpc55s69"   # pyocd target name

# CMake >= 4.4: Zephyr's SDK lookup fails with "Unknown arguments
# specified" unless the toolchain variant is set explicitly. Exported
# here so every west/cmake child process inherits it.
os.environ.setdefault("ZEPHYR_TOOLCHAIN_VARIANT", "zephyr")
if not os.environ.get("ZEPHYR_SDK_INSTALL_DIR"):
    sdks = sorted(Path.home().glob("zephyr-sdk-*"))
    if sdks:
        os.environ["ZEPHYR_SDK_INSTALL_DIR"] = str(sdks[-1])
SDK_DIR = Path(os.environ.get("ZEPHYR_SDK_INSTALL_DIR", ""))


class PoxError(Exception):
    """A failure with a message for the user; cli.py prints it and exits 1."""


def log(msg, file=None):
    """'>>> msg' on stdout, and into file too when one is given."""
    print(f">>> {msg}", flush=True)
    if file is not None:
        file.write(f">>> {msg}\n")
        file.flush()


def warn(msg):
    print(f"WARNING: {msg}", file=sys.stderr, flush=True)


def west():
    w = shutil.which("west") or str(WORKSPACE / ".venv/bin/west")
    if not os.access(w, os.X_OK):
        raise PoxError("west not found (activate the Zephyr venv or set ZEPHYR_WORKSPACE)")
    return w


def west_cwd():
    """west extension commands (build) resolve against the workspace of
    the current directory: run them from the workspace if we are outside it."""
    r = subprocess.run([west(), "topdir"], capture_output=True)
    return None if r.returncode == 0 else WORKSPACE


def sdk_tool(name):
    """sdk_tool("size") -> .../arm-zephyr-eabi-size"""
    t = SDK_DIR / "arm-zephyr-eabi" / "bin" / f"arm-zephyr-eabi-{name}"
    if not t.is_file():
        raise PoxError(f"{t} not found (set ZEPHYR_SDK_INSTALL_DIR)")
    return str(t)


def run(cmd, out=None, **kw):
    """subprocess.run with check=True. out: an open file that receives
    stdout+stderr (quiet mode), else output goes to the terminal."""
    if out is not None:
        out.flush()
        kw.update(stdout=out, stderr=subprocess.STDOUT)
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def git_rev(path):
    """Short HEAD of the repo at path, '+dirty' when it has changes."""
    r = subprocess.run(["git", "-C", str(path), "rev-parse", "--short", "HEAD"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return "unknown"
    dirty = subprocess.run(["git", "-C", str(path), "diff", "--quiet", "HEAD"]).returncode
    return r.stdout.strip() + ("+dirty" if dirty else "")


def rel(path):
    """Path relative to the app dir when inside it, for shorter messages."""
    try:
        return str(Path(path).resolve().relative_to(APP_DIR))
    except ValueError:
        return str(path)
