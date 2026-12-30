"""footprint.py - code size and memory footprint of the PoX
implementation, for the research paper. Run after a successful build.

  LoC:    git diff vs the upstream TF-M baseline (manifest-rev)
  Memory: arm-zephyr-eabi-size over the built partition objects

Usage: tools/pox footprint [path-to-tfm-repo] [path-to-build/tfm]
"""

import argparse
import difflib
import re
import subprocess
from pathlib import Path

from . import env

BASE = "manifest-rev"
POX = "secure_fw/partitions/proof_of_execution"
ATT = "secure_fw/partitions/initial_attestation"
# Request decoder: header-only, included by whichever partition serves
# PoX (each compiles its own copy into its session object).
DECODER = "interface/include/tfm_pox_request_decode.h"
# Shared secure code (running F, request auth, counter): header-only,
# compiled once into each partition that serves PoX.
SHARED = "interface/include/tfm_pox_partition.h"


def _git_added(tfm, *paths):
    out = subprocess.run(["git", "diff", BASE, "HEAD", "--numstat", "--", *paths],
                         cwd=tfm, capture_output=True, text=True, check=True).stdout
    a = d = 0
    for line in out.splitlines():
        x, y, _ = line.split("\t", 2)
        if x != "-":
            a, d = a + int(x), d + int(y)
    return a, d


def _loc(files):
    """'non-blank / code-only'. Two conventions, because they answer
    different questions. Non-blank is what `wc`-style counting gives;
    code-only is what a reviewer auditing the TCB for vulnerabilities
    actually reads, and is what cloc reports by default. Comments are
    ~21% of this tree, so the two differ materially - state which one a
    figure uses wherever it appears."""
    nb = code = 0
    for f in files:
        try:
            t = Path(f).read_text(errors="replace")
        except OSError:
            continue
        nb += sum(1 for l in t.splitlines() if l.strip())
        t = re.sub(r"/\*.*?\*/", "", t, flags=re.S)
        t = re.sub(r"//[^\n]*", "", t)
        code += sum(1 for l in t.splitlines() if l.strip())
    return f"{nb} / {code}"


def _size(*objs):
    out = subprocess.run([env.sdk_tool("size"), "-t", *map(str, objs)],
                         capture_output=True, text=True, check=True).stdout
    return out.strip().splitlines()[-1]


def _lines(text, code_only):
    if code_only:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        text = re.sub(r"//[^\n]*", "", text)
    return [l.strip() for l in text.splitlines() if l.strip()]


def _added_loc(tfm, rels):
    """Lines PoX adds, 'non-blank / code-only', working tree vs BASE.
    A new file counts whole; a modified upstream file counts only the
    lines that are new in it (a line diff of the comment-stripped text),
    so PoX code inside attest_core.c or platform_sp.c is not missed."""
    nb = code = 0
    for rel in rels:
        try:
            new = (tfm / rel).read_text(errors="replace")
        except OSError:
            continue
        r = subprocess.run(["git", "show", f"{BASE}:{rel}"], cwd=tfm,
                           capture_output=True, text=True)
        old = r.stdout if r.returncode == 0 else ""
        for code_only in (False, True):
            sm = difflib.SequenceMatcher(None, _lines(old, code_only),
                                         _lines(new, code_only), autojunk=False)
            n = sum(j2 - j1 for op, _, _, j1, j2 in sm.get_opcodes()
                    if op in ("insert", "replace"))
            if code_only:
                code += n
            else:
                nb += n
    return f"{nb} / {code}"


# Secure code PoX adds, by the root of trust it runs in. The request
# decoder (DECODER) and the shared code (SHARED) are compiled into
# whichever partition hosts PoX.
_SHARED_FILES = [DECODER, SHARED]
# A always compiles the COSE signer (its tokens); B only with the
# optional counter query, which is reported on its own row.
COSE_SIGN = "interface/include/tfm_pox_cose_sign.h"
SEQ_QUERY = "interface/include/tfm_pox_seq_query.h"
_ATT_FILES = [f"{ATT}/{f}" for f in (
    "attest_core.c", "attest.h", "tfm_attest_req_mngr.c",
    "attest_session.c", "attest_session.h")]
_DMA_GATE = ["secure_fw/partitions/platform/platform_sp.c",
             "interface/include/tfm_pox_dma.h"]
_DMA_PORTS = {
    "LPC55S69": ["platform/ext/target/nxp/common/services/src/tfm_platform_system.c",
                 "platform/ext/target/nxp/lpcxpresso55s69/target_cfg.c"],
    "AN521 (QEMU)": ["platform/ext/target/arm/mps2/an521/services/src/tfm_platform_system.c",
                     "platform/ext/target/arm/mps2/an521/target_cfg.c"],
}
# Approach A's token key is a TF-M builtin key held by Crypto (PRoT):
# its slot, loader, and policy rows live in the platform key table.
_POX_KEY = ["platform/ext/common/template/crypto_keys.c",
            "secure_fw/partitions/crypto/psa_driver_api/tfm_builtin_key_loader.h"]
_SHARED_HDRS = ["interface/include/tfm_pox_request.h",
                "interface/include/tfm_pox_defs.h",
                "interface/include/tfm_attest_iat_defs.h",
                "interface/include/tfm_attest_defs.h",
                "interface/include/tfm_pox_key_id.h"]


# Request authentication (Verifier-to-device): the code that exists only
# because requests are authenticated. Each entry is (file, first line,
# last line), both regexes on stripped lines, both lines counted. The
# shared core's POX_AUTH branch (request key, COSE check call, ITS
# counter, accept), the decoder's COSE verify/validate wrapper and its
# t_cose includes, and the counter claim each token encoder adds. The
# optional counter query is reported on its own row. Regexes match at
# column 0, so an indented closing brace does not end a region.
_AUTH_SHARED = [
    (SHARED, r"#if POX_AUTH$", r"#else /\* !POX_AUTH \*/", False),
    (DECODER, r"#ifdef POX_SYMMETRIC_REQUEST_AUTH$", r'#include "t_cose/t_cose_common.h"'),
    (DECODER, r"/\* Verify the COSE envelope", r"}$"),
]
_AUTH_A = [(f"{POX}/pox_encoder.c", r"#if POX_REQUEST_AUTH$", r"#endif")]
_AUTH_B = [(f"{ATT}/attest_core.c", r"#if POX_REQUEST_AUTH_ATT$", r"#endif")]


def _region_loc(tfm, regions):
    """'non-blank / code-only' lines inside the given regions; a region
    runs from its start line to the first later line matching its end
    regex, that end line included unless the entry says False."""
    nb = code = 0
    for rel, start, end, *incl in regions:
        lines = (tfm / rel).read_text(errors="replace").splitlines()
        i = next(k for k, l in enumerate(lines) if re.match(start, l))
        j = next(k for k in range(i + 1, len(lines)) if re.match(end, lines[k]))
        text = "\n".join(lines[i:j + (1 if not incl or incl[0] else 0)])
        nb += len(_lines(text, False))
        code += len(_lines(text, True))
    return nb, code


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pox footprint", description=__doc__.splitlines()[0])
    ap.add_argument("tfm", nargs="?", type=Path, default=env.TFM_DIR)
    ap.add_argument("build", nargs="?", type=Path, default=env.BUILD_DIR / "tfm")
    a = ap.parse_args(argv)
    tfm, b = a.tfm, a.build
    g = lambda pat: sorted(str(p) for p in tfm.glob(pat))

    print(f"==== LoC added vs upstream baseline ({BASE}) ====")
    for scope in (POX, ATT, "interface"):
        add, dele = _git_added(tfm, scope)
        print(f"-- {scope}\n   added={add} deleted={dele}")
    add, _ = _git_added(tfm, f"{POX}/pox_session.c", f"{POX}/pox_session.h",
                        f"{ATT}/attest_session.c", f"{ATT}/attest_session.h",
                        SHARED)
    print(f"-- session-auth modules only\n   added={add}")

    print("\n==== TCB size (absolute LoC) ====")
    print("   reported as: non-blank / code-only (comments and blanks stripped)")
    print("-- standalone PoX partition (secure, in-TCB)")
    print(f"   {_loc(g(POX + '/*.c') + g(POX + '/*.h') + [str(tfm / f) for f in _SHARED_FILES + [COSE_SIGN]])}")
    print("-- PoX additions inside attestation partition (secure, in-TCB)")
    print("   (lines added to attest_core.c, attest.h, the request manager,")
    print("    plus the session file, the shared code and the request decoder)")
    print(f"   {_added_loc(tfm, _ATT_FILES + _SHARED_FILES)}")
    print("-- NS interface (untrusted relay, NOT in TCB)")
    print("   " + _loc([tfm / f for f in (
        "interface/src/tfm_pox_api.c",
        "interface/src/tfm_attest_pox_api.c", "interface/src/tfm_pox_request.c",
        "interface/include/tfm_pox_request.h",
        "interface/include/tfm_pox_defs.h", "interface/include/psa/proof_of_execution.h")]))
    print("\n==== TCB added, by root of trust (non-blank / code-only) ====")
    pox_files = sorted(str(p.relative_to(tfm)) for p in tfm.glob(POX + "/*.[ch]"))
    print("-- Approach A, ARoT: dedicated PoX partition")
    print(f"   {_added_loc(tfm, pox_files + _SHARED_FILES + [COSE_SIGN])}")
    print("-- Approach B, PRoT: Initial Attestation additions")
    print(f"   {_added_loc(tfm, _ATT_FILES + _SHARED_FILES)}")
    print("-- of which request authentication (Verifier to device), A / B")
    sa = _region_loc(tfm, _AUTH_SHARED)
    ra, rb = _region_loc(tfm, _AUTH_A), _region_loc(tfm, _AUTH_B)
    print(f"   {sa[0] + ra[0]} / {sa[1] + ra[1]} / {sa[0] + rb[0]} / {sa[1] + rb[1]}")
    print("   (shared core POX_AUTH branch, COSE request check, counter claim)")
    print("-- Optional counter query (POX_SEQ_QUERY), added to A / to B")
    print(f"   {_added_loc(tfm, [SEQ_QUERY])} / {_added_loc(tfm, [SEQ_QUERY, COSE_SIGN])}")
    print("-- Approach A, PRoT: builtin PoX token key (platform key table)")
    print(f"   {_added_loc(tfm, _POX_KEY)}")
    print("-- Both, PRoT: Platform service DMA gate (generic)")
    print(f"   {_added_loc(tfm, _DMA_GATE)}")
    for board, files in _DMA_PORTS.items():
        print(f"-- Both, PRoT: platform DMA block, {board} port")
        print(f"   {_added_loc(tfm, files)}")
    print("-- Both: interface headers the secure code includes")
    print(f"   {_added_loc(tfm, _SHARED_HDRS)}")
    print("   (tfm_pox_request.h also declares the NS-side encoder)")
    print()
    print("-- whole secure_fw tree, for TCB context (upper bound)")
    print(f"   {_loc(g('secure_fw/**/*.c') + g('secure_fw/**/*.h'))}")

    pox_o = b / POX / "CMakeFiles/tfm_app_rot_partition_pox.dir"
    att_o = b / ATT / "CMakeFiles/tfm_psa_rot_partition_attestation.dir"
    print("\n==== Static memory (text/data/bss, bytes) ====")
    print("-- PoX dedicated partition (tfm_app_rot_partition_pox)")
    print(_size(*sorted(pox_o.glob("*.o"))))
    print("-- Attestation partition total (this branch)")
    print(_size(*sorted(att_o.glob("*.o"))))
    print("-- PoX-added objects inside the attestation partition")
    print("   (the shared code and request decoder compile into attest_session.o)")
    print(_size(att_o / "attest_session.o"))
    print("-- Whole secure image")
    out = subprocess.run([env.sdk_tool("size"), str(b / "bin/tfm_s.elf")],
                         capture_output=True, text=True, check=True).stdout
    print(out.strip().splitlines()[-1])
    print("\nPartition stacks (yaml): PoX 0x1000 (4 KiB), Attestation 0x1000 (4 KiB)")
    print("NOTE: for the attestation-partition DELTA and the whole-image delta,")
    print("run this again on a baseline build (manifest-rev checked out) and subtract.")
