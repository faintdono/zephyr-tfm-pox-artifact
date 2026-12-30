"""parse_bench.py - aggregate PoX benchmark console logs into paper-ready statistics.

Input: a captured QEMU/serial console log containing the lines the NS
benchmark prints:

    BENCH <name>: n=.. min=.. avg=.. max=.. std=.. cycles (avg ~X us at F MHz)
    CSV,<name>,<iter>,<cycles>

Per scenario it reports n, min, mean, median, p95, p99, max, std over
the raw CSV samples (the device-side BENCH line only has min/avg/max).

Derived rows, when the needed scenarios are present:
    <pox> - iat          service overhead vs the plain IAT baseline
    <pox> - func_direct  PoX machinery net of the attested function

Compare mode isolates a build-flag cost from two runs, e.g. session
authentication (default build vs -DPOX_REQUEST_AUTH=OFF):

    tools/pox parse auth_on.log --compare auth_off.log

Cycle counts are converted to microseconds using the frequency parsed
from the BENCH lines (override with --mhz). QEMU numbers are virtual
time - use them for relative comparison only.
"""

import argparse
import math
import re
import sys
from pathlib import Path

CSV_RE = re.compile(r"^CSV,([^,]+),(\d+),(\d+)\s*$")
MHZ_RE = re.compile(r"at (\d+) MHz")
WIRE_RE = re.compile(r"^BENCH ([^:]+): req_bytes=(\d+) token_bytes=(\d+)")


def parse_log(path):
    """Return ({scenario: [cycles...]}, mhz_or_None, {scenario: (req, tok)})."""
    samples = {}
    wire = {}
    mhz = None
    for line in Path(path).read_text(errors="replace").splitlines():
        m = CSV_RE.match(line.strip())
        if m:
            samples.setdefault(m.group(1), []).append(int(m.group(3)))
            continue
        m = WIRE_RE.match(line.strip())
        if m:
            wire[m.group(1)] = (int(m.group(2)), int(m.group(3)))
            continue
        m = MHZ_RE.search(line)
        if m and mhz is None:
            mhz = int(m.group(1))
    return samples, mhz, wire


def percentile(sorted_vals, p):
    """Nearest-rank percentile on a pre-sorted list."""
    k = max(0, math.ceil(p / 100 * len(sorted_vals)) - 1)
    return sorted_vals[k]


def stats(vals):
    s = sorted(vals)
    n = len(s)
    mean = sum(s) / n
    var = sum((v - mean) ** 2 for v in s) / n
    return {
        "n": n,
        "min": s[0],
        "mean": mean,
        "median": percentile(s, 50),
        "p95": percentile(s, 95),
        "p99": percentile(s, 99),
        "max": s[-1],
        "std": math.sqrt(var),
    }


COLS = ["n", "min", "mean", "median", "p95", "p99", "max", "std"]


def fmt_row(name, st, mhz):
    cells = [f"{name:<22}"]
    for c in COLS:
        v = st[c]
        cells.append(f"{v:>12}" if c == "n" else f"{v:>12.0f}")
    if mhz:
        cells.append(f"{st['median'] / mhz:>10.1f}")
    return " ".join(cells)


def print_table(title, samples, mhz):
    print(f"== {title} (cycles{', median us at %d MHz' % mhz if mhz else ''}) ==")
    header = [f"{'scenario':<22}"] + [f"{c:>12}" for c in COLS]
    if mhz:
        header.append(f"{'med_us':>10}")
    print(" ".join(header))
    for name in samples:
        print(fmt_row(name, stats(samples[name]), mhz))
    print()


def print_derived(samples, mhz):
    med = {k: percentile(sorted(v), 50) for k, v in samples.items()}
    rows = []
    for pox in ("att_pox", "pox_standalone"):
        if pox in med and "iat" in med:
            rows.append((f"{pox} - iat", med[pox] - med["iat"]))
        if pox in med and "func_direct" in med:
            rows.append((f"{pox} - func_direct", med[pox] - med["func_direct"]))
    if not rows:
        return
    print("== derived (median deltas, cycles) ==")
    for name, d in rows:
        us = f"  (~{d / mhz:.1f} us)" if mhz else ""
        print(f"{name:<34} {d:>12}{us}")
    print()


def print_wire(wire):
    if not wire:
        return
    print("== bandwidth (bytes per request) ==")
    print(f"{'scenario':<22} {'uplink':>8} {'downlink':>9} {'total':>8}")
    for name, (req, tok) in wire.items():
        print(f"{name:<22} {req:>8} {tok:>9} {req + tok:>8}")
    print()


def print_compare(a, b, name_a, name_b, mhz):
    med_a = {k: percentile(sorted(v), 50) for k, v in a.items()}
    med_b = {k: percentile(sorted(v), 50) for k, v in b.items()}
    common = [k for k in med_a if k in med_b]
    if not common:
        print("compare: no common scenarios between the two logs")
        return
    print(f"== compare: median({name_a}) - median({name_b}), cycles ==")
    for k in common:
        d = med_a[k] - med_b[k]
        us = f"  (~{d / mhz:.1f} us)" if mhz else ""
        print(f"{k:<22} {med_a[k]:>12} - {med_b[k]:>12} = {d:>12}{us}")
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pox parse", description=__doc__.splitlines()[0])
    ap.add_argument("log", help="console log of a benchmark run")
    ap.add_argument("--compare", metavar="LOG2",
                    help="second log; prints per-scenario median deltas "
                         "(log - LOG2), e.g. auth-on minus auth-off")
    ap.add_argument("--mhz", type=int,
                    help="CPU MHz for us conversion (default: parsed "
                         "from the BENCH lines)")
    args = ap.parse_args(argv)

    samples, mhz, wire = parse_log(args.log)
    mhz = args.mhz or mhz
    if not samples:
        sys.exit(f"no CSV,<name>,<iter>,<cycles> lines found in {args.log}")

    print_table(args.log, samples, mhz)
    print_derived(samples, mhz)
    print_wire(wire)

    if args.compare:
        samples2, mhz2, _ = parse_log(args.compare)
        if not samples2:
            sys.exit(f"no CSV lines found in {args.compare}")
        print_table(args.compare, samples2, args.mhz or mhz2)
        print_compare(samples, samples2, args.log, args.compare, mhz)

