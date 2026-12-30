# PoX Benchmark Workflow

All benchmark code lives in this application repo. The TF-M tree is
the artifact under measurement and is never modified for benchmarking;
build variants are selected purely through `TFM_CMAKE_OPTIONS` passed
from `CMakeLists.txt`.

Two targets are supported:

| Target | Board | Use |
|---|---|---|
| **Hardware** | `lpcxpresso55s69/lpc55s69/cpu0/ns` | all headline results — absolute cycles, CV ≤ 0.12 % |
| **Emulation** | `mps2/an521/cpu0/ns` (QEMU) | cheap build cycling, exploration |

Emulated cycle counts are virtual time: they preserve ordering and
compile-time quantities but not magnitudes of differentials between
operations of different kinds. See §4.9 of `results/archive/analyze_result.md`
for exactly what transferred and what did not.

## What gets measured

NS-side end-to-end latency (DWT cycle counter via the Zephyr timing
API), `POX_BENCH_ITERS` samples per scenario after `POX_BENCH_WARMUP`
discarded warmup iterations:

| Scenario         | What it times                                        |
|------------------|------------------------------------------------------|
| `iat`            | `psa_initial_attest_get_token` — plain IAT baseline, and the cross-build control |
| `func_direct`    | `sample_function1` called directly from NS — bare workload |
| `att_pox`        | PoX via the attestation partition (`TFM_ATTEST_GET_POX`) |
| `pox_standalone` | PoX via the dedicated partition (`TFM_POX_GET_TOKEN`) |

Every PoX iteration uses a fresh verifier-signed credential
(`src/pox_bench_creds.h`); the secure side rejects a non-increasing
sequence number, so credentials cannot be looped.

The benchmark also prints wire sizes (`req_bytes`/`token_bytes`) and,
where `CONFIG_INIT_STACKS` and `CONFIG_THREAD_STACK_INFO` are enabled,
the NS thread's own peak stack.

## Where results live

Every run's console log is captured into `results/` (tracked in git —
the CSV lines are the paper's raw data; nothing else stores the
samples). `parse_bench.py` output is regenerable from the logs at any
time.

---

# Hardware workflow (LPC55S69)

## One-time setup

```sh
python3 -m venv .pyocd-venv && .pyocd-venv/bin/pip install pyocd
.pyocd-venv/bin/pyocd list          # expect: LPC-LINK2 CMSIS-DAP
```

The board's onboard debugger is an **NXP LPC-Link2 speaking CMSIS-DAP**,
not a SEGGER J-Link — `JLinkExe` will never find it. `pyocd` is the
only tool needed; nothing else has to be installed.

## Three hardware facts that shape the workflow

**1. Reflashing needs a debug-mailbox unlock.** TF-M configures the AHB
secure controller so the flash controller is Secure-only. A plain
`pyocd flash` faults at `0x40034fe0`, and pyocd's own
`check_locked_state()` skips its unlock path because AP#0 is enabled
(cores are readable, just non-secure). `tools/lpc55_unlock.py` issues
the mailbox `START_DBG_SESSION` explicitly (UM11126 §51.6.1). Pass it
as `--script` to every pyocd invocation.

**2. One benchmark run per flash.** ITS persists in flash on real
hardware, and the device stores the highest accepted request sequence
number there. The pre-signed credentials start at seq 1, so they hold
only **after a chip erase**. `tools/pox capture` therefore does erase →
flash → capture that run (the security test reboots the device once
itself, for S6; checked only on QEMU so far, and whether the NS
`__noinit` tally survives a reset through BL2 on the LPC55S69 is still
unverified). Running the same image again without an erase replays
consumed sequence numbers (every valid-credential scenario then fails
with −133). This is the cross-boot replay defence working; it is not a
bug.

**3. The VCOM stays mute until DTR/RTS are raised.** Opening
`/dev/cu.usbmodem*` without asserting both yields zero bytes even
while the board is running normally.

## Runs

Build every image first, then capture them. Captures fail for hardware
reasons (stale probe session, degraded VCOM) that need a USB replug,
not a rebuild, so the two steps are separate:

```sh
# one folder per campaign; default results/<today> (-o DIR to override)
echo "2026-11-xx: auth/no-auth latency, isolation 1+2" > results/2026-11-xx/CAMPAIGN.txt

# image <name> = tools/pox build --hw --bench --pristine --iters 300 + options
tools/pox image auth      -o results/2026-11-xx                 # request authentication
tools/pox image noauth    -o results/2026-11-xx --no-auth       # request auth compiled out
tools/pox image auth_iso2 -o results/2026-11-xx --conf $PWD/conf/isolation2.conf

tools/pox capture auth noauth auth_iso2 -o results/2026-11-xx
```

Per image the folder ends up with `images/<name>.hex`, the credential
headers it embeds (`images/<name>.creds/`), its build command and
build log, `<name>_size.txt`, the capture `<name>.log` and a
`<name>.log.meta.txt` sidecar (build command, TF-M/app commits,
toolchain, sample counts, integrity verdict). `RUNLOG.md` gets one
timestamped line per step. `capture` stops at the first probe/flash
failure; replug the board and re-run it with the remaining names.

The serial port is auto-detected (the only `/dev/cu.usbmodem*`); set
`POX_HW_PORT` when several boards are attached. `tools/pox env` shows
what was found.

If a capture is interrupted, let it exit on its own. Killing it
with `SIGKILL` strands the CMSIS-DAP session inside the probe firmware;
every later pyocd call then returns `already open`, and only unplugging
the board clears it.

Each run takes 15–25 minutes at n = 300, most of it silent: `report()`
prints only after a scenario's full iteration count, and a proof costs
~1 s. `POX_HW_STALL` (default 900 s) sets how long silence is tolerated
before the capture gives up.

## Capture integrity

Every capture is verified (`check_integrity()` in `tools/poxtools/hw.py`) and marked
SUSPECT on malformed CSV lines, uneven or short per-scenario sample
counts (checked against the image's `--iters`), a missing scenario,
truncated `BENCH` lines, or a missing done marker:

```
integrity: OK
integrity: SUSPECT - re-run before using these numbers
```

This matters: serial loss produces logs that still *parse*. One
observed failure silently dropped an entire `att_pox` block and
`parse_bench.py` happily produced a plausible three-scenario table.
Never use a SUSPECT log.

## Sample count limits

Credentials cost **192 bytes per iteration** (32 B nonce + 64 B
signature, × 2 PoX paths) and are embedded in the image, so the
non-secure slot bounds `n`:

| Board | NS slot | Base app | Ceiling | Recommended |
|---|---:|---:|---:|---:|
| LPC55S69 | 96 KB | ~26.6 KB | ~370 | **300** |
| mps2/an521 (QEMU) | 512 KB | ~26 KB | ~2500 | 300 |

n = 300 makes p99 a genuine order statistic; at n = 50 the nearest-rank
p99 *is* the maximum and should not be reported as a separate figure.

## Peak RAM on hardware

```sh
tools/pox image ram -o results/2026-11-xx --ram --iters 50
tools/pox capture ram -o results/2026-11-xx --timeout 900   # may report SUSPECT; fine here
tools/pox ram --hw results/2026-11-xx/peak_ram_lpc.txt      # board still in the keepalive loop
```

`--ram` enables TF-M's upstream `CONFIG_TFM_STACK_WATERMARKS`
(0xdeadbeef stack fill) and compiles in a keepalive loop that keeps
issuing secure calls after the benchmark. That loop is essential:
TF-M's SAU makes secure RAM unreadable to a non-secure debug attach, so
the CPU must be **in the Secure world** when the stacks are read.
`pox ram --hw` checks this and refuses to run otherwise —
`pyocd commander -c status` should show `Core 0: Running [Secure]`.

The debug-mailbox unlock that every attach issues makes the LPC55 ROM
overwrite a fixed SRAM range, `0x300057d8`–`0x30006044` (2,156 B), which
in current layouts lies inside `tfm_sp_crypto_stack`. Read naively,
Crypto then looks 96–100 % full (the 2026-10-02 "6,108 of 6,144" was
this). `pox ram --hw` treats words in that range as unused, by address,
and says so in the report line; the real Crypto peak is ~2.3 KB,
matching QEMU and an in-run gdb read. If a stack's used part reaches the
range, the report flags that its peak cannot be read this way. See
`results/2026-10-28/H_CRYPTO_STACK.md`.

Saved dumps can be re-read offline with the same mask:
`tools/pox ram --analyze DUMP.bin:NAME@ADDR ...`.

The benchmark log from a `--ram` build is only there to confirm the run
happened; take latency from a regular `--bench` run.

---

# Emulation workflow (QEMU)

```sh
tools/pox bench                 # auth: build --bench, boot QEMU, print statistics
tools/pox bench --no-auth       # no-auth baseline
tools/pox ram                   # peak RAM of a `tools/pox build --ram` image
```

The console log lands in `build/bench_qemu.log`; copy it into a
`results/` folder to keep it. QEMU cycles are virtual time — relative
comparisons only.

## Pre-PoX baseline

Only `iat` exists there, so it answers one question: does the PoX
branch regress the stock attestation service?

```sh
git -C <tfm-tree> checkout --detach manifest-rev
west build -p always -b mps2/an521/cpu0/ns . -d build-baseline -- \
    -DPOX_RUN_BENCHMARK=ON -DEXTRA_CONF_FILE=$PWD/conf/baseline.conf
git -C <tfm-tree> checkout zephyr-tfm-2.2.2-pox-dev
```

`conf/baseline.conf` disables both PoX partitions. **Check the TF-M tree is
clean before switching commits, and restore the branch afterwards** —
script it with a `trap` so a failure cannot leave a detached HEAD.

---

# Post-processing

```sh
tools/pox parse results/2026-11-xx/auth.log --compare results/2026-11-xx/noauth.log
tools/pox analyze > ANALYSIS.md     # every paper table, from the latest campaign (POX_RESULTS_DIR overrides)
```

Prints per-scenario n/min/mean/median/p95/p99/max/std (cycles and µs),
a bandwidth table, plus derived rows:

- `att_pox − iat`, `pox_standalone − iat` — service overhead vs baseline
- `att_pox − func_direct`, … — PoX machinery net of the workload
- compare table — auth − no-auth = request-authentication cost

**Always read the `iat` row of a compare table first.** It contains no
session logic in any variant, so it is the cross-build error floor:
300 cycles between the former ring and sequence builds on hardware,
170,420 under emulation. A
differential smaller than its own control is not a result.

# Footprint / TCB size

```sh
tools/pox footprint [tfm-tree] [build/tfm]
```

LoC added vs upstream, absolute LoC of the in-TCB PoX modules (with
the whole `secure_fw` tree for context), and static text/data/bss per
partition and for the whole secure image.

For per-deployment image cost, build each variant alone into its own
build directory using `conf/variant_att.conf` (attestation-extension only)
and `conf/variant_sa.conf` (dedicated partition only), plus `conf/baseline.conf`
against `manifest-rev`, and subtract. Build all of them **without**
`--ram`, or the watermark code (~56 B) skews the smallest delta.

# Regenerating credentials

`tools/pox build` handles this automatically: build → `nm` → re-sign →
rebuild, iterating to a fixed point. It converges in two passes when
only the address moved, and three when the credential arrays change
size (`--iters 50` → `300` shifts `sample_function1`), with an error
after five.

Manual invocation only for unusual cases:

```sh
tools/pox sign --faddr <addr> --bench 300
```

Signing is deterministic (RFC 6979 nonces): the same faddr and mode
always produce byte-identical headers, so re-signing only shows
up in `git diff` when something the signature binds actually changed.

Iteration *i* is bound to sequence number `POX_BENCH_SEQ_BASE + i`
(base 100, clear of the functional-test sets, seq 1..22). Each fresh
QEMU launch starts with empty ITS (a warm reboot inside one launch keeps
it); **hardware keeps it across flashes unless erased**, which is why
each flash yields exactly one usable run. Every accepted request now
includes one ITS write. `--no-auth` builds skip the secure-side checks,
so the same credentials work there too.

Note that `pox_test.c` refuses to compile an auth build whose
credential header is not sequence-bound — a deliberate guard against a
stale header. `tools/pox build` re-signs automatically.

# Caveats for the paper

- Report medians and p99, and state `n`. At n = 50 nearest-rank p99
  equals the maximum.
- Hardware wall-clock figures assume the 96 MHz the device reports;
  the part supports 150 MHz and this is unverified. Cycle counts and
  all ratios are unaffected.
- The dominant cost throughout is **software** ECDSA P-256. The
  LPC55S69 ships a CASPER public-key accelerator that this TF-M
  configuration does not engage, so latency figures are an
  unaccelerated upper bound.
- Isolation levels 1 and 2 are both measured and differ immeasurably
  (≤0.005 % of a request); build level 2 with
  `tools/pox build --conf conf/isolation2.conf`. Level 3 is untested and
  needs `PLATFORM_HAS_ISOLATION_L3_SUPPORT`.
