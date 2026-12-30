# Zephyr-TFM-PoX

Verifier-authorized Proof of Execution (PoX) as a service of Trusted
Firmware-M (TF-M 2.2.2), with Zephyr in the non-secure world, on
Cortex-M33 with TrustZone-M.

A non-secure function is executed under secure-side control and its
output is bound into a signed attestation token: proof that *this
function*, at *this address*, ran on *this device*, in *this boot*,
with *this verifier's authorization*.

Two implementations are built side by side, so they can be compared on
the same silicon; a deployment ships exactly one:

| Placement | Where | Signs with | Cost (auth, LPC55S69, 2026-10-02 campaign) |
|---|---|---|---|
| Dedicated partition | new ARoT partition | its own ECDSA PoX key | 1,354.5 ms per request |
| Extended Initial Attestation | inside the PRoT attestation partition | the IAK | 1,007.8 ms per request |

Targets: `mps2/an521` under QEMU for development, and
`lpcxpresso55s69/lpc55s69/cpu0/ns` (NXP LPC55S69) on real silicon,
where all evaluation results were measured.

## Repository layout

| Path | Contents |
|---|---|
| `src/` | Non-secure app: PoX client wrappers, attested functions, security test, benchmark |
| `tools/` | `tools/pox` (single entry point) and the `tools/poxtools/` Python package behind it; `tools/verifier/` offline token verifier |
| `conf/` | Kconfig overlays and the TF-M project config (NS-interrupt masking) |
| `third_party/beebs/` | Three BEEBS kernels (GPL-3.0, unmodified, pinned; see `SOURCE.txt`) |

The PoX secure-side code lives in the TF-M tree (PoX branch, see
[Prerequisites](#prerequisites)), not in
this repository: `secure_fw/partitions/proof_of_execution/` (dedicated
partition), the PoX additions in `secure_fw/partitions/initial_attestation/`,
and the NS interface in `interface/`.

## Request format and authentication

The verifier's request is CBOR and COSE, like the token. Its payload is
a CBOR map that reuses the token's claim labels
(`interface/include/tfm_pox_request.h` in the TF-M tree):

```
{ 10: nonce, -75012: faddr, -75014: input, -65537: session_id,
  -65541: seq }
```

| Mode | Request | Anti-replay | Build |
|---|---|---|---|
| auth (default) | COSE_Sign1, ES256, signed by the verifier | sequence number above the one stored in ITS; holds across reboots | `tools/pox build` |
| auth, symmetric | COSE_Mac0, HMAC 256/256 under a shared key | same | `tools/pox build --symmetric` |
| no-auth | the bare payload map (research baseline) | none | `tools/pox build --no-auth` |

The device checks the COSE signature with t_cose, then decodes the
payload with QCBOR (`interface/include/tfm_pox_request_decode.h`,
header-only, compiled into each partition), then checks that the input
in the caller's buffer is the signed input and that seq is above the
highest one stored in ITS, stores the new seq in ITS, and only then
runs F. The NS app relays
the request bytes as `in_vec[0]` and names its own input/output buffers
in `in_vec[1]`. `tools/pox sign` (`tools/poxtools/creds.py`) signs the
requests. TF-M exports the encoder to the NS side
(`tfm_pox_request_encode()` in `interface/include/tfm_pox_request.h`):
the caller fills in only the fields its request needs and picks the
envelope (bare map, `COSE_Sign1`, `COSE_Mac0`); the security test uses
it to change one field at a time.

In a no-auth build the security test sends the same attack requests and
shows them being ACCEPTED — the baseline for what authentication
closes. (The faddr-redirection scenario runs only with authentication:
without it the device would branch into the middle of the function and
fault instead of rejecting the request.)

The counter follows the prover-side design of Brasser et al. (DAC '16):
the request is authenticated first, so a forged request never touches
the counter or ITS; an accepted one costs one ITS write. Because the
counter is in ITS, a request captured before a reboot is still
rejected after it. If the ITS write fails, the request is rejected and
F does not run; if the device loses power between the write and F, the
request is consumed and the verifier must issue a new one.

To learn the device's counter (after an ITS reset, a lost reply, or a
crash between the write and F), the verifier sends a counter query: the
same COSE protection over `{10: nonce, -65542: 1}`. The device verifies
it like a request, then answers `{10: nonce, -65541: stored seq,
-65542: 2}` under its token key (IAK, or the PoX partition key), without
running F or writing ITS (`TFM_POX_GET_SEQ`, `TFM_ATTEST_GET_POX_SEQ`).
The reply crosses the NS app, so the verifier checks it like a token
before moving its own counter (`tools/poxtools/resync.py`); it also
refuses a counter at INT64_MAX - 1 or above, which would leave no room
for further requests. A captured query can be replayed (no counter
gates it); each replay costs the device one verify and one sign.

## What the token says about F and its input

The token carries `FUNCTION_ADDRESS`, the address the secure side
called. F's code is not measured at run time: as in a plain IAT, it is
covered by the boot measurement of the non-secure image
(`SW_COMPONENTS`), so F must be in NS flash. The verifier checks the
measurement and that `FUNCTION_ADDRESS` is where F sits in its own
build.

Just before running F, the secure side copies F's input into Secure
memory and puts it in the token as `INPUT_VALUE` (-75014), so a
verifier that did not choose the input still learns it. F can rewrite
its input while it runs; the claim records what it started from. The
device rejects an input over 64 bytes (`POX_INPUT_CLAIM_MAX`) and one
that is not wholly Non-Secure.

The verifier's request signature is checked on the device and not
echoed in the token: a token is issued only after that check passed.

## Prerequisites

Standard Zephyr development environment (SDK 0.16.8, west, CMake,
QEMU) — see the [Zephyr Getting Started Guide](https://docs.zephyrproject.org/latest/develop/getting_started/index.html).
The app expects a workspace at `~/zephyrproject` (override with
`ZEPHYR_WORKSPACE`), with the TF-M module replaced by the PoX branch
(`zephyr-tfm-2.2.2-pox-dev`), available at
<https://anonymous.4open.science/r/trusted-firmware-m-BCE5/>. The scripts find west, the SDK and the
TF-M tree on their own (and set `ZEPHYR_TOOLCHAIN_VARIANT=zephyr`,
which CMake 4.4+ needs); `tools/pox env` shows what they found.

## Quick start: `tools/pox`

Everything goes through one command, `tools/pox`:

```sh
tools/pox test          # retest everything (QEMU, ~2 min)
tools/pox demo          # one end-to-end demo on QEMU
tools/pox demo --hw     # the same on the LPC55S69
tools/pox help          # all commands
```

**What to run after a change:** `tools/pox test`. It runs the
tooling's unit tests, then the QEMU demo without authentication and then in the default auth mode, each
of which builds with credential re-signing, runs the security
scenarios and verifies the returned tokens offline, then runs the
verifier regression suite. It prints one PASS/FAIL line per step and
exits non-zero on any failure; per-step logs are in `build-test/`.
Add `--hw` to also run an authenticated demo on the board. The tree is
left in the default auth mode, matching the checked-in credentials.

| Command | What it does | Module (`tools/poxtools/`) |
|---|---|---|
| `test [--hw]` | Full regression, as above | `regress.py` |
| `unit` | Unit tests of the tooling (no board, under a second) | `tests/` |
| `demo [--hw] [opts]` | Build, run, harvest tokens, verify offline | `demo.py` |
| `build [opts]` | `west build` + credential re-sign cycle | `build.py` |
| `bench [opts]` | QEMU latency benchmark + statistics | `regress.py` |
| `image <name> [opts]` | HW: build and save a benchmark image into a campaign folder | `campaign.py` |
| `capture <name>...` | HW: flash saved images, capture, integrity check, `.meta.txt` | `campaign.py`, `hw.py` |
| `ram [--hw]` | Peak secure-stack usage | `peak_ram.py` |
| `footprint` | LoC added to TF-M, static memory per partition | `footprint.py` |
| `analyze` / `parse <log>` | Regenerate statistics from console logs | `analyze.py`, `parse_bench.py` |
| `verify <token>` | Offline token verification | `tools/verifier/verify.sh` |
| `sign` | Re-sign test credentials by hand | `creds.py` |

`tools/pox <command> --help` prints a command's details.

### How the tooling is organised

`tools/pox` is a three-line launcher: it runs the `tools/poxtools`
Python package with west's venv Python, which already has the two
third-party dependencies (`cryptography` for signing, `pyserial` for
hardware capture). `cli.py` only dispatches; each command lives in its
own module, and they share:

- `env.py` — every path, the toolchain discovery and the environment
  overrides (`tools/pox env` prints them), in one place
- `build.py` — the build options and the credential re-sign cycle, used
  by `build`, `demo`, `bench` and `image` alike
- `qemu.py` / `hw.py` — console capture under QEMU and on the board;
  `hw.check_integrity()` is the capture integrity check

Errors are raised as `PoxError` and reported by `cli.py` with a non-zero
exit, so a failed step can never be silently ignored. Logic that needs
no hardware (build options, credential signing and parsing, capture
integrity, token extraction) is covered by `tools/poxtools/tests/`. `tools/build.sh`
remains as a one-line alias for `tools/pox build`, so build commands
recorded in older `results/*.meta.txt` files still run.

## Demo

```sh
tools/pox demo                   # auth: verifier-signed requests
tools/pox demo --no-auth         # no-auth baseline
tools/pox demo --pristine        # clean build first (combinable)
tools/pox demo --no-build        # reuse the existing build
tools/pox demo -v                # verbose (see below)
tools/pox demo --hw ...          # any of the above on the LPC55S69
```

Builds (with automatic credential re-signing), runs the image with
the console captured to `build/demo.log`, extracts the PoX tokens from
the console hex dumps into `build/tokens/*.cbor`, and verifies each
token offline with the bundled verifier. Exit 0 = every security
scenario passed and every token verified.

`-v` additionally prints everything that moves through the protocol:
the full build output, the request material the NS caller sends
(session id, nonces, verifier signatures, seq values from
`src/pox_test_creds.h`), the full device console, a hexdump of every
extracted token, and the verifier's decoded claim set.

## Build options

```sh
tools/pox build                    # auth, tests only
tools/pox build --no-auth          # no-auth baseline (request auth compiled out)
tools/pox build --bench            # + latency benchmark (see BENCHMARKING.md)
tools/pox build --ram              # + stack watermarks, for peak-RAM measurement
tools/pox build --run              # start QEMU after building

tools/pox build --hw               # LPC55S69 instead of QEMU
tools/pox build --board <board>    # default mps2/an521/cpu0/ns
tools/pox build --iters <n>        # benchmark sample count (default 50)
tools/pox build --conf <file.conf> # extra Kconfig overlay
tools/pox build --pristine         # clean build (automatic on a board change)
```

`demo`, `bench` and `image` accept the same options.

Research variants (each changes what is measured; see the comments in
`CMakeLists.txt`):

| Option | Effect |
|---|---|
| `--case` | Attested function = SHA-256 over 4 KiB of the device's own NS code (`src/attest_measure.c`, see `CASE_STUDY.md`) |
| `--beebs prime\|crc32\|search` | Attested function = one BEEBS kernel (`src/attest_beebs.c`, `third_party/beebs`) |
| `--symmetric` | Symmetric cryptography everywhere: HMAC-SHA256 (`COSE_Mac0`) instead of ECDSA P-256 for the Initial Attestation token (TF-M `SYMMETRIC_INITIAL_ATTESTATION`), the dedicated partition's own token, and request authentication (32-byte tags). TF-M derives the last two (`POX_SYMMETRIC_TOKEN`, `POX_SYMMETRIC_REQUEST_AUTH`) from `SYMMETRIC_INITIAL_ATTESTATION`, so a build is symmetric or asymmetric all the way and cannot mix them. With `--no-auth` only the tokens change. The Verifier then holds every key, so it could forge tokens and third parties cannot check them; the device must keep the request key secret. The verifier picks its key by the token's COSE tag (`tools/verifier/keys/symmetric_key.bin` for MAC tokens) |
| `--irqprobe` | Count NS interrupts serviced while the attested function runs (not combinable with `--bench`) |
| `--maskns-off` | Drop `CONFIG_TFM_SECURE_THREAD_MASK_NS_INTERRUPT` (TF-M's stock default). **Unsafe for PoX**: NS code can run inside the attested function. Research builds only |

`tools/pox build` wraps `west build` and converges the embedded test
credentials: the verifier signature binds `sample_function1`'s runtime
address (faddr) and the request mode, so any layout shift or mode
switch invalidates them. It re-signs (`tools/poxtools/creds.py`)
and rebuilds incrementally until the address is stable. A plain
`west build` with a stale `src/pox_test_creds.h` is caught at compile
time (mode mismatch) or fails every valid-credential scenario with
-133 (faddr mismatch; the boot log prints the re-sign command).

## What the demo runs

1. **Function run** — executes `sample_function1` through both PoX
   paths with valid verifier credentials; prints the function output
   and the signed token (hex).
2. **Security test** — adversarial scenarios per path, each printed
   as expect/result and numbered as in the paper's attack table. Auth
   builds (19 per path, `38/38` on success): S1 replayed request, S2
   forged verifier signature, S3 authorization redirection to a
   different faddr, S4 input substitution (a valid credential sent with
   a different input; the signature binds the input, so it is rejected
   before F runs), S5 session-ID substitution, S6 replay after reboot
   (the test reboots the device once and resends a request accepted
   before the reboot), S7 malformed credentials (illegal field lengths), S8
   hand-crafted malformed raw requests sent with `psa_call` directly so
   the secure-side COSE/CBOR decoder is what rejects them, S18 a flood
   of 16 forged requests (all rejected before the counter or ITS is
   touched), S9 a fresh-credential control that must still be accepted,
   the buffer-layout checks S10-S13 and S15-S17, and S19 the counter
   query (after the reboot: a forged query and crossed query/request
   messages are rejected; the signed reply is checked on the host by
   `tools/poxtools/resync.py`). No-auth builds (20 per path, `40/40`,
   S19 expecting "not supported"): S1, S2, S4 and S5 shown being
   ACCEPTED, S8 still rejected, the S9 control, and two checks of the
   service's own limits that are not attacks on request authentication:
   X1 a function address in RAM and X2 an input over 64 bytes (both
   rejected).
3. **Benchmark** — only in `--bench` builds (`BENCHMARKING.md`).

## Running on hardware

The LPC55S69 needs `pyocd` (its debugger is an NXP LPC-Link2 speaking
CMSIS-DAP, *not* a SEGGER J-Link) and a debug-mailbox unlock
(`tools/lpc55_unlock.py`, applied automatically), because TF-M makes
the flash controller Secure-only. One-time setup:

```sh
python3 -m venv .pyocd-venv && .pyocd-venv/bin/pip install pyocd
```

Then, with the board plugged in:

```sh
tools/pox demo --hw                          # functional + security check
tools/pox image auth -o results/<campaign>     # build a 300-iteration benchmark image
tools/pox capture auth -o results/<campaign>   # flash, capture, integrity check
```

Every hardware run erases, flashes and captures the resulting boot,
then verifies the capture is complete. **One run per flash**: ITS
persists on hardware and holds the highest accepted sequence number,
so the pre-signed credentials (seq 1 up) only validate after a chip
erase. The serial port is auto-detected; set `POX_HW_PORT` if several
boards are attached.

Two hardware quirks:

- **"Error: already open"** at the erase step means the LPC-Link2
  holds a stale debug session. Unplug and replug the USB cable.
- The LPC-Link2 virtual serial port degrades over repeated
  erase/flash cycles; budget one USB replug every ~3 captures.

Full campaign workflow, peak-RAM measurement and post-processing in
`BENCHMARKING.md`.

## Evaluation results

The raw measurement captures (`results/`) are omitted from this
anonymized artifact. Paths of the form `results/<date>/...` in the
documentation and source comments refer to that omitted data.
`tools/pox image` / `capture` regenerate a campaign folder, and
`tools/pox analyze` and `tools/pox parse <log>` compute the statistics
from the CSV lines in the console logs.

## Offline token verification

`tools/verifier/` is a vendored, PoX-extended copy of TF-M's
iat-verifier (`tools/verifier/README.md` lists the delta):

```sh
tools/pox verify build/tokens/token_standalone.cbor
```

Checks the COSE signature and the claim formats.
A PoX token is only accepted against a reference for the attested
function: `--elf PATH --function NAME` (the verifier's build;
`FUNCTION_ADDRESS` must be the address of that function in it) or
`--faddr HEX`. The input is taken from `INPUT_VALUE`; a verifier that
chose the input can also pass `--input HEX`. `--output HEX` is the
output the non-secure side received; `EXECUTION_VALUE` must equal it in
value and length, because the caller chooses how many output bytes are
attested and that length is not in the signed request. Without a
function reference or a received output the verifier refuses;
`--no-pox-reference` checks the format alone. A token that still carries a claim of an older layout
(`FUNCTION_HASH`, `INPUT_HASH`, `POX_SESSION_SIGNATURE`) is rejected.
`tools/pox demo` passes
`--elf build/zephyr/zephyr.elf --function sample_function1 --input 0a000000 --output 0b`,
taking the output from the device's `received output` line:

```sh
tools/pox verify build/tokens/token_att.cbor --elf build/zephyr/zephyr.elf --function sample_function1 --input 0a000000 --output 0b
```
Dependencies self-install into `tools/verifier/.venv` on first run.

Verifier regression suite (synthesizes tampered tokens from a good
one and asserts each verdict — 18 cases):

```sh
tools/verifier/test_verifier.sh build/tokens/token_standalone.cbor
```

## Code style

`src/` follows `.clang-format` (4-space indent, Linux braces, 80
columns). Pointer/length parameter pairs are kept on one line by hand,
which clang-format cannot preserve, so format changed lines only:

```sh
git clang-format          # formats only what you changed
```

The generated credential headers (`src/pox_*_creds.h`) and
`third_party/` are excluded (`.clang-format-ignore`).

## Twister

`sample.yaml` runs the default auth build and asserts the function
output and `38/38 scenarios passed`. The checked-in
`src/pox_test_creds.h` is signed for that mode.

## Keys (DEV ONLY)

All keys in this repo are publicly known test vectors (RFC 6979 P-256,
TF-M dummy IAK), and the dedicated partition's PoX signing key is
compiled into the secure image. `-DPOX_ALLOW_PLACEHOLDER_KEY=ON` in
`CMakeLists.txt` makes the secure side accept them for bring-up.
Production requires replacing the verifier key (both partition copies
and the PEMs) and the PoX signing key with provisioned per-device keys,
and dropping that flag — see `tools/verifier/README.md` for the exact
list.
