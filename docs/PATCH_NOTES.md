# TF-M patch notes: shared PoX core

Applies to the TF-M tree at `modules/tee/tf-m/trusted-firmware-m`.
Base commit: `<anonymized-base-commit>` (persistent counter and counter query).

## 2026-12-17: one shared core for both deployments

This repo carries two alternative PoX deployments for TF-M:

- **Approach A:** a dedicated partition, `TFM_SP_POX` (ARoT), in `secure_fw/partitions/proof_of_execution/`.
- **Approach B:** an extension of Initial Attestation (PRoT), `TFM_ATTEST_GET_POX`, in `secure_fw/partitions/initial_attestation/`.

Until now each approach kept its own copy of the security-critical code. That code now lives once, in `interface/include/tfm_pox_partition.h`. It covers:

- running F;
- request authentication;
- the persistent counter;
- the counter query;
- COSE signing.

Every check and every PSA status is unchanged. The QEMU per-scenario status lines are identical before and after, in all four builds (ECDSA/HMAC × auth/no-auth). Evidence is in `results/2026-12-17/refactor/`.

### What changed

| Removed | Replaced by |
|---|---|
| `proof_of_execution/pox_execute.c`, `pox_execute.h`, `pox_log.h` | `tfm_pox_partition.h` |
| `initial_attestation/attest_execute.c`, `attest_execute.h` | `tfm_pox_partition.h` |
| two request-auth implementations (`pox_session.c`, `attest_session.c`) | one, compiled once per partition |
| two placeholder request keys | one `POX_REQUEST_KEY_BYTES` |
| `ns_execute()` + `ns_execute_void()` | one `ns_execute()` that passes no buffers when one is missing |
| three COSE signers | one `*_cose_sign(key_id, ...)` |
| request read/validate and counter-query handlers in each request manager | `*_session_accept()`, `*_session_get_seq()` |
| `attest_session_ctx_t` | `pox_session_ctx_t` (in both partitions) |

Size, code-only lines (comments and blanks stripped), per deployment:

| | Before | After |
|---|---|---|
| A, dedicated partition | 1587 | 1411 (−11 %) |
| B, attestation additions | 1026 | 962 (−6 %) |

These per-deployment numbers are what an adopter takes on. The "−29 % unique code" figure holds only for this repo, where both deployments live side by side.

Two intended behaviour differences, neither seen in any test:

- **Null `faddr` in A.** On a platform whose NS code starts at address 0, a null `faddr` used to produce a token without F running. A now attests F's −1 return code, as B always did.
- **IAT buffer in A.** The 704-byte IAT buffer moved from the stack to `.bss`.

### How the shared core is wired

The header has two parts.

**Declarations.** These are included through each partition's own header:

- `pox_session.h` (A) and `attest_session.h` (B) set two macros:
  - `POX_PART(n)` is the symbol prefix: `pox_##n` for A, `attest_##n` for B. Both partitions link into one secure image, so their symbols must differ.
  - `POX_AUTH` turns request authentication on or off: `POX_REQUEST_AUTH` for A, `POX_REQUEST_AUTH_ATT` for B.

**Bodies.** These compile once per partition, in `pox_session.c` (A) or `attest_session.c` (B). That file sets the partition's settings, defines `POX_PARTITION_IMPL`, and includes the header again:

| Macro | A | B |
|---|---|---|
| `POX_SEQ_ITS_UID` | `0x504F5843` ("POXC") | `0x504F5844` ("POXD") |
| `POX_REPLY_KEY` | `pox_get_signing_key_handle()` | `TFM_BUILTIN_KEY_ID_IAK` |
| `POX_COSE_MAC` | from `POX_SYMMETRIC_TOKEN` | from `SYMMETRIC_INITIAL_ATTESTATION` |
| `POX_EXEC_UNPRIV` | 1 (an ARoT can run unprivileged) | 0 (a PRoT is always privileged) |

The state (`verifier_key_handle`, `last_seq`) is `static` in that one file. Each partition therefore keeps its own key handle and its own counter. Never define `POX_PARTITION_IMPL` in a second file of the same partition: that would create a second counter.

### How to: take one approach alone (upstream patch)

TF-M would adopt A or B, not both. Neither approach depends on the other's files.

**Approach A only**

1. Take:
   - `secure_fw/partitions/proof_of_execution/`;
   - its manifest and the partition-list entry;
   - `interface/include/tfm_pox_partition.h`, `tfm_pox_request.h`, `tfm_pox_request_decode.h`, `tfm_pox_defs.h`, `tfm_pox_key_id.h`, `tfm_pox_dma.h`;
   - `interface/src/tfm_pox_api.c`, `tfm_pox_request.c`, `psa/proof_of_execution.h`;
   - the builtin PoX token key in `crypto_keys.c` and `tfm_builtin_key_loader.h`;
   - the platform-service DMA gate (`platform_sp.c` plus the target port).
2. Leave out everything under `initial_attestation/` that `ATTEST_POX` guards, and `tfm_attest_pox_api.c`.
3. Optional: collapse the prefix.
   - Replace `POX_PART(name)` with `pox_name` in the shared header:
     `sed -E 's/POX_PART\(([a-z_]+)\)/pox_\1/g'`.
   - Drop the `POX_PART` and `POX_AUTH` defines from `pox_session.h`, and use `POX_REQUEST_AUTH` directly.
4. Optional: drop the B-only branch, i.e. the `#if POX_COSE_MAC` lines that only the IAK reply needs. A still uses them when `POX_SYMMETRIC_TOKEN` is set, so keep them if A builds with symmetric tokens.

**Approach B only**

1. Take:
   - the `ATTEST_POX` parts of `initial_attestation/` (`attest_core.c`, `attest.h`, `tfm_attest_req_mngr.c`, `attest_session.c/.h`, CMake);
   - the same interface headers as A, except `tfm_pox_key_id.h`;
   - `interface/src/tfm_attest_pox_api.c`, `tfm_pox_request.c`;
   - the DMA gate.
2. Leave out `proof_of_execution/` and the PoX token key.
3. Optional:
   - Collapse the prefix as in A, with `attest_\1`.
   - Delete the `#if POX_EXEC_UNPRIV` block (the platform stack query), which B never compiles.

**Check either result**

```bash
tools/pox test
```

Then compare every `status:` line against `results/2026-12-17/counter-qemu/resync/*.device.log`, as described in `results/2026-12-17/refactor/README.md`.

### How to: change a check

1. Edit `tfm_pox_partition.h` once. Both deployments pick the change up.
2. Run `tools/pox test`. It builds and runs both paths, A and B, with and without auth.
3. Run the HMAC build too: `tools/pox demo --symmetric` and `tools/pox demo --no-auth --symmetric`.
4. If the change touches the stack check, also run the isolation-level-2 build: `tools/pox demo --conf conf/isolation2.conf --pristine`.

### Replacing the placeholder request key

Edit `POX_REQUEST_KEY_BYTES` in `tfm_pox_partition.h`, between the `EDIT BELOW` / `EDIT ABOVE` markers. The value depends on the build:

- With `POX_SYMMETRIC_REQUEST_AUTH`, it is the 32-byte HMAC key.
- Otherwise, it is the verifier's P-256 public key in SEC1 uncompressed form: 65 bytes, `0x04 || X || Y`.

Both partitions use the same key. Builds without `POX_ALLOW_PLACEHOLDER_KEY` refuse the placeholder at init, and every request is then rejected.

## 2026-12-17: isolation level 2 fixed (privileged NS copy service)

At `TFM_ISOLATION_LEVEL=2`, the first Approach-A request crashed with a MemManage fault. The bug predates the shared core: TF-M HEAD `<anonymized-base-commit>` crashes the same way. The last isolation-2 pass was on 2026-11-29, on the LPC55S69, before A copied F's input. A is an ARoT and runs unprivileged at level 2. There were two causes.

1. **Unprivileged A read NS memory directly.** A copies F's input before F runs and F's output after. At level 2 the secure MPU gives unprivileged code no access to NS memory, so the copy faulted (`DACCVIOL`, MMFAR in NS SRAM). TF-M's rule at level 2 is that an ARoT does not touch memory outside its own partition directly.
   - **Fix: a privileged copy service.** New platform ioctl `TFM_PLATFORM_IOCTL_POX_NS_READ`, handled in the generic `secure_fw/partitions/platform/platform_sp.c`, so it needs no per-platform code. It copies `len` bytes from NS address `src` into the caller's outvec. Before copying it checks:
     - the caller is `TFM_SP_POX`, and no other partition (the attestation partition is PRoT and privileged, so it never needs this);
     - `0 < len <= POX_NS_READ_MAX` (64 bytes) and the outvec is large enough;
     - the range lies inside NS SRAM or NS flash (never NS peripherals) and is non-secure by the SAU (`cmse_check_address_range`, `CMSE_NONSECURE`).
   - The service copies into its own stack buffer first, then `psa_write`s it, because `psa_write` only accepts the service's own memory.
   - In the shared core, `pox_ns_copy()` uses the service only when the partition is unprivileged (runtime `CONTROL.nPRIV` check, compiled only for A). Privileged code (B, or A at level 1) keeps a plain `memcpy`. A `_Static_assert` keeps the 64-byte cap at or above the input (64) and output (32) maxima.
   - If the output copy after F fails, no token is made (`POX_EXEC_ERR_BAD_OUTPUT`).
   - No MPU change: ARoTs stay walled off from NS memory, as in upstream TF-M. The platform HALs are untouched.
   - Cost: +18 lines in `tfm_pox_dma.h`, +49 in `platform_sp.c`, about +18 in the shared core (`pox_ns_copy()` and its two call sites). At level 2, A makes two extra PSA calls per request (input copy, output copy).
2. **`strlen` outside the unprivileged code region.** The encoder called picolibc's `strlen`. It links outside `PT_UNPRIV_CODE`, so unprivileged A faulted on executing it (`IACCVIOL`).
   - Fix: `pox_encoder.c` uses a bounded local `pox_text_len()`, through a `POX_TEXT()` macro that fails to compile if given a pointer instead of a char array, so `sizeof` cannot silently cut a claim. TF-M itself only puts `memcpy`, `memset` and `memcmp` in that region.
   - Static check (on the earlier MPU-region build, same partition code apart from the copy call): every direct branch from the unprivileged code range (`PT_UNPRIV_CODE_START`..`PT_APP_ROT_CODE_END`) to outside it goes only to the NS-entry veneers and the SPM call path, both upstream. Indirect calls are not covered.

Result on QEMU:
- Level 2, ECDSA and HMAC: 38/38, tokens and 4/4 counter replies VERIFIED, every status line identical to level 1. Token text claims keep full length (for example `PSA_IOT_PROFILE_1`).
- Level 1 unchanged: `pox test` PASS (unit, both demos, verifier); HMAC auth and no-auth status lines identical.
- LPC55S69 board at level 2, ECDSA and HMAC, authentication on: 38/38, tokens and 4/4 counter replies VERIFIED, no fault. Every status line is identical to the level-1 board run from before the refactor (`results/2026-12-17/iso2-hw/`).
- LPC55S69 board at level 1, ECDSA and HMAC, authentication on: 38/38, every status line identical to before the refactor (`results/2026-12-17/iso1-hw-refactor/`).

Not covered:
- Level 3.
- Benchmarks with these changes (paper numbers come from the pre-refactor T8 build).
- Inputs placed in NS flash: allowed by the service, but all test inputs are in RAM.
- A negative test that another partition calling the ioctl is refused: checked by code review only.

An earlier fix in this session added two static MPU regions to the AN521 HAL instead. It was dropped because static regions apply to every unprivileged ARoT, not only PoX.
