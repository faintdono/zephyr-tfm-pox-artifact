# One-shot request verification (not in use)

The PoX service verifies each request with t_cose (the default). This
folder keeps an alternative that we measured but did not adopt: a one-shot
check that replaces t_cose's multi-part Crypto calls with a single one.

- `0001-one-shot-pox-verify.patch`: the TF-M change (TF-M commit
  `<anonymized-commit>`, on top of `<anonymized-parent-commit>`). It touches
  `interface/include/tfm_pox_request_decode.h` and the verifier key usage
  in `attest_session.c` and `pox_session.c`.
- Measurements: `results/2026-12-15/AUTH_TCOSE_VS_ONESHOT.md` and
  `results/2026-12-15/verify_cmp/`.

## What differs

Both versions compute the same MAC or signature over the same bytes: the
COSE `MAC_structure` `["MAC0", protected, h'', payload]` (HMAC-SHA256) or
`Sig_structure` `["Signature1", protected, h'', payload]` (ECDSA P-256).
Only the way the secure side reaches the Crypto partition changes, and each
call into it is an IPC round trip of about 13-14k cycles on the LPC55S69.

| | t_cose (in use) | one-shot (this patch) |
|---|---|---|
| COSE parsing | t_cose | QCBOR, our own code (~80 lines) |
| MAC check | `psa_mac_verify_setup`, 2x `psa_mac_update`, `psa_mac_verify_finish`: 4 IPCs | `psa_mac_verify`: 1 IPC |
| Signature check | `psa_hash_setup`, ~7x `psa_hash_update`, `psa_hash_finish`, `psa_verify_hash`: ~10 IPCs | `psa_verify_message`: 1 IPC |
| Verifier key usage | `VERIFY_MESSAGE \| VERIFY_HASH` | `VERIFY_MESSAGE` |
| Extra stack | none | buffer of `POX_REQUEST_MAX` + 24 bytes for the to-be-signed structure |
| Accepted requests | any valid COSE_Mac0 / COSE_Sign1 that t_cose accepts | one fixed profile: tag 17/18, alg 5 / -7 in the protected header, no `crit` |

## Measured effect (LPC55S69, 96 MHz, n = 300)

Same timing method (timer starts after the request is encoded):
`results/2026-12-15` (one-shot) vs `results/2026-12-16` (t_cose).

- Symmetric, with request authentication: Approach B 4.15 -> 3.72 ms
  (-10%), Approach A 6.86 -> 6.45 ms (-6%).
- Asymmetric: ratios to `iat` change by less than 0.01 (B 2.976 -> 2.972,
  A 3.977 -> 3.974), because the ECDSA verify itself dominates.
- Flash: -2,112 bytes for either approach alone (Approach B +8,580 ->
  +6,468, Approach A +11,460 -> +9,348 over upstream TF-M, asymmetric).
  Static RAM: unchanged.

## Why we kept t_cose

The saving matters only in the symmetric configuration. t_cose is the
library TF-M already uses for its tokens, so verifying requests with it adds
no COSE parsing of our own to review and accepts any valid COSE message.

## Applying it

From the TF-M tree:

    git am /path/to/zephyr-tfm-pox/docs/oneshot-verify/0001-one-shot-pox-verify.patch

Then rebuild with `tools/pox build --pristine` and run `tools/pox test`.
