# PoX Token Verifier

Vendored copy of TF-M's `iat-verifier` (from `tf-m-tools`), extended
to understand and verify the PoX claim set. Bundled here so token
verification works without a `tf-m-tools` checkout.

## Files modified vs upstream tf-m-tools

| File | Change |
|------|--------|
| `iatverifier/psa_iot_profile1_token_claims.py` | PoX claim classes: `FUNCTION_ADDRESS`, `INPUT_VALUE`, `EXECUTION_VALUE`, `POX_SESSION_ID` (-65537), `POX_CALLER_ID` (-65538), `POX_SEQ` (-65541); the retired labels `POX_BOOT_EPOCH` (-65539), `FUNCTION_HASH`, `INPUT_HASH` and `POX_SESSION_SIGNATURE` (-65540) are rejected when present |
| `iatverifier/psa_iot_profile1_token_verifier.py` | PoX claim registration gated behind `--pox-key`; `FUNCTION_ADDRESS`, `INPUT_VALUE` and `EXECUTION_VALUE` checked against the verifier's references |
| `scripts/check_iat` | new flags `--pox-key`, `--elf` with `--function`, `--faddr`, `--input`, `--output`, `--nonce`, `--measurement`, `--no-pox-reference` |
| `iatverifier/attest_token_verifier.py` | portability only: `import _cbor2` falls back to the pure-python `cbor2` module (no binary wheel on newer Pythons) |

Everything else is untouched upstream code.

## Usage

Dump a token from the demo output (the hex table printed after
"token (N bytes):"), save as CBOR, then:

```sh
tools/verifier/verify.sh token.cbor --elf zephyr.elf --function NAME --output HEX
```

Dependencies install themselves: on first run verify.sh creates
`tools/verifier/.venv` with `cbor2<6 pycose cryptography ecdsa pyyaml
pyyaml-include` (cbor2 pinned below 6 — pycose 1.1.0 cannot parse
COSE against cbor2 6.x).

Checks performed:
1. COSE_Sign1 signature (key derived from `keys/private_key.pem`)
2. Token format / claim types (PSA IoT Profile 1 + PoX claims)
3. `FUNCTION_ADDRESS` against the address of the attested function in
   the verifier's build (`--elf` with `--function`, or `--faddr`), and
   `INPUT_VALUE` against `--input` when given
4. `EXECUTION_VALUE` against `--output`, the output the non-secure side
   received: value and length must match (required with a function
   reference; the attested length is chosen by the caller and is not in
   the signed request)
5. `CHALLENGE` against `--nonce`, the nonce the verifier sent, and
   `SW_COMPONENTS` against the `--measurement` values (repeatable): the
   SHA-256 of each image the verifier built, which `tools/pox demo`
   reads from the flashed hex. Unchecked when not given.

Exit 0 = all checks pass. `-p` (already in verify.sh) prints the
decoded claims as JSON.

Manual invocation (e.g. format check only, no references):

```sh
PYTHONPATH=tools/verifier python3 tools/verifier/scripts/check_iat \
    -t PSA-IoT-Profile1-token \
    -k tools/verifier/keys/private_key.pem \
    --pox-key tools/verifier/keys/pox_verifier_pub.pem \
    --no-pox-reference \
    token.cbor
```

## Keys (DEV ONLY - both are publicly known)

| Key | Role | Matches (secure side) |
|-----|------|----------------------|
| `keys/private_key.pem` | COSE signing key: IAK for att-path tokens, and the same scalar is the standalone PoX partition's signing key placeholder | `pox_key.c` `POX_HARDCODED_PRIV_KEY`, dummy IAK provisioning |
| `keys/pox_verifier_pub.pem` | Session-auth verifier public key (RFC 6979 A.2.5 P-256 test key); its private scalar is hardcoded in `tools/poxtools/creds.py` | `POX_REQUEST_KEY_BYTES` (`interface/include/tfm_pox_partition.h`, both partitions) |

`keys/gen.py` documents how `private_key.pem` is derived.

**Never deploy these keys.** Production requires: replace both
`*_VERIFIER_PUBKEY_BYTES` arrays and `pox_verifier_pub.pem` together
with a freshly provisioned verifier key; replace
`POX_HARDCODED_PRIV_KEY` and the IAK via real provisioning; drop
`-DPOX_ALLOW_PLACEHOLDER_KEY=ON` from `CMakeLists.txt` (the secure
side then refuses the dev key at boot, fail-closed).
