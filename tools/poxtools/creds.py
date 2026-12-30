#!/usr/bin/env python3
"""creds.py - verifier-side reference signer for PoX session
authentication (dev), and readers for the headers it writes.

Builds the Verifier's request payload, a CBOR map (tfm_pox_request.h)
    {10: nonce, -75012: faddr, -75014: input, -65537: session_id,
     -65541: seq}
and signs it as a COSE_Sign1 with ES256 (RFC 9052 Sig_structure
["Signature1", h'a10126', h'', payload]), emitting the 64-byte r||s
signature as a C header. TF-M's NS encoder
(interface/src/tfm_pox_request.c) rebuilds the same bytes on the
device side and attaches the signature. The sequence number stops
replay: the device stores the highest accepted one in ITS, so it also
stops replay across a reboot (fresh-flash QEMU starts at 0).

Uses the RFC 6979 (A.2.5) P-256 test key, which matches the placeholder
verifier public key (POX_REQUEST_KEY_BYTES in
interface/include/tfm_pox_partition.h, used by both PoX partitions) when
POX_ALLOW_PLACEHOLDER_KEY is enabled. Replace both together for real
deployments.

With mac=True (`tools/pox build --symmetric`, request auth on) each request is
a COSE_Mac0 (HMAC 256/256, MAC_structure ["MAC0", h'a10105', h'',
payload]) under REQUEST_HMAC_KEY instead, giving 32-byte
credentials; that key matches the placeholder request key in
tfm_pox_partition.h (POX_SYMMETRIC_REQUEST_AUTH).

`tools/pox build` calls sign() automatically whenever the embedded
credentials go stale. By hand:

    tools/pox sign --faddr 0x100019a5 [--bench N] [--out FILE]
"""

import argparse
import re
from pathlib import Path

from . import env

# Request format version: 5 = CBOR payload in COSE_Sign1 / COSE_Mac0
# with a persistent seq (4 also bound a boot epoch, 3 was the
# hand-made byte transcript). Headers record it so tools/pox build
# re-signs stale ones.
TRANSCRIPT_VERSION = 0x06

# Payload labels (tfm_pox_request.h), the token's claim labels.
LABEL_NONCE, LABEL_FADDR, LABEL_INPUT = 10, -75012, -75014
LABEL_SESSION_ID, LABEL_SEQ = -65537, -65541
# Counter query and reply marker (tfm_pox_request.h): 1 query, 2 reply.
LABEL_SEQ_SYNC, SEQ_SYNC_QUERY, SEQ_SYNC_REPLY = -65542, 1, 2

# COSE protected headers {1: alg}: ES256 (-7), HMAC 256/256 (5).
PROT_ES256 = bytes([0xA1, 0x01, 0x26])
PROT_HMAC = bytes([0xA1, 0x01, 0x05])


def _head(major: int, v: int) -> bytes:
    """Shortest CBOR head (RFC 8949 preferred serialization)."""
    m = major << 5
    if v < 24:
        return bytes([m | v])
    for ai, n in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if v < (1 << (8 * n)):
            return bytes([m | ai]) + v.to_bytes(n, "big")
    raise ValueError("CBOR argument too large")


def _int(v: int) -> bytes:
    return _head(0, v) if v >= 0 else _head(1, -1 - v)


def _bstr(b: bytes) -> bytes:
    return _head(2, len(b)) + b


def request_payload(nonce, faddr, inp, session_id, seq) -> bytes:
    """The payload map, in the field order tfm_pox_request_encode() uses."""
    items = [(LABEL_NONCE, _bstr(nonce)), (LABEL_FADDR, _int(faddr)),
             (LABEL_INPUT, _bstr(inp))]
    if session_id is not None:
        items.append((LABEL_SESSION_ID, _bstr(session_id)))
    if seq:
        items.append((LABEL_SEQ, _int(seq)))
    return _head(5, len(items)) + b"".join(_int(k) + v for k, v in items)


def query_payload(nonce) -> bytes:
    """Counter query payload {10: nonce, -65542: 1}, the field order
    tfm_pox_request_encode() uses with seq_sync set."""
    return (_head(5, 2) + _int(LABEL_NONCE) + _bstr(nonce)
            + _int(LABEL_SEQ_SYNC) + _int(SEQ_SYNC_QUERY))


def to_be_signed(payload: bytes, mac: bool) -> bytes:
    """COSE Sig_structure (Sign1) or MAC_structure (Mac0), empty AAD."""
    ctx = b"MAC0" if mac else b"Signature1"
    prot = PROT_HMAC if mac else PROT_ES256
    return (_head(4, 4) + _head(3, len(ctx)) + ctx + _bstr(prot)
            + _bstr(b"") + _bstr(payload))


def cose_request(payload: bytes, cred: bytes, mac: bool) -> bytes:
    """The whole request: tag 18 (Sign1) or 17 (Mac0) [prot, {}, payload, cred]."""
    prot = PROT_HMAC if mac else PROT_ES256
    return (_head(6, 17 if mac else 18) + _head(4, 4) + _bstr(prot)
            + _head(5, 0) + _bstr(payload) + _bstr(cred))

# The input every pre-signed request sends to F: int 10, little-endian,
# as in src/pox_test.c and src/benchmark.c. The signature binds it, so a
# relay that swaps the input makes the request fail authentication.
INPUT = (10).to_bytes(4, "little")

# RFC 6979 A.2.5 P-256 test key (publicly known - dev only)
PRIV_SCALAR = int(
    "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16
)

# Shared HMAC-SHA256 request key for POX_SYMMETRIC_REQUEST_AUTH:
# SHA-256("PoX development request key"), public - dev only. Must match
# POX_/ATTEST_REQUEST_PLACEHOLDER_KEY in the two session files.
REQUEST_HMAC_KEY = bytes.fromhex(
    "08de5940c54e96b4c32f222cfd8e882fc616f17bc9089a49c0cd65c32a79fb1e")

SESSION_ID = b"PoX-test-sess-01"          # 16 bytes, within [8..32]
NONCE = bytes(range(0xA0, 0xC0))           # 32 bytes, IAT challenge size
# Second request in the same session: nonce incremented by one
# (big-endian +1 over the 32 bytes), fresh signature over new transcript.
NONCE2 = (int.from_bytes(NONCE, "big") + 1).to_bytes(32, "big")
# Third credential set: attestation-partition PoX path (att_get_pox).
# Each partition keeps its own sequence counter, but the
# verifier book is one: never reuse a nonce across paths.
NONCE3 = (int.from_bytes(NONCE, "big") + 2).to_bytes(32, "big")
# Fourth set: attestation path, second request (fresh-nonce scenario).
NONCE4 = (int.from_bytes(NONCE, "big") + 3).to_bytes(32, "big")
# Fifth/sixth sets: the first requests after the reboot in the
# reboot-replay scenario (S6). Their seq exceeds every set the first
# boot uses, so the device must accept them. 5: standalone, 6: att path.
NONCE5 = (int.from_bytes(NONCE, "big") + 4).to_bytes(32, "big")
NONCE6 = (int.from_bytes(NONCE, "big") + 5).to_bytes(32, "big")
# Sets 7..20: buffer-layout scenarios, seven per PoX path: S10-S13,
# S15/S16 (no buffers, without and with an NS stack limit), then S17
# (stack limit outside NS SRAM).
# src/pox_test.c and build.py check this count; change all three together.
LAYOUT_NONCES = [(int.from_bytes(NONCE, "big") + 6 + k).to_bytes(32, "big")
                 for k in range(14)]
LAYOUT_SEQ0 = 7
# Seq of sets 5/6: above sets 1..20, below the benchmark base (100).
POST_REBOOT_SEQ = {5: 21, 6: 22}
# Counter query (S19). Test only: a fixed nonce, so the pre-signed query
# can be compiled in. A real verifier draws a fresh nonce per query.
QUERY_NONCE = (int.from_bytes(NONCE, "big") + 0x100).to_bytes(32, "big")


def c_array(data: bytes, per_line: int = 8) -> str:
    lines = []
    for i in range(0, len(data), per_line):
        chunk = ", ".join(f"0x{b:02X}" for b in data[i : i + per_line])
        lines.append("    " + chunk + ",")
    return "\n".join(lines)


def sign(faddr, bench=0, warmup=3, out=env.CREDS_H, mac=False):
    """Write the test credentials header (and pox_bench_creds.h next to
    it when bench > 0). Returns summary lines for the caller to print."""
    # Imported here so commands that never sign do not need cryptography.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
    )

    args = argparse.Namespace(faddr=faddr,
                              bench=bench, warmup=warmup, out=Path(out))
    import hashlib, hmac
    clen = 32 if mac else 64      # HMAC-SHA256 tag, or ECDSA r||s

    key = ec.derive_private_key(PRIV_SCALAR, ec.SECP256R1())

    def sign_payload(payload: bytes) -> bytes:
        """The request credential (tag or r||s) over this payload."""
        tbs = to_be_signed(payload, mac)
        if mac:
            return hmac.new(REQUEST_HMAC_KEY, tbs, hashlib.sha256).digest()
        der_sig = key.sign(tbs,
                           ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s_ = decode_dss_signature(der_sig)
        return r.to_bytes(32, "big") + s_.to_bytes(32, "big")

    def sign_transcript(nonce: bytes, seq: int) -> tuple[bytes, bytes]:
        """Sign the request for these fields; returns (payload, cred)."""
        payload = request_payload(nonce, args.faddr & 0xFFFFFFFF, INPUT,
                                  SESSION_ID, seq)
        tbs = to_be_signed(payload, mac)
        # Deterministic nonces (RFC 6979): the same faddr and mode
        # always yield byte-identical headers, so re-signing does not
        # churn the tracked credential files. Fine for a dev key; a
        # production verifier may prefer randomized signing.
        if mac:
            return payload, hmac.new(REQUEST_HMAC_KEY, tbs,
                                     hashlib.sha256).digest()
        der_sig = key.sign(tbs,
                           ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s_ = decode_dss_signature(der_sig)
        return payload, r.to_bytes(32, "big") + s_.to_bytes(32, "big")

    # Set N carries seq N for N = 1..4 (matching NONCE..NONCE4); sets 5/6
    # carry POST_REBOOT_SEQ.
    transcript, raw_sig = sign_transcript(NONCE, seq=1)
    transcript2, raw_sig2 = sign_transcript(NONCE2, seq=2)
    transcript3, raw_sig3 = sign_transcript(NONCE3, seq=3)
    transcript4, raw_sig4 = sign_transcript(NONCE4, seq=4)

    # Sanity: public point must match the placeholder in tfm_pox_partition.h
    pub = key.public_key().public_numbers()
    expect_x = int(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
        16,
    )
    assert pub.x == expect_x, "public key mismatch vs tfm_pox_partition.h"

    hdr = f"""/* AUTO-GENERATED by tools/pox sign - do not edit.
 * Verifier-issued test credentials for the PoX session-auth test.
 * Signature binds faddr = 0x{args.faddr:08X}; regenerate whenever
 * sample_function1 moves.
 */
#ifndef POX_TEST_CREDS_H
#define POX_TEST_CREDS_H

#include <stdint.h>

#define POX_TEST_CREDS_FADDR 0x{args.faddr:08X}u
/* Request format the signatures cover (5 = CBOR payload in COSE,
 * persistent seq). Checked by tools/pox build. */
#define POX_TEST_CREDS_TRANSCRIPT_VERSION {TRANSCRIPT_VERSION}u
/* Credential kind: 0 = ECDSA P-256 signature (64 bytes), 1 = HMAC-SHA256
 * tag (32 bytes, POX_SYMMETRIC_REQUEST_AUTH). Checked by tools/pox build. */
#define POX_TEST_CREDS_MAC {int(mac)}u
/* 1: the signatures also bind the input F runs on. Build-tool marker. */
#define POX_TEST_CREDS_INPUT_BOUND 1u
#define POX_TEST_CREDS_CRED_LEN {clen}u

/* The input every signed request carries (-75014). */
static const uint8_t pox_sess_input[{len(INPUT)}] = {{
{c_array(INPUT)}
}};

static const uint8_t pox_sess_id[{len(SESSION_ID)}] = {{
{c_array(SESSION_ID)}
}};

static uint8_t pox_sess_nonce[{len(NONCE)}] = {{
{c_array(NONCE)}
}};

static const uint8_t pox_sess_sig[{clen}] = {{
{c_array(raw_sig)}
}};

/* Second request, same session: nonce + 1, fresh signature. */
static uint8_t pox_sess_nonce2[{len(NONCE2)}] = {{
{c_array(NONCE2)}
}};

static const uint8_t pox_sess_sig2[{clen}] = {{
{c_array(raw_sig2)}
}};

/* Third set: attestation-partition PoX path (att_get_pox), nonce + 2. */
static uint8_t pox_sess_nonce3[{len(NONCE3)}] = {{
{c_array(NONCE3)}
}};

static const uint8_t pox_sess_sig3[{clen}] = {{
{c_array(raw_sig3)}
}};

/* Fourth set: attestation path, second request, nonce + 3. */
static uint8_t pox_sess_nonce4[{len(NONCE4)}] = {{
{c_array(NONCE4)}
}};

static const uint8_t pox_sess_sig4[{clen}] = {{
{c_array(raw_sig4)}
}};
"""

    _, sig5 = sign_transcript(NONCE5, seq=POST_REBOOT_SEQ[5])
    _, sig6 = sign_transcript(NONCE6, seq=POST_REBOOT_SEQ[6])
    hdr += f"""
/* Sets 5/6: the first requests after the reboot in the reboot-replay
 * scenario (S6). Their seq exceeds every set of the first boot, so the
 * device must accept them; a replay of set 1/3 must still be rejected.
 * 5: standalone path, 6: attestation path. */
#define POX_TEST_CREDS_POST_REBOOT 1
static uint8_t pox_sess_nonce5[{len(NONCE5)}] = {{
{c_array(NONCE5)}
}};

static const uint8_t pox_sess_sig_reboot[{clen}] = {{
{c_array(sig5)}
}};

static uint8_t pox_sess_nonce6[{len(NONCE6)}] = {{
{c_array(NONCE6)}
}};

static const uint8_t pox_sess_sig_reboot_att[{clen}] = {{
{c_array(sig6)}
}};
"""

    lay = [sign_transcript(n, seq=LAYOUT_SEQ0 + k)[1]
           for k, n in enumerate(LAYOUT_NONCES)]
    nonce_rows = ",\n".join("{\n" + c_array(n) + "\n}" for n in LAYOUT_NONCES)
    sig_rows = ",\n".join("{\n" + c_array(c) + "\n}" for c in lay)
    hdr += f"""
/* Sets 7..20: valid credentials for the buffer-layout scenarios
 * (S10-S13, S15-S17): 7..13 standalone path, 14..20 attestation path.
 * Each request is authorized; the device must still refuse to run F,
 * except in S16 (the control). */
#define POX_TEST_CREDS_HAS_LAYOUT 1
#define POX_TEST_CREDS_LAYOUT_SETS {len(LAYOUT_NONCES)}u
#define POX_TEST_SEQ_LAYOUT0 {LAYOUT_SEQ0}u
static uint8_t pox_sess_nonce_layout[{len(LAYOUT_NONCES)}][32] = {{
{nonce_rows}
}};

static const uint8_t pox_sess_sig_layout[{len(LAYOUT_NONCES)}][{clen}] = {{
{sig_rows}
}};
"""

    hdr += f"""
/* Verifier seq of each set; the device accepts a request only if its
 * seq strictly exceeds the highest one stored in ITS (persistent). */
#define POX_TEST_CREDS_HAS_SEQ 1
#define POX_TEST_SEQ_1 1u
#define POX_TEST_SEQ_2 2u
#define POX_TEST_SEQ_3 3u
#define POX_TEST_SEQ_4 4u
#define POX_TEST_SEQ_5 {POST_REBOOT_SEQ[5]}u
#define POX_TEST_SEQ_6 {POST_REBOOT_SEQ[6]}u

/* Counter query (S19), same protection as the requests. The nonce is
 * fixed for the test only; a verifier draws a fresh one per query. */
#define POX_TEST_CREDS_HAS_QUERY 1
static const uint8_t pox_sess_query_nonce[{len(QUERY_NONCE)}] = {{
{c_array(QUERY_NONCE)}
}};

static const uint8_t pox_sess_query_sig[{clen}] = {{
{c_array(sign_payload(query_payload(QUERY_NONCE)))}
}};
"""

    hdr += """
#endif /* POX_TEST_CREDS_H */
"""
    args.out.write_text(hdr)

    if args.bench > 0:
        n = args.bench
        w = max(args.warmup, 0)
        n_total = n + w
        base = int.from_bytes(NONCE, "big")
        # Iteration i carries seq BENCH_SEQ_BASE + i. The
        # base clears the functional-test sets (seq 1..22) that run
        # before the benchmark; the two paths live in separate
        # partitions with independent counters, so they can share
        # the same base.
        bench_seq_base = 100

        def cred_block(name, offset):
            nonces, sigs = [], []
            for i in range(n_total):
                nonce = (base + offset + i).to_bytes(32, "big")
                _, sig = sign_transcript(
                    nonce,
                    seq=bench_seq_base + i)
                nonces.append(nonce)
                sigs.append(sig)
            out = f"static const uint8_t {name}_nonce[{n_total}][32] = {{\n"
            for x in nonces:
                out += "  {\n" + c_array(x) + "\n  },\n"
            out += f"}};\n\nstatic const uint8_t {name}_sig[{n_total}][{clen}] = {{\n"
            for x in sigs:
                out += "  {\n" + c_array(x) + "\n  },\n"
            out += "};\n"
            return out

        bench = f"""/* AUTO-GENERATED by tools/pox sign --bench {n} --warmup {w}.
 * Latency-benchmark credentials: one fresh verifier-signed nonce per
 * iteration per path (a replayed sequence number is rejected
 * device-side), including
 * {w} warmup iteration(s) whose samples the benchmark discards. Nonce
 * ranges: att path base+0x1000+i, standalone base+0x2000+i - disjoint
 * from the functional test sets (base+0..3).
 * Signatures bind faddr = 0x{args.faddr:08X}; regenerate whenever
 * sample_function1 moves.
 */
#ifndef POX_BENCH_CREDS_H
#define POX_BENCH_CREDS_H

#include <stdint.h>

#define POX_BENCH_ITERS {n}
#define POX_BENCH_WARMUP {w}
#define POX_BENCH_CREDS_FADDR 0x{args.faddr:08X}u
/* Request format the signatures cover (5 = CBOR payload in COSE,
 * persistent seq). Checked by tools/pox build. */
#define POX_BENCH_CREDS_TRANSCRIPT_VERSION {TRANSCRIPT_VERSION}u
#define POX_BENCH_CREDS_MAC {int(mac)}u
#define POX_BENCH_CREDS_INPUT_BOUND 1u
#define POX_BENCH_CRED_LEN {clen}u

static const uint8_t pox_bench_sess_id[{len(SESSION_ID)}] = {{
{c_array(SESSION_ID)}
}};

"""
        bench += f"""/* Iteration i is signed with seq POX_BENCH_SEQ_BASE + i (per path;
 * the partitions keep independent counters). */
#define POX_BENCH_HAS_SEQ 1
#define POX_BENCH_SEQ_BASE {bench_seq_base}u

"""
        bench += cred_block("pox_bench_att", 0x1000)
        bench += "\n"
        bench += cred_block("pox_bench_sa", 0x2000)
        bench += "\n#endif /* POX_BENCH_CREDS_H */\n"
        bench_out = args.out.parent / "pox_bench_creds.h"
        bench_out.write_text(bench)
        summary = [f"bench sets  : {n} + {w} warmup per path",
                   f"wrote       : {bench_out}"]
    else:
        summary = []
    return summary + [
        f"faddr       : 0x{args.faddr:08X}",
        f"payload     : {transcript.hex()}",
        f"request     : {cose_request(transcript, raw_sig, mac).hex()}",
        f"request2    : {cose_request(transcript2, raw_sig2, mac).hex()}",
        f"wrote       : {args.out}",
    ]


# --- readers ---------------------------------------------------------------

def define(name, path=env.CREDS_H):
    """#define value from a credentials header, 'u' suffix dropped;
    None when absent (or the file does not exist)."""
    try:
        m = re.search(r"#define %s (\S+)" % name, Path(path).read_text())
    except FileNotFoundError:
        return None
    return m.group(1).rstrip("u") if m else None


def define_int(name, path=env.CREDS_H):
    v = define(name, path)
    return int(v, 0) if v is not None else None


def array(name, src):
    m = re.search(r"%s\[\d+\] = \{(.*?)\};" % name, src, re.S)
    if not m:
        return None
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{2})", m.group(1)))


def show(path=env.CREDS_H):
    """Print the request material the NS caller sends (session id,
    nonces, verifier signatures, seq values)."""
    src = Path(path).read_text()
    print("    request format     : v%s" % define("POX_TEST_CREDS_TRANSCRIPT_VERSION", path))
    print("    faddr (signed)     : %s" % define("POX_TEST_CREDS_FADDR", path))
    sid = array("pox_sess_id", src)
    if sid is not None:
        print("    session id         : %s" % sid.hex())
    sets = [
        ("1 (standalone: run + replay)", "pox_sess_nonce",  "pox_sess_sig",           "POX_TEST_SEQ_1"),
        ("2 (standalone: forge + ctrl)", "pox_sess_nonce2", "pox_sess_sig2",          "POX_TEST_SEQ_2"),
        ("3 (att path:   run + replay)", "pox_sess_nonce3", "pox_sess_sig3",          "POX_TEST_SEQ_3"),
        ("4 (att path:   forge + ctrl)", "pox_sess_nonce4", "pox_sess_sig4",          "POX_TEST_SEQ_4"),
        ("5 (standalone: after reboot)", "pox_sess_nonce5", "pox_sess_sig_reboot",     "POX_TEST_SEQ_5"),
        ("6 (att path:   after reboot)", "pox_sess_nonce6", "pox_sess_sig_reboot_att", "POX_TEST_SEQ_6"),
    ]
    for label, nname, sname, seqname in sets:
        nonce, sig = array(nname, src), array(sname, src)
        if nonce is None or sig is None:
            continue
        print("    set %s" % label)
        print("      nonce            : %s" % nonce.hex())
        print("      verifier sig r||s: %s" % sig.hex())
        seq = define(seqname, path)
        if seq:
            print("      seq              : %s" % seq)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pox sign", description=__doc__.splitlines()[0])
    ap.add_argument("--faddr", type=lambda s: int(s, 0), required=True,
                    help="runtime address of the NS function "
                         "(nm address | 1 for Thumb)")
    ap.add_argument("--out", type=Path, default=env.CREDS_H)
    ap.add_argument("--mac", action="store_true",
                    help="HMAC-SHA256 request tags (POX_SYMMETRIC_REQUEST_AUTH) "
                         "instead of ECDSA signatures")
    ap.add_argument("--bench", type=int, default=0, metavar="N",
                    help="also emit src/pox_bench_creds.h with N "
                         "credential sets per PoX path for the latency "
                         "benchmark (fresh nonce per iteration)")
    ap.add_argument("--warmup", type=int, default=3, metavar="W",
                    help="extra credential sets per path consumed as "
                         "warmup iterations (recorded samples exclude "
                         "them; default 3)")
    a = ap.parse_args(argv)
    for line in sign(a.faddr, a.bench, a.warmup, a.out, mac=a.mac):
        print(line)
