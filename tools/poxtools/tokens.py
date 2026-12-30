"""tokens.py - recover PoX tokens from a device console log."""

import re
from pathlib import Path

from .env import PoxError

TOKEN_NAMES = ["token_standalone", "token_att"]   # order printed by pox_test.c


def extract(log, outdir):
    """Parse the device's token hex dumps back into CBOR files:
    <outdir>/token_standalone.cbor and <outdir>/token_att.cbor."""
    lines = Path(log).read_bytes().decode("utf-8", "replace").splitlines()
    toks, i = [], 0
    while i < len(lines) and len(toks) < len(TOKEN_NAMES):
        m = re.search(r"token \((\d+) bytes\):", lines[i])
        if not m:
            i += 1
            continue
        n, data, j = int(m.group(1)), bytearray(), i + 1
        while len(data) < n and j < len(lines):
            data += bytes(int(x, 16) for x in re.findall(r"\b([0-9A-F]{2})\b", lines[j]))
            j += 1
        toks.append(bytes(data[:n]))
        i = j
    if len(toks) < len(TOKEN_NAMES):
        raise PoxError(f"expected {len(TOKEN_NAMES)} token dumps in {log}, found {len(toks)}")
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("token_*.cbor"):
        old.unlink()   # a stale token must never be verified as this run's
    paths = []
    for t, name in zip(toks, TOKEN_NAMES):
        p = out / f"{name}.cbor"
        p.write_bytes(t)
        print(f"    extracted {p.name} ({len(t)} bytes)")
        paths.append(p)
    return paths


def outputs(log):
    """The outputs the NSPE received, one per token and in token order,
    from the device's 'received output (N bytes): ..' lines."""
    text = Path(log).read_bytes().decode("utf-8", "replace")
    outs = []
    for m in re.finditer(r"received output \((\d+) bytes\):((?: [0-9A-F]{2})*)", text):
        data = bytes(int(x, 16) for x in m.group(2).split())
        if len(data) != int(m.group(1)):
            raise PoxError(f"received output line truncated in {log}")
        outs.append(data)
        if len(outs) == len(TOKEN_NAMES):
            break
    if len(outs) < len(TOKEN_NAMES):
        raise PoxError(f"expected {len(TOKEN_NAMES)} received outputs in {log}, found {len(outs)}")
    return outs


def _read_hex(hexfile):
    """Intel HEX -> {address: byte}."""
    mem, base = {}, 0
    for line in Path(hexfile).read_text().splitlines():
        line = line.strip()
        if not line.startswith(":"):
            continue
        b = bytes.fromhex(line[1:])
        n, addr, kind, data = b[0], (b[1] << 8) | b[2], b[3], b[4:4 + b[0]]
        if kind == 0:
            for i, x in enumerate(data):
                mem[base + addr + i] = x
        elif kind == 2:
            base = int.from_bytes(data, "big") << 4
        elif kind == 4:
            base = int.from_bytes(data, "big") << 16
    return mem


def boot_measurements(hexfile):
    """Reference boot measurements: the SHA-256 that MCUboot validates
    and records for each image in the flashed hex (its IMAGE_TLV_SHA256).
    TF-M's BL2 reports exactly this hash as MEASUREMENT_VALUE in
    SW_COMPONENTS, so the verifier can check the token against the image
    it built and flashed, not against what the token claims."""
    mem = _read_hex(hexfile)

    def rd(a, n):
        return bytes(mem.get(a + i, 0xFF) for i in range(n))

    magic = (0x96F3B83D).to_bytes(4, "little")
    digests = []
    for a in sorted(k for k in mem if k % 4 == 0 and mem[k] == magic[0]):
        if rd(a, 4) != magic:
            continue
        hdr_size = int.from_bytes(rd(a + 8, 2), "little")
        img_size = int.from_bytes(rd(a + 12, 4), "little")
        t = a + hdr_size + img_size
        found = None
        for _ in range(2):   # protected TLV area (0x6908), then 0x6907
            info_magic = int.from_bytes(rd(t, 2), "little")
            tot = int.from_bytes(rd(t + 2, 2), "little")
            if info_magic not in (0x6907, 0x6908):
                break
            p = t + 4
            while p < t + tot:
                typ = int.from_bytes(rd(p, 2), "little")
                ln = int.from_bytes(rd(p + 2, 2), "little")
                if typ == 0x10 and ln == 32:
                    found = rd(p + 4, 32)
                p += 4 + ln
            t += tot
        if found is not None and found not in digests:
            digests.append(found)
    if not digests:
        raise PoxError(f"no MCUboot image with a SHA-256 TLV in {hexfile}")
    return digests
