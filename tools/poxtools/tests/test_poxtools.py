"""Unit tests for poxtools: the logic that can be checked without a
board, QEMU or a west build. Run with `tools/pox unit` (also the first
step of `tools/pox test`)."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from poxtools import build, creds, env, hw, peak_ram, resync, tokens
from poxtools.env import PoxError

SCENARIOS = ["iat", "func_direct", "att_pox", "pox_standalone"]


def bench_log(iters=3, scenarios=SCENARIOS, done=True):
    lines = ["*** Booting Zephyr OS ***"]
    for s in scenarios:
        lines += [f"CSV,{s},{i},{1000 + i}" for i in range(iters)]
        lines.append(f"BENCH {s}: n={iters} min=1000 avg=1001 max=1002 std=1 cycles")
    if done:
        lines.append("=== PoX benchmark done ===")
    return "\n".join(lines) + "\n"


class IntegrityCheck(unittest.TestCase):
    def test_complete_capture_is_ok(self):
        self.assertEqual(hw.check_integrity(bench_log(), "benchmark done", iters=3), [])

    def test_missing_done_marker(self):
        p = hw.check_integrity(bench_log(done=False), "benchmark done")
        self.assertTrue(any("did not reach" in x for x in p))

    def test_dropped_scenario_is_caught_even_with_even_counts(self):
        p = hw.check_integrity(bench_log(scenarios=SCENARIOS[:3]), "benchmark done")
        self.assertTrue(any("missing" in x and "pox_standalone" in x for x in p))

    def test_uneven_counts(self):
        log = bench_log() + "CSV,iat,3,1003\n"
        p = hw.check_integrity(log, "benchmark done")
        self.assertTrue(any("uneven" in x for x in p))

    def test_wrong_iteration_count(self):
        p = hw.check_integrity(bench_log(iters=3), "benchmark done", iters=300)
        self.assertTrue(any("expected 300" in x for x in p))

    def test_malformed_csv_line(self):
        log = bench_log().replace("CSV,iat,1,1001", "CSV,iat,1,10")
        log = log.replace("CSV,iat,2,1002", "CSV,iat,2,1002xx")
        p = hw.check_integrity(log, "benchmark done")
        self.assertTrue(any("malformed" in x for x in p))

    def test_truncated_bench_line(self):
        p = hw.check_integrity(bench_log() + "BENCH at_size=\n", "benchmark done")
        self.assertTrue(any("truncated" in x for x in p))

    def test_empty_capture_is_never_ok(self):
        self.assertNotEqual(hw.check_integrity("", "benchmark done"), [])

    def test_demo_build_needs_no_csv(self):
        log = "=== [2] PoX security test: 16/16 scenarios passed ===\n"
        self.assertEqual(hw.check_integrity(log, "scenarios passed", expect=""), [])


class BuildOptions(unittest.TestCase):
    def test_defaults(self):
        c = build.parse([])
        self.assertEqual(c.board, env.BOARD_QEMU)
        self.assertEqual((c.tver, c.iters, c.bench), (6, 50, False))

    def test_hw_and_board(self):
        self.assertEqual(build.parse(["--hw"]).board, env.BOARD_HW)
        self.assertEqual(build.parse(["--board", "x/y"]).board, "x/y")

    def test_no_auth_turns_request_auth_off(self):
        self.assertIn("-DPOX_REQUEST_AUTH=OFF", build.parse(["--no-auth"]).cmake_args())

    def test_ram_implies_bench(self):
        self.assertTrue(build.parse(["--ram"]).bench)

    def test_symmetric_is_one_switch(self):
        # Asymmetric/symmetric x no-auth/auth: four builds, one flag.
        self.assertIn("-DPOX_SYMMETRIC=ON", build.parse(["--symmetric"]).cmake_args())
        self.assertTrue(build.parse(["--symmetric"]).mac_creds)
        self.assertFalse(build.parse(["--symmetric", "--no-auth"]).mac_creds)
        self.assertFalse(build.parse([]).mac_creds)
        for gone in (["--symmetric-iat"], ["--symmetric-pox"], ["--symmetric-auth"]):
            with self.subTest(gone=gone), self.assertRaises(PoxError):
                build.parse(gone)

    def test_rejected_combinations(self):
        for bad in (["--seq"], ["--v1"], ["--irqprobe", "--bench"],
                    ["--irqprobe", "--ram"], ["--bogus"], ["--beebs", "nope"]):
            with self.subTest(bad=bad), self.assertRaises(PoxError):
                build.parse(bad)

    def test_every_cmake_flag_is_explicit(self):
        # CMake caches options: an omitted flag would keep the previous
        # build's value, so every mode flag must always be passed.
        args = build.parse([]).cmake_args()
        for flag in ("POX_RUN_BENCHMARK=OFF", "POX_REQUEST_AUTH=ON",
                     "POX_CASE_STUDY=OFF", "POX_STACK_WATERMARKS=OFF", "POX_IRQ_PROBE=OFF",
                     "POX_MASK_NS_IRQ=ON", "POX_SYMMETRIC=OFF", "POX_BEEBS=",
                     "EXTRA_CONF_FILE="):
            self.assertIn(f"-D{flag}", args)
        self.assertIn("-DPOX_MASK_NS_IRQ=OFF", build.parse(["--maskns-off"]).cmake_args())


class Credentials(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.h = self.tmp / "pox_test_creds.h"
        self.b = self.tmp / "pox_bench_creds.h"

    def sign(self, **kw):
        creds.sign(0x00100699, out=self.h, **kw)

    def test_header_fields_read_back(self):
        self.sign(bench=7)
        self.assertEqual(creds.define_int("POX_TEST_CREDS_FADDR", self.h), 0x00100699)
        self.assertEqual(creds.define_int("POX_TEST_CREDS_TRANSCRIPT_VERSION", self.h), 6)
        self.assertIsNone(creds.define("POX_TEST_CREDS_EPOCH", self.h))
        self.assertEqual(creds.define_int("POX_TEST_SEQ_6", self.h), 22)
        self.assertEqual(creds.define_int("POX_BENCH_ITERS", self.b), 7)
        self.assertIsNone(creds.define("POX_NOT_THERE", self.h))
        self.assertIsNone(creds.define("X", self.tmp / "missing.h"))

    def test_signing_is_deterministic(self):
        self.sign(bench=3)
        first = self.h.read_bytes(), self.b.read_bytes()
        self.sign(bench=3)
        self.assertEqual(first, (self.h.read_bytes(), self.b.read_bytes()))

    def _payload(self, src, nonce_name="pox_sess_nonce", seq=1):
        # The request payload, encoded independently with cbor2 (keys in
        # the order the device's builder writes them).
        import cbor2
        return cbor2.dumps({
            10: creds.array(nonce_name, src),
            -75012: 0x00100699,
            -75014: (10).to_bytes(4, "little"),
            -65537: creds.array("pox_sess_id", src),
            -65541: seq,
        })

    def test_payload_encoding_matches_cbor2(self):
        # creds.py's hand encoder and the C builder share one byte
        # layout; cbor2 (canonical integer heads) must agree with it.
        self.sign()
        src = self.h.read_text()
        mine = creds.request_payload(creds.array("pox_sess_nonce", src),
                                     0x00100699, (10).to_bytes(4, "little"),
                                     creds.array("pox_sess_id", src), 1)
        self.assertEqual(mine, self._payload(src))

    def test_hmac_tag_matches_device_key_and_mac_structure(self):
        # --symmetric: COSE_Mac0, HMAC-SHA256 tag under the shared request
        # key over MAC_structure ["MAC0", {1: 5}, h'', payload].
        import cbor2, hashlib, hmac
        self.sign(bench=2, mac=True)
        src = self.h.read_text()
        self.assertEqual(creds.define_int("POX_TEST_CREDS_MAC", self.h), 1)
        self.assertEqual(creds.define_int("POX_TEST_CREDS_CRED_LEN", self.h), 32)
        self.assertEqual(creds.define_int("POX_BENCH_CRED_LEN", self.b), 32)
        tag = creds.array("pox_sess_sig", src)
        tbs = cbor2.dumps(["MAC0", cbor2.dumps({1: 5}), b"", self._payload(src)])
        self.assertEqual(len(tag), 32)
        self.assertEqual(tag, hmac.new(creds.REQUEST_HMAC_KEY, tbs,
                                       hashlib.sha256).digest())
        # The dev key must equal the placeholder compiled into the device.
        self.assertEqual(creds.REQUEST_HMAC_KEY,
                         hashlib.sha256(b"PoX development request key").digest())

    def test_signature_verifies_over_the_sig_structure(self):
        # COSE_Sign1 ES256: the raw r||s signature must verify over
        # Sig_structure ["Signature1", {1: -7}, h'', payload], also for
        # the post-reboot set, whose seq exceeds every first-boot set.
        import cbor2
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        self.sign()
        src = self.h.read_text()
        pub = ec.derive_private_key(creds.PRIV_SCALAR, ec.SECP256R1()).public_key()
        for sig_name, nonce_name, seq in (
                ("pox_sess_sig", "pox_sess_nonce", 1),
                ("pox_sess_sig_reboot", "pox_sess_nonce5", 21)):
            sig = creds.array(sig_name, src)
            tbs = cbor2.dumps(["Signature1", cbor2.dumps({1: -7}), b"",
                               self._payload(src, nonce_name, seq)])
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                       int.from_bytes(sig[32:], "big"))
            pub.verify(der, tbs, ec.ECDSA(hashes.SHA256()))   # raises if wrong

    def test_creds_match_tracks_faddr_mode_and_iters(self):
        self.sign(bench=5)
        with mock.patch.object(env, "CREDS_H", self.h), \
                mock.patch.object(env, "BENCH_CREDS_H", self.b):
            cfg = build.parse(["--bench", "--iters", "5"])
            self.assertTrue(build.creds_match(cfg, 0x00100699))
            self.assertFalse(build.creds_match(cfg, 0x00100701))          # faddr moved
            self.assertFalse(build.creds_match(
                build.parse(["--bench", "--iters", "6"]), 0x00100699))    # sample count


class UnlockWindow(unittest.TestCase):
    """The LPC55 debug-unlock overwrite is a fixed SRAM range, so it must
    be masked by address wherever the stack lands."""
    WM = (0xDEADBEEF).to_bytes(4, "little")
    JUNK = (0x12345678).to_bytes(4, "little")
    LO, HI = peak_ram.LPC55_UNLOCK_WINDOW

    def dump(self, addr, size, used, clobber=True):
        """Stack of `size` bytes at `addr`, top `used` bytes written,
        window bytes overwritten when `clobber`."""
        raw = bytearray(self.WM * (size // 4))
        for off in range(size - used, size, 4):
            raw[off:off + 4] = self.JUNK
        if clobber:
            for a in range(max(self.LO, addr), min(self.HI, addr + size), 4):
                raw[a - addr:a - addr + 4] = self.JUNK
        return bytes(raw)

    def used(self, addr, raw):
        return peak_ram.used_bytes_masked(raw, peak_ram.unlock_window(addr, len(raw)))

    def test_window_mid_stack(self):
        # 2026-12-16 layout: watermark below the window, real use above it.
        raw = self.dump(0x30005388, 6144, 2260)
        self.assertEqual(peak_ram.used_bytes(raw), 6144 - 352)   # naive read
        self.assertEqual(self.used(0x30005388, raw), (2260, False))

    def test_window_at_stack_bottom(self):
        # 2026-10-28 layout: window starts below the stack.
        raw = self.dump(0x30005908, 6144, 2260)
        self.assertEqual(self.used(0x30005908, raw), (2260, False))

    def test_stack_outside_window_untouched(self):
        raw = self.dump(0x30000c20, 4096, 3420)
        self.assertIsNone(peak_ram.unlock_window(0x30000c20, 4096))
        self.assertEqual(self.used(0x30000c20, raw), (3420, False))

    def test_use_reaching_window_is_flagged(self):
        addr, size = 0x30005708, 6144
        raw = self.dump(addr, size, addr + size - self.HI)
        used, reaches = self.used(addr, raw)
        self.assertTrue(reaches)
        self.assertEqual(used, addr + size - self.HI)

    def test_use_through_window_counts_fully(self):
        raw = self.dump(0x30005388, 6144, 6000)
        self.assertEqual(self.used(0x30005388, raw), (6000, False))


class TokenExtraction(unittest.TestCase):
    def test_extracts_both_tokens(self):
        tmp = Path(tempfile.mkdtemp())
        a, b = bytes(range(20)), bytes(range(100, 105))
        dump = lambda t: " ".join(f"{x:02X}" for x in t)
        (tmp / "c.log").write_text(
            f"token ({len(a)} bytes):\n00000000 {dump(a[:16])}\n00000010 {dump(a[16:])}\n"
            f"token ({len(b)} bytes):\n00000000 {dump(b)}\n")
        (tmp / "out").mkdir()
        (tmp / "out" / "token_stale.cbor").write_bytes(b"old")
        with contextlib.redirect_stdout(io.StringIO()):
            paths = tokens.extract(tmp / "c.log", tmp / "out")
        self.assertEqual([p.read_bytes() for p in paths], [a, b])
        self.assertFalse((tmp / "out" / "token_stale.cbor").exists())

    def test_missing_token_is_an_error(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "c.log").write_text("token (2 bytes):\n00000000 AA BB\n")
        with self.assertRaises(PoxError):
            tokens.extract(tmp / "c.log", tmp / "out")


def _reply(seq=21, nonce=creds.QUERY_NONCE, mac=False, marker=2,
           flip=False):
    """A device counter reply built the way the secure side builds it."""
    import cbor2, hashlib, hmac as hm
    body = {creds.LABEL_NONCE: nonce, creds.LABEL_SEQ: seq}
    if marker is not None:
        body[creds.LABEL_SEQ_SYNC] = marker
    payload = cbor2.dumps(body)
    prot = bytes([0xA1, 0x01, 0x05 if mac else 0x26])
    tbs = cbor2.dumps(["MAC0" if mac else "Signature1", prot, b"", payload])
    if mac:
        tag = hm.new((resync.KEYS / "symmetric_key.bin").read_bytes(), tbs,
                     hashlib.sha256).digest()
    else:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        k = load_pem_private_key((resync.KEYS / "private_key.pem").read_bytes(), None)
        r, s_ = decode_dss_signature(k.sign(tbs, ec.ECDSA(hashes.SHA256())))
        tag = r.to_bytes(32, "big") + s_.to_bytes(32, "big")
    if flip:
        tag = bytes([tag[0] ^ 1]) + tag[1:]
    return cbor2.dumps(cbor2.CBORTag(17 if mac else 18, [prot, {}, payload, tag]))


class CounterResync(unittest.TestCase):
    def test_good_reply_both_schemes(self):
        for mac in (False, True):
            self.assertEqual(resync.resync(_reply(mac=mac), creds.QUERY_NONCE, mac), 22)

    def test_rejects(self):
        n = creds.QUERY_NONCE
        bad = {
            "signature": _reply(flip=True),
            "nonce": _reply(nonce=bytes(32)),
            "marker missing": _reply(marker=None),
            "marker is query": _reply(marker=1),
            "ceiling": _reply(seq=resync.INT64_MAX - 1),
        }
        for what, reply in bad.items():
            with self.subTest(what), self.assertRaises(resync.ResyncError):
                resync.resync(reply, n, False)

    def test_scheme_must_match_build(self):
        with self.assertRaises(resync.ResyncError):
            resync.resync(_reply(mac=True), creds.QUERY_NONCE, False)

    def test_query_payload(self):
        # {10: nonce(32), -65542: 1}
        p = creds.query_payload(creds.QUERY_NONCE)
        self.assertEqual(p[:3], bytes([0xA2, 0x0A, 0x58]))
        self.assertTrue(p.endswith(bytes([0x3A, 0x00, 0x01, 0x00, 0x05, 0x01])))

    def test_replies_parsed_from_log(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "log"
            f.write_text("x\n  counter reply (A): a1b2\n  counter reply (B2): 00\n")
            self.assertEqual(resync.replies(f), [("A", b"\xa1\xb2"), ("B2", b"\x00")])


if __name__ == "__main__":
    unittest.main()
