#!/usr/bin/env python3
"""Packet features for the neural check (mission-control/neuro_features.py):

  python3 mission-control/tests/test_neuro_features.py
"""
import glob
import io
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
sys.path.insert(0, os.path.join(ROOT, "prepare"))
try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None
if np is not None:
    import neuro_features as NF  # noqa: E402
    import s1packets  # noqa: E402

REAL = os.path.join(ROOT, "annexa/tests/fixtures/s1real/excerpt-vv.dat")


def node():
    for b in sorted(glob.glob(os.path.join(ROOT, "annexa/build/*/annexa-node"))):
        try:
            if subprocess.run([b, "s1echo", "index", REAL], capture_output=True, timeout=30).returncode == 0:
                return b
        except OSError:
            pass
    return None


@unittest.skipUnless(np is not None, "numpy is not installed")
class T(unittest.TestCase):
    def col(self, f, a):
        return a[:, NF.FEATURES.index(f)]

    def test_matches_s1echo_index(self):
        b = node()
        if b is None:
            self.skipTest("annexa-node is not built")
        out = subprocess.run([b, "s1echo", "index", REAL], capture_output=True, text=True, check=True).stdout
        lines = out.strip().split("\n")
        head = lines[0].split("\t")
        rows = [dict(zip(head, l.split("\t"))) for l in lines[1:]]
        with open(REAL, "rb") as f:
            a, info = NF.extract(f.read())
        self.assertEqual(len(rows), 48)
        self.assertEqual(a.shape[0], 48)
        self.assertTrue(info["whole"])
        for ours, theirs in (("swath", "swath"), ("signal_type", "sig"), ("baq_mode", "baq"), ("rank", "rank"),
                             ("pri", "pri"), ("swst", "swst"), ("swl", "swl"), ("nq", "nq"), ("ecc", "ecc")):
            want = [float(r[theirs]) for r in rows]
            self.assertEqual(self.col(ours, a).tolist(), want, ours)
        t = [int(r["time_us"]) for r in rows]
        self.assertEqual(self.col("time_step_us", a).tolist(), [0.0] + [float(y - x) for x, y in zip(t, t[1:])])
        self.assertEqual(self.col("length", a).tolist(), [float(r["total"]) - 7 for r in rows])
        p = [int(r["prict"]) for r in rows]
        self.assertEqual(self.col("pri_count_step", a).tolist(), [0.0] + [float(y - x) for x, y in zip(p, p[1:])])

    def test_generated_stream(self):
        pk, _ = s1packets.stream(700, 1, small=True)
        a, info = NF.extract(b"".join(pk))
        self.assertEqual(a.shape, (700, len(NF.FEATURES)))
        self.assertEqual(a.dtype, np.float64)
        self.assertTrue(info["whole"])
        self.assertEqual(info["packets"], 700)
        self.assertTrue((self.col("seq_step", a)[1:] == 1).all())
        self.assertEqual(self.col("word_index", a).tolist(), [float(p[26]) for p in pk])
        self.assertTrue((self.col("data_take_changed", a) == 0).all())
        e = self.col("user_entropy", a)
        self.assertTrue(((e >= 0) & (e <= 8)).all())
        for f in ("seq_step", "time_step_us", "space_packet_step", "pri_count_step"):
            self.assertEqual(self.col(f, a)[0], 0.0)

    def attacks(self):
        pk, _ = s1packets.stream(700, 1, small=True)
        return pk, s1packets.attacks(pk, 1, True)

    def raw(self, v):
        return v if isinstance(v, bytes) else b"".join(v)

    def test_payload_changed_moves_only_entropy(self):
        pk, at = self.attacks()
        good, _ = NF.extract(self.raw(at["good"][0]))
        bad, _ = NF.extract(self.raw(at["payload_changed"][0]))
        self.assertEqual(good.shape, bad.shape)
        i = NF.FEATURES.index("user_entropy")
        keep = [j for j in range(len(NF.FEATURES)) if j != i]
        self.assertTrue((good[:, keep] == bad[:, keep]).all())
        self.assertEqual(int((good[:, i] != bad[:, i]).sum()), 1)

    def test_spliced_sets_data_take_changed(self):
        _, at = self.attacks()
        a, info = NF.extract(self.raw(at["spliced"][0]))
        self.assertEqual(int(self.col("data_take_changed", a).sum()), 10)
        self.assertEqual(info["data_take"], int.from_bytes(at["spliced"][0][0][16:20], "big"))

    def test_stops_at_junk(self):
        pk, at = self.attacks()
        a, info = NF.extract(self.raw(at["junk_gap"][0]))
        self.assertFalse(info["whole"])
        self.assertEqual(a.shape[0], info["packets"])
        self.assertLess(a.shape[0], len(pk))
        data = self.raw(at["junk_gap"][0])
        n, pos = 0, 0
        while data[pos + 12:pos + 16] == b"\x35\x2e\xf8\x53":
            pos += int.from_bytes(data[pos + 4:pos + 6], "big") + 7
            n += 1
        self.assertEqual(a.shape[0], n)
        a, info = NF.extract(self.raw(at["truncated_file"][0]))
        self.assertFalse(info["whole"])
        self.assertEqual(a.shape[0], len(pk) - 1)

    def test_time_going_backwards_keeps_its_sign(self):
        pk, _ = s1packets.stream(20, 1, small=True)
        pk = [bytearray(x) for x in pk]
        c = int.from_bytes(pk[5][6:10], "big")
        pk[5][6:10] = (c - 100).to_bytes(4, "big")
        a, _ = NF.extract(b"".join(bytes(x) for x in pk))
        t = self.col("time_step_us", a)
        us = [int.from_bytes(x[6:10], "big") * 1000000 + int.from_bytes(x[10:12], "big") * 1000000 // 65536
              for x in pk]
        self.assertLess(t[5], 0)
        self.assertEqual(t[5], float(us[5] - us[4]))
        self.assertEqual(t[6], float(us[6] - us[5]))
        self.assertLess(abs(t).max(), 1e9)

    def test_empty(self):
        a, info = NF.extract(b"")
        self.assertEqual(a.shape, (0, len(NF.FEATURES)))
        self.assertEqual(info, {"packets": 0, "whole": True, "data_take": None})


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    print("test_neuro_features: all passed (%d tests)" % result.testsRun)
