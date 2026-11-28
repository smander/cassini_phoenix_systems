#!/usr/bin/env python3
"""The numpy scorer of the neural check (mission-control/neuro.py):

  python3 mission-control/tests/test_neuro.py
"""
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
for d in ("mission-control", "prepare", "tools", os.path.join("tests", "tools")):
    sys.path.insert(0, os.path.join(ROOT, d))
try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None
try:
    import torch
except ImportError:  # pragma: no cover
    torch = None
if np is not None:
    import neuro  # noqa: E402
    import neuro_features as NF  # noqa: E402
    import s1packets  # noqa: E402
    import tiny_model  # noqa: E402

VALIDATE = os.path.join(ROOT, "datasets", "product-validate")
EVALUATION = os.path.join(ROOT, "results", "neuro", "evaluation.json")


@unittest.skipUnless(np is not None, "numpy is not installed")
class Scorer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stream(self, n=200):
        pk, _ = s1packets.stream(n, 1, small=True)
        return b"".join(pk), pk

    def test_scores_a_generated_stream(self):
        data, pk = self.stream()
        take = int.from_bytes(pk[0][16:20], "big")
        m = neuro.load(tiny_model.write(os.path.join(self.tmp, "m"), data_take=take, threshold=1e30))
        r = m.score(data)
        self.assertTrue(r["scored"])
        self.assertIsNone(r["reason"])
        self.assertEqual(r["packets"], 200)
        self.assertFalse(r["anomalous"])
        self.assertEqual(len(r["top_packets"]), 5)
        self.assertEqual(r["score"], r["top_packets"][0][1])
        self.assertTrue(all(8 <= i < 200 for i, _ in r["top_packets"]))

    def test_threshold_decides_anomalous(self):
        data, _ = self.stream()
        r = neuro.load(tiny_model.write(os.path.join(self.tmp, "m"), threshold=0.0)).score(data)
        self.assertTrue(r["anomalous"])
        self.assertEqual(r["threshold"], 0.0)

    def test_short_and_unparsable(self):
        m = neuro.load(tiny_model.write(os.path.join(self.tmp, "m"), window=8))
        self.assertEqual(m.score(b"not packets at all")["reason"], "does not parse")
        data, _ = self.stream(8)
        r = m.score(data)
        self.assertEqual((r["reason"], r["scored"], r["packets"]), ("too short to score", False, 8))

    def test_other_data_take(self):
        data, pk = self.stream()
        take = int.from_bytes(pk[0][16:20], "big")
        r = neuro.load(tiny_model.write(os.path.join(self.tmp, "m"), data_take=take + 1)).score(data)
        self.assertEqual((r["scored"], r["reason"]), (False, "another data take"))

    def test_missing_model_says_why(self):
        with self.assertRaises(ValueError) as c:
            neuro.load(os.path.join(self.tmp, "none"))
        self.assertIn("neuro.json", str(c.exception))
        d = tiny_model.write(os.path.join(self.tmp, "m"))
        os.remove(os.path.join(d, "neuro.npz"))
        with self.assertRaises(ValueError):
            neuro.load(d)
        for broken in (b"", b"PK\x03\x04 half a zip"):                  # an empty or a cut-off copy
            with open(os.path.join(d, "neuro.npz"), "wb") as f:
                f.write(broken)
            with self.assertRaises(ValueError):
                neuro.load(d)

    def test_score_file(self):
        data, _ = self.stream()
        p = os.path.join(self.tmp, "f.dat")
        with open(p, "wb") as f:
            f.write(data)
        m = neuro.load(tiny_model.write(os.path.join(self.tmp, "m")))
        self.assertEqual(neuro.score_file(p, m), m.score(data))

    def test_committed_model_loads(self):
        m = neuro.load()
        self.assertEqual(m.features, list(NF.FEATURES))
        self.assertGreater(m.threshold, 0)


@unittest.skipUnless(np is not None and torch is not None, "PyTorch is not installed")
class Parity(unittest.TestCase):
    def test_parity_with_pytorch(self):
        import train_neuro as TN
        torch.manual_seed(3)
        for layers in (1, 2):
            model = TN.NextPacket(len(NF.FEATURES), 16, layers).double().eval()
            w = {k: v.detach().numpy() for k, v in model.state_dict().items()}
            meta = {"features": list(NF.FEATURES), "mean": [0.0] * len(NF.FEATURES), "std": [1.0] * len(NF.FEATURES),
                    "window": 12, "hidden": 16, "layers": layers, "threshold": 1.0, "data_take": None}
            m = neuro.Model(meta, w)
            X = np.random.default_rng(layers).normal(0, 1, (300, len(NF.FEATURES)))
            want = TN.packet_errors(model, X, 12)
            got = m.packet_errors(X)
            self.assertEqual(got.shape, want.shape)
            np.testing.assert_allclose(got, want, rtol=1e-5, atol=1e-9)


@unittest.skipUnless(np is not None and os.path.isdir(VALIDATE) and os.path.isfile(EVALUATION),
                     "datasets/product-validate is not built")
class RealModel(unittest.TestCase):
    def test_real_model_matches_phase1(self):
        import neuro_data
        with open(EVALUATION, encoding="utf-8") as f:
            ev = json.load(f)
        want = {r["key"]: r["score"] for r in ev["datasets"]["datasets/product-validate"]["rows"] if r["scored"]}
        m = neuro.load()
        seen = 0
        for t in neuro_data.transfers(VALIDATE):
            if t["key"] not in want:
                continue
            t0 = time.monotonic()
            r = m.score(t["data"])
            dt = time.monotonic() - t0
            self.assertLess(dt, 10.0)
            self.assertAlmostEqual(r["score"] / want[t["key"]], 1.0, delta=1e-4, msg=t["key"])
            sys.stderr.write("test_neuro: %s %.4g in %.2f s\n" % (t["key"][-7:], r["score"], dt))
            seen += 1
        self.assertEqual(seen, len(want))


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    skipped = len(result.skipped)
    why = "; ".join(sorted({r for _, r in result.skipped}))
    print("test_neuro: all passed (%d tests%s)" % (
        result.testsRun - skipped, ", %d skipped: %s" % (skipped, why) if skipped else ""))
