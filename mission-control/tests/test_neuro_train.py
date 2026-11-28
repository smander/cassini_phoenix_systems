#!/usr/bin/env python3
"""Reassembly and training of the neural check (tools/neuro_data.py, tools/train_neuro.py; needs
PyTorch, skipped without it):

  python3 mission-control/tests/test_neuro_train.py
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
for d in ("mission-control", "prepare", "tools", os.path.join("tests", "tools")):
    sys.path.insert(0, os.path.join(ROOT, d))
try:
    import numpy as np
    import torch
except ImportError:  # pragma: no cover
    np = torch = None
if torch is not None:
    import neuro_data  # noqa: E402
    import neuro_features as NF  # noqa: E402
    import train_neuro as TN  # noqa: E402
    import dataset  # noqa: E402
    import mini_safe  # noqa: E402
    import prepare  # noqa: E402
    import s1packets  # noqa: E402

PIECE = 400000


@unittest.skipUnless(torch is not None, "PyTorch is not installed")
class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        safe = os.path.join(cls.tmp.name, "MINI.SAFE")
        mini_safe.make(safe, 5)
        cls.safe = safe
        cls.train = cls.make("a", "1-2", "train")
        cls.validate = cls.make("b", "3", "validate")

    @classmethod
    def make(cls, parent, pieces, role):
        out = os.path.join(cls.tmp.name, parent, role)
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(["product", "--safe", cls.safe, "--piece", str(PIECE), "--pieces", pieces,
                          "--role", role, "--out", out])
        return out

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_transfers_reassembles_the_pieces(self):
        ts = list(neuro_data.transfers(self.train))
        ds = dataset.read(self.train)
        self.assertEqual(len(ts), 2)
        with open(os.path.join(self.safe, "mini-vv.dat"), "rb") as f:
            whole = f.read()
        for t, a in zip(ts, ds["answers"]):
            self.assertIsNone(t["why"])
            self.assertTrue(t["measurement"])
            self.assertEqual(t["data"], whole[a["offset"]:a["offset"] + a["octets"]])

    def test_windows_shape(self):
        X = np.arange(30, dtype=float).reshape(10, 3)
        i, t = TN.windows(X, 4)
        self.assertEqual(i.shape, (6, 4, 3))
        self.assertEqual(t.shape, (6, 3))
        np.testing.assert_array_equal(t[0], X[4])
        np.testing.assert_array_equal(i[1], X[1:5])

    def test_normaliser_constant_feature(self):
        X = np.stack([np.ones(10), np.arange(10.0)], 1)
        mean, std = TN.normaliser([X])
        self.assertEqual(std[0], 1.0)
        self.assertTrue(np.all(((X - mean) / std)[:, 0] == 0))

    def test_too_short_to_score(self):
        m = TN.NextPacket(3, 4)
        self.assertEqual(TN.transfer_score(m, np.zeros((4, 3), dtype=np.float32), 8), (None, []))

    def test_attention_sums_to_one(self):
        m = TN.NextPacket(5, 6, 2)
        pred, attn = m(torch.randn(7, 9, 5))
        self.assertEqual(tuple(pred.shape), (7, 5))
        self.assertTrue(torch.allclose(attn.sum(-1), torch.ones(7), atol=1e-6))

    def test_train_writes_the_model(self):
        out = os.path.join(self.tmp.name, "model")
        with contextlib.redirect_stdout(io.StringIO()):
            TN.main(["--train", self.train, "--validate", self.validate, "--out", out, "--window", "8",
                     "--hidden", "8", "--epochs", "2", "--margin", "1.2"])
        with open(os.path.join(out, "neuro.json"), encoding="utf-8") as f:
            j = json.load(f)
        sc = j["validation"]["transfer_scores"]
        self.assertEqual(len(sc), 1)
        self.assertAlmostEqual(j["threshold"], max(sc.values()) * 1.2, places=9)
        self.assertEqual(j["features"], list(NF.FEATURES))
        self.assertEqual(j["data_take"], NF.extract(next(neuro_data.transfers(self.train))["data"])[1]["data_take"])
        m, meta = TN.load_model(out)
        self.assertEqual(meta, j)
        t = next(neuro_data.transfers(self.validate))
        X = (NF.extract(t["data"])[0] - np.array(j["mean"])) / np.array(j["std"])
        s, _ = TN.transfer_score(m, X.astype(np.float32), j["window"])
        self.assertAlmostEqual(s, sc[t["key"]], places=5)

    def test_refuses_wrong_roles(self):
        out = os.path.join(self.tmp.name, "bad")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            TN.main(["--train", self.validate, "--validate", self.validate, "--out", out])
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            TN.main(["--train", self.train, "--validate", self.train, "--out", out])

    def test_library_raises_value_error_and_the_cli_says_it_in_one_line(self):
        with self.assertRaises(ValueError):
            TN.load_role([self.validate], "train")
        out = os.path.join(self.tmp.name, "toolong")
        err = io.StringIO()
        with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(err):
            TN.main(["--train", self.train, "--validate", self.validate, "--out", out, "--window", "100000"])
        self.assertIn("window", str(e.exception))
        self.assertNotIn("Traceback", err.getvalue())
        self.assertFalse(os.path.exists(out))

    def test_header_change_scores_higher(self):     # a smoke test, not the claim
        # index_jump (one ancillary word index moved by 3) stays below the noise of the generated stream
        # at this size (equal highest scores), so the duplicated packet is used: its header repeats
        def X(pk):
            return NF.extract(b"".join(pk))[0]
        tr = [X(s1packets.stream(300, seed)[0]) for seed in (1, 2, 3)]
        va = [X(s1packets.stream(300, 4)[0])]
        model, info = TN.train(tr, va, 8, 16, 1, 15, 15, 1e-2, 64, 1)
        good = X(s1packets.stream(300, 5)[0])
        pk = s1packets.stream(300, 5)[0]
        bad = X(s1packets.attacks(pk, 5)["duplicate"][0])
        mean, std = info["mean"], info["std"]
        sg = TN.transfer_score(model, ((good - mean) / std).astype(np.float32), 8)[0]
        sb = TN.transfer_score(model, ((bad - mean) / std).astype(np.float32), 8)[0]
        self.assertGreater(sb, sg)


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    skipped = len(result.skipped)
    why = "; ".join(sorted({r for _, r in result.skipped}))
    print("test_neuro_train: all passed (%d tests%s)" % (
        result.testsRun - skipped, ", %d skipped: %s" % (skipped, why) if skipped else ""))
