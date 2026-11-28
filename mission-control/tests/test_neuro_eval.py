#!/usr/bin/env python3
"""Offline evaluation of the neural check (tools/eval_neuro.py; needs PyTorch, skipped without it):

  python3 mission-control/tests/test_neuro_eval.py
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
    import torch
except ImportError:  # pragma: no cover
    torch = None
if torch is not None:
    import eval_neuro as EV  # noqa: E402
    import train_neuro as TN  # noqa: E402
    import mini_safe  # noqa: E402
    import prepare  # noqa: E402

PIECE = 400000


def jload(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def jdump(obj, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)
CREDIT = "Contains modified Copernicus Sentinel data 2026."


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
        cls.attack = cls.make("c", None, "attack")
        cls.model = os.path.join(cls.tmp.name, "model")
        with contextlib.redirect_stdout(io.StringIO()):
            TN.main(["--train", cls.train, "--validate", cls.validate, "--out", cls.model, "--window", "8",
                     "--hidden", "8", "--epochs", "2"])

    @classmethod
    def make(cls, parent, pieces, role, extra=()):
        out = os.path.join(cls.tmp.name, parent, role)
        args = ["product", "--safe", cls.safe, "--piece", str(PIECE), "--role", role, "--out", out]
        if pieces:
            args += ["--pieces", pieces]
        with contextlib.redirect_stdout(io.StringIO()):
            prepare.main(args + list(extra))
        return out

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_rows_mark_what_is_not_scored(self):
        rows = EV.rows(self.model, self.attack)
        by = {r["key"]: r for r in rows}
        for k in ("manifest.safe", "mini-vv-annot.dat"):
            self.assertFalse(by[k]["scored"])
            self.assertEqual(by[k]["why"], "not measurement data")
            self.assertFalse(by[k]["flagged"])
        meas = [r for r in rows if r["measurement"]]
        self.assertEqual(len(meas), 10)
        for r in meas:
            self.assertTrue(r["scored"])
            self.assertIsInstance(r["score"], float)
            self.assertEqual(r["role"], "attack")
            self.assertEqual(r["flagged"], r["score"] > r["threshold"])
            self.assertTrue(r["whole"] is not None and r["packets"] == 24)
            self.assertEqual(len(r["top"]), 5)

    def test_other_data_take_not_scored(self):
        m = os.path.join(self.tmp.name, "othertake")
        os.makedirs(m)
        meta = jload(os.path.join(self.model, "neuro.json"))
        meta["data_take"] = "another take"
        jdump(meta, os.path.join(m, "neuro.json"))
        with open(os.path.join(self.model, "neuro.npz"), "rb") as f, open(os.path.join(m, "neuro.npz"), "wb") as g:
            g.write(f.read())
        for r in EV.rows(m, self.attack):
            if r["measurement"]:
                self.assertFalse(r["scored"])
                self.assertEqual(r["why"], "other data take")

    def test_receiver_refusal_is_a_row(self):
        d = self.make("d", None, "attack", ["--attack", "mini-vv.dat.part002=eof_checksum_wrong"])
        rows = EV.rows(self.model, d)
        by = {r["key"]: r for r in rows}
        self.assertEqual(len(rows), 12)
        r = by["mini-vv.dat.part002"]
        self.assertFalse(r["scored"])
        self.assertEqual(r["why"], "checksum_bad")
        self.assertEqual(r["attack"], "eof_checksum_wrong")
        self.assertTrue(by["mini-vv.dat.part001"]["scored"])

    def _copy_with_answers(self, name, fn):
        import shutil
        d = os.path.join(self.tmp.name, name)
        shutil.copytree(self.attack, d)
        p = os.path.join(d, "answers.json")
        jdump(fn(jload(p)), p)
        return d

    def test_answers_are_matched_by_key(self):
        def mark(a):
            a[-1]["attack"], a[-1]["meant"] = "payload_changed", "here"
            return a
        d = self._copy_with_answers("marked", mark)
        base = {r["key"]: r for r in EV.rows(self.model, d)}
        self.assertEqual(base["mini-vv.dat.part010"]["attack"], "payload_changed")
        d = self._copy_with_answers("shuffled", lambda a: list(reversed(mark(a))))
        rows = EV.rows(self.model, d)
        self.assertEqual(len(rows), len(base))
        for r in rows:
            self.assertEqual((r["attack"], r["meant"]), (base[r["key"]]["attack"], base[r["key"]]["meant"]))

    def test_missing_or_extra_answer_fails_loudly(self):
        d = self._copy_with_answers("missing", lambda a: a[1:])
        with self.assertRaises(ValueError):
            EV.rows(self.model, d)
        d = self._copy_with_answers("extra", lambda a: a + [dict(a[0], key="nothing.here")])
        with self.assertRaises(ValueError):
            EV.rows(self.model, d)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):     # the CLI says it in one line
            EV.main(["--model", self.model, "--dataset", d, "--out", os.path.join(self.tmp.name, "o2")])

    def test_summary_counts(self):
        def row(key, attack, flagged, scored=True, role="attack", score=1.0, sec=0.5):
            return {"key": key, "role": role, "attack": attack, "meant": None, "scored": scored,
                    "flagged": flagged, "score": score if scored else None, "why": None,
                    "seconds": sec if scored else None}
        rows = [row("a", None, True), row("b", None, False), row("c", None, True, scored=False),
                row("v", None, False, role="validate", score=0.25)]
        s = EV.summary(rows)
        self.assertEqual(s["false_alarms"], ["a"])
        self.assertEqual(s["clean_scored"], 3)
        self.assertEqual(s["validate_max"], 0.25)
        self.assertEqual(s["payload_changed"], "not in the dataset")
        self.assertEqual(s["slowest_seconds"], 0.5)
        s = EV.summary(rows + [row("p", "payload_changed", True)])
        self.assertEqual(s["payload_changed"], "flagged (score above the threshold)")
        self.assertIn("p", s["attacks"]["payload_changed"]["key"])
        s = EV.summary(rows + [row("p", "payload_changed", False)])
        self.assertEqual(s["payload_changed"], "not flagged")
        s = EV.summary([row("a", None, False, role="attack")])
        self.assertIsNone(s["validate_max"])

    def _fake_rows(self, data_for):
        """rows of the attack dataset with the data of some transfers replaced: {key: bytes}"""
        real = EV.neuro_data.transfers

        def fake(d):
            for t in real(d):
                if t["key"] in data_for:
                    t = dict(t, data=data_for[t["key"]])
                yield t
        EV.neuro_data.transfers = fake
        try:
            return {r["key"]: r for r in EV.rows(self.model, self.attack)}
        finally:
            EV.neuro_data.transfers = real

    @staticmethod
    def _cut(data, packets, extra=0):
        """the first `packets` whole packets of data, then `extra` octets of the next one"""
        pos = 0
        for _ in range(packets):
            pos += int.from_bytes(data[pos + 4:pos + 6], "big") + 7
        return data[:pos + extra]

    def test_rows_of_unparsable_and_short_data(self):
        real = next(t for t in EV.neuro_data.transfers(self.attack) if t["key"] == "mini-vv.dat.part001")["data"]
        by = self._fake_rows({"mini-vv.dat.part001": self._cut(real, 20, 30),     # stops parsing in packet 21
                              "mini-vv.dat.part002": self._cut(real, 5),          # fewer packets than the window (8)
                              "mini-vv.dat.part003": b"\x00" * 100,              # no packet at all
                              "mini-vv.dat.part004": b""})
        r = by["mini-vv.dat.part001"]
        self.assertTrue(r["scored"])
        self.assertEqual((r["whole"], r["packets"]), (False, 20))
        r = by["mini-vv.dat.part002"]
        self.assertEqual((r["scored"], r["why"], r["whole"], r["packets"]), (False, "too short to score", True, 5))
        for k in ("mini-vv.dat.part003", "mini-vv.dat.part004"):
            r = by[k]
            self.assertEqual((r["scored"], r["why"], r["packets"]), (False, "does not parse", 0))
            self.assertFalse(r["flagged"])

    def test_report_words(self):
        def row(key, attack, flagged, whole=True, packets=24):
            return {"dataset": "d", "role": "attack", "key": key, "attack": attack, "meant": None, "measurement": True,
                    "scored": True, "why": None, "score": 2.0 if flagged else 0.1, "threshold": 1.0,
                    "flagged": flagged, "whole": whole, "packets": packets, "top": [], "seconds": 0.1}
        meta = {"train": [], "validate": [], "threshold": 1.0}

        def md(rows):
            return EV._report(meta, {"d": {"rows": rows, "summary": EV.summary(rows)}})
        clean = [row("c%d" % i, None, i < 2) for i in range(4)]
        text = md(clean + [row("p", "payload_changed", True), row("t", "truncated_file", True, whole=False, packets=17)])
        self.assertIn("- payload_changed: flagged (score above the threshold); 2 of 4 clean pieces are flagged too, "
                      "so a flag here does not show the attack was seen.", text)
        self.assertIn("- Attack truncated_file on t: flagged, score 2; 2 of 4 clean pieces are flagged too, so a flag "
                      "here does not show the attack was seen (parsed 17 packets; the file stops parsing).", text)
        self.assertNotIn("kept back", text)
        text = md([row("c", None, False), row("p", "payload_changed", False)])
        self.assertIn("- payload_changed: not flagged.", text)
        self.assertNotIn("clean pieces are flagged too", text)
        self.assertIn("- payload_changed: not in the dataset.", md([row("c", None, False)]))

    def test_cli_writes_both_files(self):
        out = os.path.join(self.tmp.name, "out")
        with contextlib.redirect_stdout(io.StringIO()):
            EV.main(["--model", self.model, "--dataset", self.validate, "--dataset", self.attack, "--out", out])
        with open(os.path.join(out, "evaluation.md"), encoding="utf-8") as f:
            md = f.read()
        self.assertEqual(md.rstrip("\n").split("\n")[-1], CREDIT)
        j = jload(os.path.join(out, "evaluation.json"))
        meta = jload(os.path.join(self.model, "neuro.json"))
        self.assertEqual(j["model"]["threshold"], meta["threshold"])
        self.assertEqual(set(j["datasets"]), {self.validate, self.attack})
        for d, v in j["datasets"].items():
            self.assertEqual(v["summary"], EV.summary(v["rows"]))
        self.assertEqual(j["datasets"][self.validate]["summary"]["validate_max"],
                         max(r["score"] for r in j["datasets"][self.validate]["rows"] if r["scored"]))


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    skipped = len(result.skipped)
    why = "; ".join(sorted({r for _, r in result.skipped}))
    print("test_neuro_eval: all passed (%d tests%s)" % (
        result.testsRun - skipped, ", %d skipped: %s" % (skipped, why) if skipped else ""))
