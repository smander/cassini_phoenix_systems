#!/usr/bin/env python3
"""The dataset folder (prepare/dataset.py) and renumber. Standard library only; run from anywhere:

  python3 prepare/tests/test_dataset.py
"""
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import cfdp_pdus  # noqa: E402
import dataset  # noqa: E402
import ion_attacks as ia  # noqa: E402

BIN = os.path.join(ROOT, "annexa", "build", "%s-%s" % (platform.system(), platform.machine()), "annexa-node")
DATA = bytes((i * 7 + 3) & 0xFF for i in range(5000))


def tree(d):
    out = {}
    for base, _, names in os.walk(d):
        for n in names:
            p = os.path.join(base, n)
            with open(p, "rb") as f:
                out[os.path.relpath(p, d)] = f.read()
    return out


def sample(out, **kw):
    dataset.write(out, {"name": "x", "n": 2}, [("a", b"AAA"), ("b", b"BBBB")], [{"k": 1}], {"p": [1, 2]},
                  {"q": "z"}, **kw)


def seqs(pdus):
    return [int.from_bytes(p[4 + ia.Pdu(p).idl:4 + ia.Pdu(p).idl + ia.Pdu(p).sql], "big") for p in pdus]


class DatasetFolder(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "ds")
            sample(d, files={"annot.json": b"{}"})
            r = dataset.read(d)
            self.assertEqual(r["answers"], [{"k": 1}])
            self.assertEqual(r["pass_plan"], {"p": [1, 2]})
            self.assertEqual(r["published"], {"q": "z"})
            self.assertEqual(r["info"]["format"], 1)
            self.assertEqual([c["key"] for c in r["captures"]], ["a", "b"])
            self.assertEqual([open(c["path"], "rb").read() for c in r["captures"]], [b"AAA", b"BBBB"])
            self.assertEqual(open(os.path.join(d, "inputs", "annot.json"), "rb").read(), b"{}")
            self.assertTrue(os.path.exists(os.path.join(d, "passes", "001.cfdp")))

    def test_same_bytes_twice(self):
        with tempfile.TemporaryDirectory() as t:
            sample(os.path.join(t, "one"))
            sample(os.path.join(t, "two"))
            self.assertEqual(tree(os.path.join(t, "one")), tree(os.path.join(t, "two")))
            sample(os.path.join(t, "one"))          # an existing dataset is replaced
            self.assertEqual(tree(os.path.join(t, "one")), tree(os.path.join(t, "two")))

    def test_refuses_foreign_folder(self):
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, "mine.txt"), "w").write("x")
            with self.assertRaises(ValueError):
                sample(t)
            self.assertTrue(os.path.exists(os.path.join(t, "mine.txt")))

    def test_missing_file_named(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "ds")
            sample(d)
            os.remove(os.path.join(d, "answers.json"))
            with self.assertRaises(ValueError) as c:
                dataset.read(d)
            self.assertIn("missing answers.json", str(c.exception))

    def test_corrupt_json_named(self):                   # final review: a raw decoder message, not the file's name
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "ds")
            sample(d)
            with open(os.path.join(d, "answers.json"), "w") as f:
                f.write("[{")
            with self.assertRaises(ValueError) as c:
                dataset.read(d)
            self.assertEqual(str(c.exception), "%s: answers.json is not valid JSON" % d)

    def test_wrong_format(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "ds")
            sample(d)
            with open(os.path.join(d, "dataset.json")) as f:
                j = json.load(f)
            j["format"] = 2
            with open(os.path.join(d, "dataset.json"), "w") as f:
                json.dump(j, f)
            with self.assertRaises(ValueError) as c:
                dataset.read(d)
            self.assertIn("format 2", str(c.exception))


class Renumber(unittest.TestCase):
    def test_renumber_transfer(self):
        recs = dataset.renumber(cfdp_pdus.transfer(DATA, "a.dat", 1, 1024), 7, {"a.dat": "a-007.dat"})
        self.assertEqual(set(seqs(recs)), {7})
        m = ia.meta_parts(ia.Pdu(recs[0]))
        self.assertEqual((m["src"], m["dst"]), (b"onboard/a-007.dat", b"a-007.dat"))
        with tempfile.TemporaryDirectory() as t:
            cfg = json.load(open(os.path.join(ROOT, "annexa", "config", "gate-cfdp.json")))
            cfg["policy"].update(expect_src=cfdp_pdus.SRC, expect_dst=cfdp_pdus.DST)
            json.dump(cfg, open(os.path.join(t, "cfg.json"), "w"))
            open(os.path.join(t, "c.cfdp"), "wb").write(ia.capture(recs))
            out = os.path.join(t, "out")
            p = subprocess.run([BIN, "cfdp", "--package", os.path.join(ROOT, "annexa/constraints/cfdp/gate-cfdp-v2.json"),
                                "--config", os.path.join(t, "cfg.json"), "--pdus", os.path.join(t, "c.cfdp"),
                                "--out-dir", out], capture_output=True, text=True)
            self.assertIn(p.returncode, (0, 3), p.stdout + p.stderr)
            self.assertEqual(open(os.path.join(out, "inbox", "a-007.dat"), "rb").read(), DATA)

    def test_renumber_second_transfer(self):
        recs = cfdp_pdus.transfer(DATA, "a.dat", 2, 1024)
        self.assertEqual(set(seqs(dataset.renumber(recs, 7, {}))), {8})

    def test_renumber_keeps_bad_crc_bad(self):
        pdus = cfdp_pdus.variants(DATA, "a.dat", 1024)[0]["bad_crc"][0]
        # the broken PDU is the one carrying a CRC that does not match
        bad = [i for i, p in enumerate(pdus) if ia.Pdu(p).crc and ia.crc16(p[:-2]) != int.from_bytes(p[-2:], "big")]
        self.assertEqual(len(bad), 1)
        new = dataset.renumber(pdus, 9, {})
        self.assertEqual(set(seqs(new)), {9})
        for i, p in enumerate(new):
            if ia.Pdu(p).crc:
                self.assertEqual(ia.crc16(p[:-2]) == int.from_bytes(p[-2:], "big"), i not in bad, i)
        self.assertNotEqual(new[bad[0]], pdus[bad[0]])

    def test_renumber_good_crc_stays_good(self):
        pdus = cfdp_pdus.transfer(DATA, "a.dat", 1, 1024, crc=True)
        for p in dataset.renumber(pdus, 5, {"a.dat": "bb.dat"}):
            self.assertEqual(ia.crc16(p[:-2]), int.from_bytes(p[-2:], "big"))

    def test_renumber_ion_shape(self):
        recs = ia.records(open(os.path.join(ROOT, "annexa/tests/fixtures/ion/ion-12-packets.cfdp"), "rb").read())
        new = dataset.renumber(recs, 7, {})
        self.assertEqual(len(new), len(recs))
        self.assertEqual(set(seqs(new)), {7})

    def test_renumber_overflow_raises(self):
        recs = ia.records(open(os.path.join(ROOT, "annexa/tests/fixtures/ion/ion-12-packets.cfdp"), "rb").read())
        with self.assertRaises(ValueError):
            dataset.renumber(recs, 300, {})
        with self.assertRaises(ValueError):
            dataset.renumber(cfdp_pdus.transfer(DATA, "a.dat", 1, 1024), -1, {})

    def test_renumber_long_name_raises(self):
        with self.assertRaises(ValueError):
            dataset.renumber(cfdp_pdus.transfer(DATA, "a.dat", 1, 1024), 7, {"a.dat": "x" * 300})

    def test_renumber_keeps_declared_length(self):     # found by Task 3: the attack set's trailing and truncated_pdu
        vs = cfdp_pdus.variants(DATA, "a.dat", 1024)[0]
        for key in ("trailing", "truncated_pdu"):
            pdus = vs[key][0]
            new = dataset.renumber(pdus, 7, {"a.dat": "a-007.dat"})
            for old, p in zip(pdus, new):
                if ia.kind(ia.Pdu(old)) != "meta":         # a Metadata PDU's length follows its renamed names
                    self.assertEqual(p[1:3], old[1:3], key)
                    self.assertEqual(len(p), len(old), key)

    def test_renumber_names_in_one_pass(self):          # final review: a replacement was replaced again
        recs = dataset.renumber(cfdp_pdus.transfer(DATA, "a.dat", 1, 1024), 7, {"a.dat": "b.dat", "b.dat": "c.dat"})
        m = ia.meta_parts(ia.Pdu(recs[0]))
        self.assertEqual((m["src"], m["dst"]), (b"onboard/b.dat", b"b.dat"))
        recs = dataset.renumber(cfdp_pdus.transfer(DATA, "b.dat", 1, 1024), 7, {"a.dat": "b.dat", "b.dat": "c.dat"})
        self.assertEqual(ia.meta_parts(ia.Pdu(recs[0]))["dst"], b"c.dat")

    def test_renumber_unencodable_name_raises(self):    # final review: it was skipped, the Metadata PDU left as it was
        with self.assertRaises(ValueError):
            dataset.renumber(cfdp_pdus.transfer(DATA, "a.dat", 1, 1024), 7, {"a.dat": "a-\udc80.dat"})

    def test_renumber_leaves_undecodable(self):
        self.assertEqual(dataset.renumber([b"\x20\x00\x01"], 7, {"a": "b"}), [b"\x20\x00\x01"])


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    print("test_dataset: all passed (%d tests)" % result.testsRun)
