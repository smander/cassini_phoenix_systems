#!/usr/bin/env python3
"""The attack set, the ION set and the product set (prepare/sets.py). Standard library only (the
picture's tests need numpy and scipy and are skipped without them); run from anywhere:

  python3 prepare/tests/test_sets.py
"""
import collections
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "prepare"))
sys.path.insert(0, os.path.join(ROOT, "tests", "tools"))
import cfdp_pdus  # noqa: E402
import dataset  # noqa: E402
import prepare  # noqa: E402
import ion_attacks as ia  # noqa: E402
import mini_safe  # noqa: E402
import s1packets  # noqa: E402
import sets  # noqa: E402

ION = os.path.join(ROOT, "annexa", "tests", "fixtures", "ion", "ion-12-packets.cfdp")
EXCERPT = os.path.join(ROOT, "annexa", "tests", "fixtures", "s1real", "excerpt-vv.dat")
POLICY = {"allow_absolute_destination": 1, "class1_only": 1}
MINI = "S1D_IW_RAW__0SDV_20261118T173833_MINI.SAFE"         # a Sentinel name, for the Copernicus line
S1IMAGE = os.path.join(ROOT, "tools", "s1image.py")
HAS_NUMPY = all(importlib.util.find_spec(m) for m in ("numpy", "scipy"))


def read(path, mode="rb"):
    with open(path, mode) as f:
        return f.read()


def tree(d):
    """{relative path: bytes} of every file under d"""
    return {os.path.relpath(os.path.join(r, f), d): read(os.path.join(r, f)) for r, _, fs in os.walk(d) for f in fs}


def expected_decision(bad, key):
    """an attack is kept back, but a late one: its forged PDUs come after the file was delivered"""
    return "quarantine" if bad and not key.startswith("late_") else "deliver"


FREE = collections.namedtuple("Usage", "total used free")


def low_disk(path):
    return FREE(100 << 30, 95 << 30, 5 << 30)


def first_pdu_and_name(path):
    """the first PDU's transaction number, and the destination name of the first Metadata PDU whose body decodes"""
    recs = ia.records(read(path))
    p = ia.Pdu(recs[0])
    seq = int.from_bytes(recs[0][4 + p.idl:4 + p.idl + p.sql], "big")
    for r in recs:
        q = ia.Pdu(r)
        if ia.kind(q) == "meta":
            try:
                return seq, ia.meta_parts(q)["dst"]
            except IndexError:
                continue
    return seq, None


def strings(obj):
    """every key and string value of a JSON object, at any depth"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings(v)
    elif isinstance(obj, str):
        yield obj


class AttackSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pk, an = s1packets.stream(700, 1, True)
        cls.dir = os.path.join(cls.tmp.name, "attacks")
        sets.attacks_set(cls.dir, cls.pk, an, s1packets.NAME, "700 generated packets", seed=1, small=True)
        cls.ds = dataset.read(cls.dir)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_attacks_set_keys(self):
        cargo = b"".join(self.pk)
        vs, _ = cfdp_pdus.variants(cargo, s1packets.NAME, 1024, 1, cfdp_pdus.isp_cut(cargo, 3)[0])
        want = ([k for k, v in vs.items() if not v[3]] + [k for k in s1packets.attacks(self.pk, 1, True) if k != "good"]
                + [k for k, v in vs.items() if v[3]] + ["cargo_missing_packet"])
        keys = [c["key"] for c in self.ds["captures"]]
        self.assertEqual(keys, want)
        self.assertEqual(len(keys), 51)
        self.assertEqual(len(set(keys)), 51)
        self.assertEqual([a["key"] for a in self.ds["answers"]], keys)
        self.assertEqual(self.ds["info"]["kind"], "attacks")
        self.assertEqual([a["section"] for a in self.ds["answers"]], ["CFDP"] * 4 + ["packets"] * 15 + ["CFDP"] * 32)

    def test_attacks_set_unique_numbers(self):
        got = [first_pdu_and_name(c["path"]) for c in self.ds["captures"]]
        self.assertEqual([s for s, _ in got], [2 * k - 1 for k in range(1, 52)])
        names = [n for _, n in got if n is not None]
        self.assertGreater(len(names), 45)
        self.assertEqual(len(names), len(set(names)), names)
        stem, ext = os.path.splitext(s1packets.NAME)
        self.assertEqual(got[0][1], ("%s-001%s" % (stem, ext)).encode())
        self.assertEqual(self.ds["answers"][0]["file"], "%s-001%s" % (stem, ext))

    def test_published_lists_every_renamed_file(self):
        names = [p["name"] for p in self.ds["published"]["products"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue({a["file"] for a in self.ds["answers"]} <= set(names))
        self.assertIn("second-%03d.dat" % 4, names)         # good_two_transfers, the fourth capture

    def test_answers_never_in_pass_plan(self):
        text = read(os.path.join(self.dir, "pass-plan.json"), "r")
        plan = json.loads(text)
        found = set(strings(plan))
        for a in self.ds["answers"]:
            for word in [a["key"], a["what"]] + a["expect"]:
                self.assertNotIn(word, found)
                self.assertNotIn('"%s"' % word, text)
        self.assertNotIn("md5", found)
        self.assertEqual(plan["annot"], "inputs/annot.dat")
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "inputs", "annot.dat")))

    def test_generated_packets_carry_no_copernicus_line(self):     # final review: the credit line
        self.assertIsNone(self.ds["info"]["copernicus"])

    def test_real_packets_carry_the_copernicus_line(self):  # an --isp set. The excerpt's 48 packets are too few for the
        with tempfile.TemporaryDirectory() as t:              # packet attacks: generated ones stand in for them
            d = os.path.join(t, "real")
            sets.attacks_set(d, self.pk, [], s1packets.NAME, "700 packets", seed=1, small=True, real=True)
            self.assertEqual(dataset.read(d)["info"]["copernicus"], "Contains modified Copernicus Sentinel data 2026.")

    def test_expect_decision(self):                       # final review (ruling): every answer says the decision expected
        got = [(a["key"], a["expect_decision"]) for a in self.ds["answers"]]
        self.assertEqual(got, [(a["key"], expected_decision(a["bad"], a["key"])) for a in self.ds["answers"]])
        self.assertEqual(sum(d == "quarantine" for _, d in got), 45)                  # 47 attacks, two of them late

    def test_attacks_set_refuses_low_disk(self):          # final review: only the product set checked the disk
        out = os.path.join(self.tmp.name, "low", "ds")
        with self.assertRaises(ValueError) as e:
            sets.attacks_set(out, self.pk, [], s1packets.NAME, "700 packets", seed=1, small=True, free=low_disk)
        self.assertRegex(str(e.exception), r"^needs [0-9.]+ GB, 5\.0 GB free: at least 6 GB must stay free$")
        self.assertFalse(os.path.exists(out))

    def test_pass_plan_says_how_to_run_each_capture(self):     # fix round 1: never from answers.json
        plan = self.ds["pass_plan"]
        files = [os.path.relpath(c["path"], self.dir) for c in self.ds["captures"]]
        self.assertEqual(sorted(plan["passes"]), files)
        stem, ext = os.path.splitext(s1packets.NAME)
        for k, f in enumerate(files, 1):
            p = plan["passes"][f]
            two = k == 4                                    # good_two_transfers
            self.assertEqual(p["files"], ["%s-%03d%s" % (stem, k, ext)] + (["second-%03d.dat" % k] if two else []))
            self.assertEqual(p["annot"], None if two else "inputs/annot.dat")
            self.assertTrue(set(p["files"]) <= set(plan["files"]))
        found = set(strings(plan["passes"]))
        for a in self.ds["answers"]:
            for word in [a["key"], a["what"]] + a["expect"]:
                self.assertNotIn(word, found)
        self.assertNotIn("md5", found)


class IonSet(unittest.TestCase):
    def test_ion_set(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "ion")
            sets.ion_set(d, ION, EXCERPT, 12, POLICY)
            ds = dataset.read(d)
            rec = ia.records(read(ION))
            data, _ = cfdp_pdus.isp_cut(read(EXCERPT), 12)
            keys = list(ia.variants(rec, data))
            self.assertEqual([c["key"] for c in ds["captures"]], keys)
            self.assertEqual([a["key"] for a in ds["answers"]], keys)
            self.assertEqual({a["section"] for a in ds["answers"]}, {"ION"})
            self.assertEqual(ds["info"]["kind"], "recorded")
            got = [first_pdu_and_name(c["path"]) for c in ds["captures"]]
            self.assertEqual([s for s, _ in got], [2 * k - 1 for k in range(1, len(keys) + 1)])
            self.assertTrue(got[0][1].endswith(b"/excerpt-vv-001.dat"), got[0][1])
            self.assertEqual(ds["pass_plan"]["policy"], POLICY)
            self.assertEqual([ds["pass_plan"]["passes"]["passes/%03d.cfdp" % k] for k in range(1, len(keys) + 1)],
                             [{"files": ["excerpt-vv-%03d.dat" % k], "annot": None} for k in range(1, len(keys) + 1)])
            self.assertEqual(ds["info"]["copernicus"], "Contains modified Copernicus Sentinel data 2026.")    # the excerpt
            self.assertEqual([a["expect_decision"] for a in ds["answers"]], [expected_decision(a["bad"], a["key"]) for a in ds["answers"]])
            self.assertEqual([a["key"] for a in ds["answers"] if a["bad"] and a["expect_decision"] == "deliver"],
                             ["late_segment", "late_ack_on_class1_link", "late_eof_replayed"])

    def test_ion_set_of_generated_packets_and_whole_file(self):   # final review: no credit line; packets=0: no packet settings
        with tempfile.TemporaryDirectory() as t:
            cargo = os.path.join(t, "gen.dat")
            with open(cargo, "wb") as f:
                f.write(b"".join(s1packets.stream(12, 1, True)[0]))
            d = os.path.join(t, "ion")
            sets.ion_set(d, ION, cargo, 0, POLICY)
            ds = dataset.read(d)
            self.assertIsNone(ds["info"]["copernicus"])
            self.assertEqual({v["packet_settings"] for v in ds["pass_plan"]["files"].values()}, {None})

    def test_ion_set_refuses_low_disk(self):              # final review: only the product set checked the disk
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "ion")
            with self.assertRaises(ValueError) as e:
                sets.ion_set(d, ION, EXCERPT, 12, POLICY, free=low_disk)
            self.assertRegex(str(e.exception), r"^needs [0-9.]+ GB, 5\.0 GB free: at least 6 GB must stay free$")
            self.assertFalse(os.path.exists(d))


class PlanAttacks(unittest.TestCase):
    # jobs as product_jobs() gives them: (name, path, offset, length, packets, who)
    JOBS = [("a-vh-x.dat.part%03d" % i, "a-vh-x.dat", 0, 1, 1, "sender") for i in range(1, 25)] + \
           [("a-vv-x.dat.part%03d" % i, "a-vv-x.dat", 0, 1, 1, "sender") for i in range(1, 28)] + [("manifest.safe", "m", 0, 1, 0, "sender")]

    def test_tiers_one_piece_per_place_on_both_channels(self):
        p = sets.plan_attacks(self.JOBS, True, [])
        self.assertEqual(p["a-vv-x.dat.part010"], ("rewrite_after", "CFDP T1"))
        self.assertEqual(p["a-vh-x.dat.part019"], ("orbit_shift", "packets T2"))
        self.assertEqual(sorted(m for _, m in p.values()),
                         sorted(["CFDP T0", "CFDP T1", "CFDP T2", "packets T0", "packets T1", "packets T2"]))
        self.assertEqual({sets.channel_of(n) for n in p}, {"vv", "vh"})

    def test_by_hand_and_errors(self):
        self.assertEqual(sets.plan_attacks(self.JOBS, False, ["a-vv-x.dat.part002=duplicate"]), {"a-vv-x.dat.part002": ("duplicate", None)})
        for bad, says in (("a-vv-x.dat.part099=duplicate", "no piece named"), ("a-vv-x.dat.part002=bogus", "unknown attack"),
                          ("a-vv-x.dat.part002", "PIECE=ATTACK")):
            with self.assertRaises(ValueError) as e:
                sets.plan_attacks(self.JOBS, False, [bad])
            self.assertIn(says, str(e.exception))
        with self.assertRaises(ValueError) as e:
            sets.plan_attacks([j for j in self.JOBS if "-vh-" not in j[0]], True, [])
        self.assertIn("needs two measurement files", str(e.exception))

    def test_channel_of(self):
        self.assertEqual([sets.channel_of(n) for n in ("s1d-iw-raw-s-vh-2026.dat", "mini-vv.dat.part002", "manifest.safe")], ["vh", "vv", None])

    def test_a_piece_is_attacked_once(self):             # final review: a second attack silently replaced the first
        for tiers_, by_hand in ((True, ["a-vv-x.dat.part010=duplicate"]),
                                (False, ["a-vv-x.dat.part002=duplicate", "a-vv-x.dat.part002=swapped"])):
            with self.assertRaises(ValueError) as e:
                sets.plan_attacks(self.JOBS, tiers_, by_hand)
            self.assertIn("already attacked", str(e.exception))

    def test_cargo_missing_packet_needs_packets(self):   # final review: a traceback mid-run on manifest.safe
        with self.assertRaises(ValueError) as e:
            sets.plan_attacks(self.JOBS, False, ["manifest.safe=cargo_missing_packet"])
        self.assertIn("manifest.safe holds no packets", str(e.exception))


class CheckAttacks(unittest.TestCase):
    def test_a_piece_too_short_for_the_packet_attacks(self):   # final review: this stopped the run mid-way, not before it
        pk, _ = s1packets.stream(1400, 1, small=True)
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "t-vv.dat")
            with open(f, "wb") as o:
                o.write(b"".join(pk))
            short = sum(len(p) for p in pk[:320])
            jobs = [("t-vv.dat.part001", f, 0, short, 320, "sender"),
                    ("t-vv.dat.part002", f, short, os.path.getsize(f) - short, 1080, "sender")]
            sets.check_attacks({"t-vv.dat.part002": ("duplicate", None)}, jobs)      # long enough
            with self.assertRaises(ValueError) as e:
                sets.check_attacks({"t-vv.dat.part001": ("duplicate", None)}, jobs)
            self.assertIn("t-vv.dat.part001: too short for the packet attacks", str(e.exception))


class FileLimit(unittest.TestCase):
    def test_room_for_attacks_that_add_octets(self):     # found by a smoke run: a duplicated packet made a piece "too large"
        self.assertEqual(sets.file_limit(33552564), 33552564 + (1 << 20))
        self.assertEqual(sets.file_limit(1000), 4 << 20)
        self.assertEqual(sets.file_limit(64 << 20), 64 << 20)


class ProductSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.safe = os.path.join(cls.tmp.name, MINI)
        mini_safe.make(cls.safe)                        # the mini product of tests/scripts.sh: 48 real packets

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_copernicus_by_the_manifest_not_the_name(self):   # final review: a product folder by any name
        safe = os.path.join(self.tmp.name, "anyname")
        mini_safe.make(safe)
        out = os.path.join(self.tmp.name, "anyname-ds")
        with contextlib.redirect_stdout(io.StringIO()):
            sets.product_set(out, safe, 300000, 1024, {})
        self.assertEqual(dataset.read(out)["info"]["copernicus"], "Contains modified Copernicus Sentinel data 2026.")

    def test_product_set_same_bytes_twice(self):         # final review: the product kind is deterministic too
        plan = {"mini-vv.dat.part002": ("rewrite_after", None), "mini-vv.dat.part003": ("late_segment", None)}
        outs = [os.path.join(self.tmp.name, "twice-%d" % i, "ds") for i in (1, 2)]    # one folder each: a product's datasets do not overlap
        with contextlib.redirect_stdout(io.StringIO()):
            for out in outs:
                sets.product_set(out, self.safe, 300000, 1024, plan)
        self.assertEqual(tree(outs[0]), tree(outs[1]))
        a = dataset.read(outs[0])["answers"]
        self.assertEqual([x["expect_decision"] for x in a], ["deliver"] * 3 + ["quarantine", "deliver"])    # a late attack is delivered

    def test_product_set_mini(self):
        _, jobs = sets.product_jobs(self.safe, 300000)
        plan = sets.plan_attacks(jobs, False, ["mini-vv.dat.part003=late_segment"])
        out = os.path.join(self.tmp.name, "product", "ds")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            sets.product_set(out, self.safe, 300000, 1024, plan)
        self.assertIn("5 captures", said.getvalue())                             # the size it writes, said first
        ds = dataset.read(out)
        keys = ["manifest.safe", "mini-vv-annot.dat", "mini-vv.dat.part001", "mini-vv.dat.part002", "mini-vv.dat.part003"]
        self.assertEqual([c["key"] for c in ds["captures"]], keys)                  # in job order
        self.assertEqual([a["key"] for a in ds["answers"]], keys)
        got = [first_pdu_and_name(c["path"]) for c in ds["captures"]]
        self.assertEqual([s for s, _ in got], [1, 2, 3, 4, 5])                     # capture k: transaction number k
        self.assertEqual([n for _, n in got], [k.encode() for k in keys])
        a = {x["key"]: x for x in ds["answers"]}
        self.assertEqual((a["mini-vv.dat.part003"]["attack"], a["mini-vv.dat.part003"]["meant"]), ("late_segment", None))
        self.assertEqual([a[k]["attack"] for k in keys[:4]], [None] * 4)
        info = ds["info"]
        self.assertEqual((info["kind"], info["name"], info["piece"], info["segment"]), ("product", MINI, 300000, 1024))
        self.assertEqual(info["copernicus"], "Contains modified Copernicus Sentinel data 2026.")
        data = read(os.path.join(self.safe, "mini-vv.dat"))
        p1 = a["mini-vv.dat.part001"]
        self.assertEqual((p1["source"], p1["channel"], p1["offset"], p1["checked_against"]), ("mini-vv.dat", "vv", 0, "sender"))
        self.assertEqual(sum(a[k]["octets"] for k in keys[2:]), len(data))
        for k in keys[2:]:
            piece = data[a[k]["offset"]:a[k]["offset"] + a[k]["octets"]]
            self.assertEqual(a[k]["md5"], hashlib.md5(piece).hexdigest())
            self.assertEqual(a[k]["span"]["count"], a[k]["packets"])
        self.assertEqual(a["mini-vv-annot.dat"]["checked_against"], "manifest")
        pub = {p["name"]: p for p in ds["published"]["products"]}
        self.assertEqual(sorted(pub), sorted(keys))
        self.assertEqual(pub["mini-vv-annot.dat"]["id"], "manifest.safe")
        self.assertEqual(pub["mini-vv.dat.part002"]["md5"], a["mini-vv.dat.part002"]["md5"])
        plan_ = ds["pass_plan"]
        self.assertEqual([plan_["passes"][dataset.capture_file(k)] for k in range(1, 6)], [{"files": [k], "annot": None} for k in keys])
        self.assertIsNone(plan_["files"]["manifest.safe"]["packet_settings"])
        self.assertEqual(plan_["files"]["mini-vv.dat.part003"]["packet_settings"], sets.packet_settings(data[:68]))
        self.assertEqual(plan_["files"]["mini-vv.dat.part001"]["size"], p1["octets"])
        self.assertEqual((plan_["max_transfers"], plan_["max_file"]), (1, 4 << 20))
        text = read(os.path.join(out, "pass-plan.json"), "r")
        self.assertNotIn("late_segment", text)
        self.assertNotIn("md5", set(strings(plan_)))

    def test_product_set_refuses_low_disk(self):         # Review Focus 4
        out = os.path.join(self.tmp.name, "low", "ds")
        with self.assertRaises(ValueError) as e:
            sets.product_set(out, self.safe, 300000, 1024, {}, free=low_disk)
        self.assertRegex(str(e.exception), r"^needs [0-9.]+ GB, 5\.0 GB free: at least 6 GB must stay free$")
        self.assertFalse(os.path.exists(out))


class PiecesAndRoles(unittest.TestCase):
    SMALL = 400000                                      # the 240 packets of the mini product cut into pieces of this size

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.safe = os.path.join(cls.tmp.name, MINI)
        mini_safe.make(cls.safe, 5)
        _, jobs = sets.product_jobs(cls.safe, cls.SMALL)
        cls.n = len([j for j in jobs if j[4]])
        assert cls.n >= 4, cls.n

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_main(self, out, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return prepare.main(["product", "--safe", self.safe, "--piece", str(self.SMALL), *args, "--out", out])

    def folder(self):
        return tempfile.mkdtemp(dir=self.tmp.name)

    def test_parse_pieces(self):
        self.assertEqual(sets.parse_pieces("2-3"), {"*": (2, 3)})
        self.assertEqual(sets.parse_pieces("vv=1-20,vh=1-19"), {"vv": (1, 20), "vh": (1, 19)})
        self.assertEqual(sets.parse_pieces("vv=4"), {"vv": (4, 4)})
        for bad in ("3-2", "0-1", "vv=1-2,vv=3-4", "x", "vv=1-2,3-4"):
            with self.assertRaises(ValueError, msg=bad):
                sets.parse_pieces(bad)

    def test_pieces_picks_the_range(self):
        _, all_ = sets.product_jobs(self.safe, self.SMALL)
        _, got = sets.product_jobs(self.safe, self.SMALL, pieces={"*": (2, 3)})
        want = [j for j in all_ if j[0] in ("mini-vv.dat.part002", "mini-vv.dat.part003")]
        self.assertEqual([j for j in got if j[4]], want)
        self.assertEqual([j[0] for j in got if not j[4]], ["manifest.safe", "mini-vv-annot.dat"])    # sent whole, as before
        _, only = sets.product_jobs(self.safe, self.SMALL, pieces={"*": (2, 3)}, measurement_only=True)
        self.assertEqual(only, want)

    def test_pieces_refuses_what_is_not_there(self):     # Review Focus 2
        with self.assertRaises(ValueError) as e:
            sets.product_jobs(self.safe, self.SMALL, pieces={"vh": (1, 1)})
        self.assertIn("vh", str(e.exception))
        with self.assertRaises(ValueError) as e:
            sets.product_jobs(self.safe, self.SMALL, pieces={"vv": (1, self.n + 1)})
        self.assertIn("vv has %d pieces" % self.n, str(e.exception))

    def test_role_train_measurement_only(self):
        out = os.path.join(self.folder(), "t")
        self.run_main(out, "--pieces", "2-3", "--role", "train")
        ds = dataset.read(out)
        self.assertEqual((ds["info"]["role"], ds["info"]["pieces"]), ("train", {"vv": [2, 3]}))
        self.assertEqual([c["key"] for c in ds["captures"]], ["mini-vv.dat.part002", "mini-vv.dat.part003"])
        self.assertEqual([a["attack"] for a in ds["answers"]], [None, None])

    def test_role_train_refuses_attacks(self):
        d = self.folder()
        for i, args in enumerate((["--role", "validate", "--attacks", "tiers"],
                                  ["--role", "train", "--attack", "mini-vv.dat.part002=duplicate"],
                                  ["--role", "train", "--picture"])):
            out = os.path.join(d, "o%d" % i)
            with self.assertRaises(SystemExit, msg=args):
                self.run_main(out, *args)
            self.assertFalse(os.path.exists(out))

    def test_picture_needs_pieces_from_one(self):
        out = os.path.join(self.folder(), "p")
        with self.assertRaises(SystemExit) as e:
            self.run_main(out, "--role", "attack", "--pieces", "2-3", "--picture")
        self.assertIn("piece 1", str(e.exception))
        self.assertFalse(os.path.exists(out))

    def test_overlap_refused(self):                      # Review Focus 1
        d = self.folder()
        a, t, v = (os.path.join(d, x) for x in "atv")
        self.run_main(a, "--pieces", "1-2")
        with self.assertRaises(SystemExit) as e:
            self.run_main(t, "--pieces", "2-3", "--role", "train")
        self.assertIn(os.path.join(d, "a"), str(e.exception))
        self.assertIn("vv 1-2", str(e.exception))
        self.assertFalse(os.path.exists(t))
        self.run_main(t, "--pieces", "3-4", "--role", "train")
        with self.assertRaises(SystemExit) as e:
            self.run_main(v, "--pieces", "4", "--role", "validate")
        self.assertIn(os.path.join(d, "t"), str(e.exception))
        self.run_main(t, "--pieces", "3-4", "--role", "train")     # replacing t does not collide with t itself

    def test_attack_datasets_may_share_pieces(self):
        d = self.folder()
        a, b, t, v = (os.path.join(d, x) for x in "abtv")
        self.run_main(a, "--pieces", "1-2")
        self.run_main(b, "--pieces", "2-3")                  # two attack datasets: allowed
        for out, role in ((t, "train"), (v, "validate")):    # but a train or validate set may not meet an attack set
            with self.assertRaises(SystemExit):
                self.run_main(out, "--pieces", "3", "--role", role)
        out = os.path.join(d, "t4")
        self.run_main(out, "--pieces", "4", "--role", "train")
        with self.assertRaises(SystemExit):                  # an attack set may not take a train set's pieces
            self.run_main(os.path.join(d, "c"), "--pieces", "4", "--role", "attack")
        info = os.path.join(b, "dataset.json")               # a sibling without a role counts as an attack set
        data = json.loads(read(info))
        del data["role"]
        with open(info, "w") as f:
            json.dump(data, f)
        self.run_main(os.path.join(d, "e"), "--pieces", "2-3", "--role", "attack")
        with self.assertRaises(SystemExit):
            self.run_main(os.path.join(d, "f"), "--pieces", "2-3", "--role", "validate")

    def test_overlap_refuses_another_piece_size(self):
        d = os.path.join(self.tmp.name, "psize")
        os.makedirs(os.path.join(d, "a"))
        info = {"kind": "product", "name": MINI, "role": "attack", "piece": 1000, "pieces": {"vv": [1, 2]}}
        with open(os.path.join(d, "a", "dataset.json"), "w") as f:
            json.dump(info, f)
        out = os.path.join(d, "t")
        sets.check_overlap(out, MINI, {"vv": [5, 6]}, "train", 1000)
        with self.assertRaises(ValueError) as e:
            sets.check_overlap(out, MINI, {"vv": [5, 6]}, "train", 2000)
        self.assertIn("1000", str(e.exception))
        self.assertIn("2000", str(e.exception))
        self.assertIn("piece", str(e.exception))
        self.assertIn(os.path.join(d, "a"), str(e.exception))

    def test_overlap_message_names_the_folder_with_a_trailing_slash(self):
        d = self.folder()
        a, t = os.path.join(d, "a"), os.path.join(d, "t")
        self.run_main(a, "--pieces", "1-2")
        with self.assertRaises(SystemExit) as e:
            self.run_main(t + "/", "--pieces", "2-3", "--role", "train")
        self.assertIn(a, str(e.exception))
        self.assertNotIn(os.path.join(d, "t", "a"), str(e.exception))

    def test_empty_pieces_is_refused(self):
        out = os.path.join(self.folder(), "p")
        with self.assertRaises(SystemExit) as e:
            self.run_main(out, "--pieces", "")
        self.assertIn("--pieces", str(e.exception))
        self.assertFalse(os.path.exists(out))

    def test_overlap_reads_old_limit(self):              # Review Focus 1
        d = self.folder()
        a, t = os.path.join(d, "a"), os.path.join(d, "t")
        self.run_main(a, "--limit", "2")
        path = os.path.join(a, "dataset.json")
        info = json.loads(read(path))
        del info["role"], info["pieces"]
        with open(path, "w") as f:
            json.dump(info, f)
        with self.assertRaises(SystemExit):
            self.run_main(t, "--pieces", "2-3", "--role", "train")
        self.run_main(t, "--pieces", "3-4", "--role", "train")

    def test_limit_and_pieces_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_main(os.path.join(self.folder(), "x"), "--limit", "2", "--pieces", "1-2")

    def test_limit_still_means_first_n(self):
        out = os.path.join(self.folder(), "l")
        self.run_main(out, "--limit", "2")
        info = dataset.read(out)["info"]
        self.assertEqual((info["pieces"], info["role"]), ({"vv": [1, 2]}, "attack"))


class TwoChannels(unittest.TestCase):
    """the per-channel rulings, on a product with a VV and a VH file (the VH file is a copy of the VV one)"""
    SMALL = 400000

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.safe = os.path.join(cls.tmp.name, MINI)
        mini_safe.make(cls.safe, 5)
        shutil.copy(os.path.join(cls.safe, "mini-vv.dat"), os.path.join(cls.safe, "mini-vh.dat"))
        _, jobs = sets.product_jobs(cls.safe, cls.SMALL)
        cls.n = len([j for j in jobs if j[4] and sets.channel_of(j[0]) == "vv"])
        assert cls.n >= 4, cls.n

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def names(self, **kw):
        return [j[0] for j in sets.product_jobs(self.safe, self.SMALL, **kw)[1] if j[4]]

    def test_unnamed_channel_sends_nothing(self):
        got = self.names(pieces={"vv": (2, 3)})
        self.assertEqual(got, ["mini-vv.dat.part002", "mini-vv.dat.part003"])
        _, jobs = sets.product_jobs(self.safe, self.SMALL, pieces={"vv": (2, 3)})
        self.assertIn("manifest.safe", [j[0] for j in jobs])                 # whole files stay for the attack role
        _, jobs = sets.product_jobs(self.safe, self.SMALL, pieces={"vh": (1, 1)}, measurement_only=True)
        self.assertEqual([j[0] for j in jobs], ["mini-vh.dat.part001"])

    def test_star_applies_to_every_channel(self):
        self.assertEqual(self.names(pieces={"*": (2, 3)}),
                         ["mini-vh.dat.part002", "mini-vh.dat.part003", "mini-vv.dat.part002", "mini-vv.dat.part003"])
        out = os.path.join(self.tmp.name, "star", "ds")
        with contextlib.redirect_stdout(io.StringIO()):
            sets.product_set(out, self.safe, self.SMALL, 1024, {}, pieces={"*": (2, 3)}, role="train")
        self.assertEqual(dataset.read(out)["info"]["pieces"], {"vh": [2, 3], "vv": [2, 3]})

    def test_overlap_is_per_channel(self):
        d = os.path.join(self.tmp.name, "ovl")
        os.makedirs(os.path.join(d, "a"))
        info = {"kind": "product", "name": MINI, "role": "attack", "pieces": {"vv": [1, 20], "vh": [1, 19]}}
        with open(os.path.join(d, "a", "dataset.json"), "w") as f:
            json.dump(info, f)
        out = os.path.join(d, "t")
        sets.check_overlap(out, MINI, {"vv": [21, 25]}, "train")             # other pieces of vv: allowed
        sets.check_overlap(out, MINI, {"vh": [20, 25]}, "train")
        sets.check_overlap(out, MINI, {"vh": [19, 25]}, "attack")            # two attack datasets: allowed
        with self.assertRaises(ValueError) as e:
            sets.check_overlap(out, MINI, {"vh": [19, 25]}, "train")                  # piece 19 of vh is the attack set's
        self.assertIn("vh 19-25", str(e.exception))
        self.assertIn("vh 1-19", str(e.exception))
        with self.assertRaises(ValueError):
            sets.check_overlap(out, MINI, {"vv": [21, 25], "vh": [19, 19]}, "validate")
        sets.check_overlap(out, "OTHER.SAFE", {"vv": [1, 20]}, "train")              # another product: no matter


class ExpectRules(unittest.TestCase):
    """the product's answers carry the attack's expected rules, as the attack set's do (mission-control/score.py)"""

    def test_expect_rules(self):
        self.assertEqual(sets.expect_rules("payload_changed"), ["file_md5_bad"])
        self.assertEqual(sets.expect_rules(None), [])
        with self.assertRaises(ValueError):
            sets.expect_rules("bogus")

    def test_same_as_the_attack_set(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "a")
            with contextlib.redirect_stdout(io.StringIO()):
                prepare.main(["attacks", "--packets", "700", "--small", "--ion-capture", "none", "--out", out])
            by_key = {a["key"]: a for a in dataset.read(out)["answers"]}
        names = sum(sets.attack_names(), ())
        self.assertGreater(len(names), 10)
        for name in names:
            self.assertEqual(sets.expect_rules(name), by_key[name]["expect"], name)

    def test_product_answers_carry_expect(self):
        with tempfile.TemporaryDirectory() as d:
            safe = os.path.join(d, MINI)
            mini_safe.make(safe)                        # too few packets per piece for a packet attack: CFDP attacks
            out = os.path.join(d, "p")
            with contextlib.redirect_stdout(io.StringIO()):
                sets.product_set(out, safe, 300000, 1024, {"mini-vv.dat.part002": ("eof_checksum_wrong", None),
                                                          "mini-vv.dat.part003": ("rewrite_after", None)})
            a = {x["key"]: x for x in dataset.read(out)["answers"]}
        self.assertEqual(a["mini-vv.dat.part002"]["expect"], sets.expect_rules("eof_checksum_wrong"))
        self.assertTrue(a["mini-vv.dat.part002"]["expect"])
        self.assertEqual(a["mini-vv.dat.part003"]["expect"], sets.expect_rules("rewrite_after"))
        self.assertEqual(a["mini-vv.dat.part001"]["expect"], [])
        self.assertEqual(a["manifest.safe"]["expect"], [])


class Sample(unittest.TestCase):
    def test_sample_is_reproducible(self):               # datasets/sample is exactly what prepare writes, byte for byte
        sample = os.path.join(ROOT, "datasets", "sample")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "sample")
            p = subprocess.run([sys.executable, os.path.join(ROOT, "prepare", "prepare.py"), "attacks", "--packets", "700",
                                "--small", "--out", out], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)

            self.assertTrue(os.path.isdir(sample), "no datasets/sample")
            want, got = tree(out), tree(sample)
            self.assertEqual(sorted(got), sorted(want))
            for f in sorted(want):
                self.assertEqual(got[f], want[f], f)


@unittest.skipUnless(HAS_NUMPY, "tools/s1image.py needs numpy and scipy")
class Digests(unittest.TestCase):
    def test_digests(self):
        with tempfile.TemporaryDirectory() as d:
            mini_safe.make(d, 5)                        # the excerpt five times over: one burst of 240 pulses
            f = os.path.join(d, "mini-vv.dat")
            p = subprocess.run([sys.executable, S1IMAGE, "digests", "--vv", f, "--out", os.path.join(d, "b.json")],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            b = json.loads(read(os.path.join(d, "b.json")))
            self.assertEqual(list(b), ["vv"])
            self.assertEqual(len(b["vv"]), 1)
            x = b["vv"][0]
            self.assertEqual((x["burst"], x["swath"], x["pulses"], x["first"], x["end"]), (0, 11, 240, 0, os.path.getsize(f)))
            self.assertRegex(x["digest"], "^[0-9a-f]{64}$")
            p = subprocess.run([sys.executable, S1IMAGE, "digests", "--vv", EXCERPT, "--out", os.path.join(d, "c.json")],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            self.assertIn("no burst of at least 192 echo pulses", p.stderr)


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    print("test_sets: all passed (%d tests)" % result.testsRun)
