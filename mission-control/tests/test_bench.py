#!/usr/bin/env python3
"""The tier that caught an attack first (mission-control/tiers.py), the packets a transfer
carried (prepare/s1packets.span), and bench.py run on a dataset. Standard library only; run from anywhere:

  python3 mission-control/tests/test_bench.py
"""
import argparse
import collections
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import bench  # noqa: E402
import dataset  # noqa: E402
import s1packets  # noqa: E402
import tiers  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "tests", "tools"))
import mini_safe  # noqa: E402

CT = tiers.rule_tiers("annexa/constraints/cfdp/gate-cfdp-v2.json")
PT = tiers.rule_tiers("annexa/constraints/s1/gate-s1-v1.json")


def tree(d):
    """{relative path: bytes} of every file under d"""
    out = {}
    for r, _, fs in os.walk(d):
        for f in fs:
            with open(os.path.join(r, f), "rb") as o:
                out[os.path.relpath(os.path.join(r, f), d)] = o.read()
    return out


def first(c, p):
    return tiers.first_tier(c, p, CT, PT)


class RuleTiers(unittest.TestCase):
    def test_both_packages(self):
        self.assertEqual(CT["pdu_after_decision"], (0, "P"))
        self.assertEqual(CT["repeated_data_differs"], (1, "P"))
        self.assertEqual(CT["file_content_rejected"], (2, "P"))
        self.assertEqual(CT["legal_file"], (2, "S"))
        self.assertEqual(PT["wrong_channel"], (0, "P"))
        self.assertEqual(PT["duplicate_packet"], (1, "P"))
        self.assertEqual(PT["stream_desynchronised"], (2, "P"))
        self.assertEqual(PT["legal_stream"], (1, "S"))


class FirstTier(unittest.TestCase):
    def test_the_lowest_cfdp_tier_with_a_pattern(self):        # forged_first, alone
        self.assertEqual(first({"file_checksum_mismatch": 1, "legal_file": 1, "legal_transfer": 1, "repeated_data_differs": 1}, {}),
                         ("CFDP T1", ["repeated_data_differs"]))

    def test_a_refused_content_is_traced_into_the_packet_tiers(self):   # cargo_missing_packet
        self.assertEqual(first({"file_content_rejected": 1, "legal_file": 1}, {"legal_stream": 1, "packets_lost": 1}),
                         ("packets T1", ["packets_lost"]))

    def test_the_cfdp_file_checks_come_before_the_packet_tiers(self):
        self.assertEqual(first({"file_checksum_mismatch": 1, "file_content_rejected": 1, "legal_file": 1}, {"wrong_channel": 9}),
                         ("CFDP T2", ["file_checksum_mismatch"]))

    def test_a_refusal_without_a_packet_pattern_stays_at_cfdp_t2(self):
        self.assertEqual(first({"file_content_rejected": 1, "legal_file": 1}, {}), ("CFDP T2", ["file_content_rejected"]))

    def test_every_rule_of_the_first_tier(self):                # spliced, real packets
        self.assertEqual(first({"file_content_rejected": 1}, {"data_take_changed": 10, "wrong_channel": 10, "wrong_data_take": 10}),
                         ("packets T0", ["wrong_channel", "wrong_data_take"]))

    def test_specifications_count_only_without_a_pattern(self):
        self.assertEqual(first({"legal_pdu": 1}, {}), ("CFDP T0", ["legal_pdu"]))
        self.assertEqual(first({"legal_pdu": 1, "legal_transfer": 1, "metadata_changed": 1}, {}), ("CFDP T1", ["metadata_changed"]))

    def test_nothing_fired(self):
        self.assertEqual(first({}, {}), (None, []))

    def test_an_unknown_rule_is_an_error(self):
        with self.assertRaises(KeyError):
            first({"no_such_rule": 1}, {})


class Caught(unittest.TestCase):
    def test_the_published_checksum_and_nothing(self):          # payload_changed; and an attack nothing sees
        self.assertEqual(tiers.caught({"cfdp": {}, "packets": {}}, {"cfdp": {"file_md5_bad": 1, "legal_file": 1}, "packets": {}}, CT, PT),
                         (tiers.PUBLISHED, ["file_md5_bad"]))
        self.assertEqual(tiers.caught({"cfdp": {}, "packets": {}}, {"cfdp": {}, "packets": {}}, CT, PT), (tiers.NOT_CAUGHT, []))


class Fired(unittest.TestCase):
    def test_patterns_in_tier_order(self):
        self.assertEqual(tiers.fired({"cfdp": {"file_content_rejected": 1, "legal_file": 1, "file_md5_bad": 1},
                                      "packets": {"duplicate_packet": 1, "legal_stream": 1, "annotation_length_mismatch": 1}}, CT, PT),
                         [("CFDP T2", "file_content_rejected", 1), ("CFDP T2", "file_md5_bad", 1),
                          ("packets T0", "annotation_length_mismatch", 1), ("packets T1", "duplicate_packet", 1)])


class ReadRun(unittest.TestCase):
    def test_packet_rules_and_named_packets_of_every_file(self):
        with tempfile.TemporaryDirectory() as d:
            def put(rel, text):
                p = os.path.join(d, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                open(p, "w").write(text)
            put("gate/summary.json", json.dumps({"rules": {"file_content_rejected": 1}}))
            put("content/1/gate/summary.json", json.dumps({"rules": {"duplicate_packet": 1}}))
            put("content/2/gate/summary.json", json.dumps({"rules": {"wrong_channel": 2}}))
            put("content/2/gate/verdicts.jsonl", "\n".join(json.dumps(x) for x in [
                {"tier": 0, "what": "packet", "seq": 7, "verdict": "flag", "reasons": [{"kind": "P", "rule": "wrong_channel"}]},
                {"tier": 0, "what": "packet", "seq": 8, "verdict": "flag", "reasons": [{"kind": "P", "rule": "wrong_channel"}]},
                {"tier": 2, "what": "file", "verdict": "flag", "reasons": [{"kind": "P", "rule": "stream_desynchronised"},
                                                                          {"kind": "S", "rule": "legal_unit"}]}]) + "\n")
            r = tiers.read_run(d)
        self.assertEqual(r["summary"], {"rules": {"file_content_rejected": 1}})
        self.assertEqual(r["packets"], {"duplicate_packet": 1, "wrong_channel": 2})
        self.assertEqual(r["named"], {"wrong_channel": [7, 8]})


class Expected(unittest.TestCase):
    def test_the_file_format(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "tiers.txt")
            open(path, "w").write("# comment\n\nduplicate   packets T1\npayload_changed published checksum\n")
            self.assertEqual(tiers.read_expected(path), {"duplicate": "packets T1", "payload_changed": "published checksum"})

    def test_mismatches_name_missing_and_extra_attacks(self):
        rows = [{"key": "duplicate", "place": "packets T1"}, {"key": "spliced", "place": "packets T0"},
                {"key": "swapped", "place": "packets T1"}]
        self.assertEqual(tiers.mismatches(rows, {"duplicate": "packets T1", "spliced": "packets T1", "ghost": "CFDP T0"}),
                         [("spliced", "packets T1", "packets T0"), ("swapped", None, "packets T1"), ("ghost", "CFDP T0", None)])


class Span(unittest.TestCase):
    def setUp(self):
        self.pk, _ = s1packets.stream(10, 1, small=True)

    def test_counts_and_times(self):
        self.assertEqual(s1packets.span(b"".join(self.pk)), {"count": 10, "first": 0, "last": 9,
                         "first_utc": "2024-05-17 16:53:02.000", "last_utc": "2024-05-17 16:53:02.044"})

    def test_octets_that_are_not_packets_are_skipped(self):
        self.assertEqual(s1packets.span(b"".join(self.pk[:5]) + b"\xEE" * 1000 + b"".join(self.pk[5:]))["count"], 10)

    def test_no_packet(self):
        self.assertEqual(s1packets.span(b"\xEE" * 100), {"count": 0, "first": None, "last": None, "first_utc": None, "last_utc": None})


class WithoutPublished(unittest.TestCase):
    def test_the_catalogue_checks_do_not_count(self):
        self.assertEqual(tiers.without_published({"cfdp": {"file_md5_bad": 1, "legal_file": 1, "legal_transfer": 1,
                                                           "repeated_data_differs": 1}, "packets": {}}, CT, PT),
                         ("CFDP T1", ["repeated_data_differs"]))
        self.assertEqual(tiers.without_published({"cfdp": {"file_content_rejected": 1, "file_md5_bad": 1},
                                                  "packets": {"duplicate_packet": 1}}, CT, PT), ("packets T1", ["duplicate_packet"]))

    def test_only_the_catalogue_and_nothing(self):
        self.assertEqual(tiers.without_published({"cfdp": {"file_md5_bad": 1, "file_size_bad": 1, "legal_file": 1}, "packets": {}}, CT, PT),
                         (tiers.PUBLISHED, ["file_md5_bad", "file_size_bad"]))
        self.assertEqual(tiers.without_published({"cfdp": {}, "packets": {}}, CT, PT), (tiers.NOT_CAUGHT, []))


class ProductOk(unittest.TestCase):
    def test_a_delivered_piece_that_is_not_the_original_fails_the_run(self):
        row = {"name": "x.dat.part001", "attack": None, "meant": None, "decision": "deliver", "cfdp": {}, "packet_rules": {},
               "packets": 10, "md5_equal": True, "audit": 0, "errors": 0, "place": None}
        attacked = dict(row, name="x.dat.part002", attack="duplicate", decision="quarantine", place="packets T1")
        plan = {"x.dat.part002": ("duplicate", None)}
        self.assertTrue(bench.product_ok([row, attacked], [], plan, False))
        self.assertFalse(bench.product_ok([dict(row, md5_equal=False), attacked], [], plan, False))
        self.assertFalse(bench.product_ok([row, dict(attacked, decision="deliver")], [], plan, False))

    ROW = {"name": "x.dat.part001", "attack": None, "meant": None, "decision": "deliver", "cfdp": {}, "packet_rules": {},
           "packets": 10, "md5_equal": True, "audit": 0, "errors": 0, "place": None}

    def test_tiers_with_a_piece_attacked_by_hand(self):  # final review: the run failed although every attack was caught
        rows, plan = [self.ROW], {}
        for i, place in enumerate(tiers.PLACES):
            name = "x.dat.part%03d" % (i + 2)
            rows.append(dict(self.ROW, name=name, attack="a", meant=place, decision="quarantine", place=place))
            plan[name] = ("a", place)
        rows.append(dict(self.ROW, name="x.dat.part009", attack="duplicate", decision="quarantine", place="packets T1"))
        plan["x.dat.part009"] = ("duplicate", None)
        self.assertTrue(bench.product_ok(rows, [], plan, True))

    def test_a_late_attack_is_delivered_and_reported(self):   # final review: late_segment was "not caught", exit 1
        late = dict(self.ROW, name="x.dat.part002", attack="late_segment", cfdp={"pdu_after_decision": 1}, place="CFDP T0")
        plan = {"x.dat.part002": ("late_segment", None)}
        self.assertTrue(bench.product_ok([self.ROW, late], [], plan, False))
        self.assertFalse(bench.product_ok([self.ROW, dict(late, cfdp={})], [], plan, False))                  # not reported
        self.assertFalse(bench.product_ok([self.ROW, dict(late, decision="quarantine")], [], plan, False))     # kept back


class ProductPicture(unittest.TestCase):
    ROWS = [{"name": "f-vh-x.dat.part007", "source": "f-vh-x.dat", "channel": "vh", "offset": 100, "octets": 50, "packets": 3,
             "decision": "quarantine", "kept": None, "place": "CFDP T2", "first_rules": ["file_checksum_mismatch"],
             "span": {"count": 3, "first": 7, "last": 9, "first_utc": "2026-11-18 17:38:41.100", "last_utc": "2026-11-18 17:38:42.200"}},
            {"name": "f-vh-x.dat.part008", "source": "f-vh-x.dat", "channel": "vh", "offset": 150, "octets": 60, "packets": 4,
             "decision": "deliver", "kept": None, "place": None, "first_rules": [], "span": None}]
    PASSED = {"channels": {"vh": {"bursts": [
        {"no": 8, "swath": 12, "pieces": ["f-vh-x.dat.part007"], "state": "refused"},
        {"no": 9, "swath": 10, "pieces": ["f-vh-x.dat.part007", "f-vh-x.dat.part008"], "state": "refused"},
        {"no": 10, "swath": 11, "pieces": ["f-vh-x.dat.part008"], "state": "focused"}]}}}

    def test_pieces_json(self):
        j = bench.pieces_json(self.ROWS, {"f-vh-x.dat.part008": "/r/delivered/f-vh-x.dat.part008"}, "x.SAFE")
        self.assertEqual(j["product"], "x.SAFE")
        self.assertEqual([(p["name"], p["length"], p["path"], p["delivered"], p["label"]) for p in j["channels"]["vh"]["pieces"]],
                         [("f-vh-x.dat.part007", 50, None, False, "CFDP T2: file_checksum_mismatch"),
                          ("f-vh-x.dat.part008", 60, "/r/delivered/f-vh-x.dat.part008", True, None)])
        self.assertNotIn("file", j["channels"]["vh"])
        self.assertNotIn("offset", j["channels"]["vh"]["pieces"][0])

    def test_picture_table(self):
        self.assertEqual(bench.picture_table(self.ROWS, self.PASSED)[2:],
                         ["| VH | f-vh-x.dat.part007 | 7 to 9 | 2026-11-18 17:38:41.100 to 2026-11-18 17:38:42.200 | IW3 burst 8, IW1 burst 9 "
                          "| CFDP T2: file_checksum_mismatch |"])

    INFO = {"kind": "product", "name": "mini.SAFE", "piece": 1000, "segment": 1024, "copernicus": None}     # dataset.json

    def report(self, *args, **kw):          # product_report prints the report for whoever runs it: keep it out of the suite's output
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = bench.product_report(*args, **kw)
        return rc, out.getvalue()

    def test_the_report_is_written_when_the_picture_fails(self):   # final review: a 10-minute run's report was lost
        with tempfile.TemporaryDirectory() as d:
            rc, said = self.report(d, "t", self.INFO, [], [], 1.0, pic={"passed": None, "exit": 2, "dir": d})
            self.assertEqual(rc, 1)
            self.assertIn("Not made: `tools/s1image.py passed` failed (exit 2).", open(os.path.join(d, "report.md")).read())
            self.assertIn("Not made: `tools/s1image.py passed` failed (exit 2).", said)      # and whoever runs it sees it

    def test_the_picture_carries_the_copernicus_line(self):   # final review: the attribution was missing
        passed = {"channels": {}, "identical": [0, 0]}
        with tempfile.TemporaryDirectory() as d:
            self.report(d, "t", dict(self.INFO, name="S1D_IW_RAW__0SDV_20261118T173833_X.SAFE",
                                     copernicus="Contains modified Copernicus Sentinel data 2026."), [], [], 1.0,
                        pic={"passed": passed, "exit": 0, "dir": d})
            self.assertIn("Contains modified Copernicus Sentinel data 2026.", open(os.path.join(d, "report.md")).read())
            self.report(d, "t", self.INFO, [], [], 1.0, pic={"passed": passed, "exit": 0, "dir": d})
            self.assertNotIn("Copernicus", open(os.path.join(d, "report.md")).read())          # generated packets

    def test_detail_box(self):                           # final review: a bad --detail failed after every transfer
        self.assertEqual(bench.detail_box("1150,1480,2450,2180"), "1150,1480,2450,2180")
        for bad in ("1,2,3", "a,b,c,d", "10,10,5,20", "-1,0,5,5"):
            with self.assertRaises(argparse.ArgumentTypeError):
                bench.detail_box(bad)

    def test_picture_needs_its_modules(self):            # final review: --picture without numpy failed after every transfer
        bench.picture_modules(("json",))
        with self.assertRaises(SystemExit) as e:
            bench.picture_modules(("json", "no_such_module_for_the_picture"))
        self.assertIn("no_such_module_for_the_picture", str(e.exception))

    def test_picture_room(self):                         # final review: --picture keeps the delivered pieces until the end
        usage = collections.namedtuple("Usage", "total used free")
        ds = {"dir": "/d", "answers": [{"channel": "vv", "octets": 1 << 30}, {"channel": "vh", "octets": 1 << 30},
                                       {"channel": None, "octets": 5 << 30}]}
        bench.picture_room(ds, "/no/such/run", free=lambda p: usage(0, 0, 8 << 30))                # 2 GB kept, 6 GB left
        with self.assertRaises(SystemExit) as e:
            bench.picture_room(ds, "/no/such/run", free=lambda p: usage(0, 0, (8 << 30) - 1))
        self.assertRegex(str(e.exception), r"^--picture keeps the delivered pieces until the picture is made: needs 2\.0 GB, "
                                           r"8\.0 GB free: at least 6 GB must stay free$")

    def test_picture_note_says_what_the_colours_show(self):     # found by the real run: red and green strips, not black ones
        self.assertIn("A refused burst is blank in its own channel only: a refused VH burst shows the VV channel alone, in red, "
                      "and a refused VV burst the VH channel alone, in green.", bench.picture_note("passed-colour-1500.jpg"))
        self.assertNotIn("in red", bench.picture_note("passed-vv-1500.jpg"))


class RunsFromAnyFolder(unittest.TestCase):
    def test_bench_help_from_another_folder(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, os.path.join(ROOT, "mission-control", "bench.py"), "--help"],
                               cwd=d, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertIn("attacks", p.stdout)        # the subcommands are listed

    def test_recorded_from_another_folder(self):
        with tempfile.TemporaryDirectory() as d:
            p = subprocess.run([sys.executable, os.path.join(ROOT, "mission-control", "bench.py"), "recorded",
                                "--capture", os.path.join(ROOT, "annexa", "tests", "fixtures", "ion", "ion-12-packets.cfdp"),
                                "--cargo", os.path.join(ROOT, "annexa", "tests", "fixtures", "s1real", "excerpt-vv.dat"),
                                "--packets", "12", "--run-dir", os.path.join(d, "rec")],
                               cwd=d, capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("Wrong decisions", open(os.path.join(d, "rec", "report.md")).read())


BENCH = os.path.join(ROOT, "mission-control", "bench.py")
PREPARE = os.path.join(ROOT, "prepare", "prepare.py")


class RunDataset(unittest.TestCase):
    def test_run_refuses_incomplete_dataset(self):      # Review Focus 2: one plain line, before annexa runs
        with tempfile.TemporaryDirectory() as d:
            ds = os.path.join(d, "ds")
            dataset.write(ds, {"kind": "attacks"}, [("good", b"")], [{"key": "good"}], {}, {})
            os.remove(os.path.join(ds, "answers.json"))
            run = os.path.join(d, "run")
            p = subprocess.run([sys.executable, BENCH, "run", "--dataset", ds, "--run-dir", run], capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("missing answers.json", p.stderr)
            self.assertFalse(os.path.exists(os.path.join(run, "measure")))

    @staticmethod
    def small_dataset(ds, annot=None, published=("a.dat",)):
        """a dataset whose every file and entry is there; annexa would run it"""
        plan = {"files": {"a.dat": {"size": 0, "packet_settings": None}},
                "passes": {"passes/001.cfdp": {"files": ["a.dat"], "annot": annot}},
                "src": 1, "dst": 2, "max_file": 4 << 20, "max_transfers": 2, "policy": {}}
        dataset.write(ds, {"kind": "attacks"}, [("good", b"")], [{"key": "good"}], plan,
                      {"products": [{"name": n, "id": "test bed", "size": 0, "md5": "d41d8cd98f00b204e9800998ecf8427e"} for n in published]})

    def refused(self, ds, run, says):
        """bench.py run on ds into run, an earlier run of the bench: one plain line, exit 1, nothing in run deleted or
        added (annexa not run)"""
        os.makedirs(run, exist_ok=True)
        for f in (".bench-run", "report.json"):
            with open(os.path.join(run, f), "w") as o:
                o.write("{}")
        p = subprocess.run([sys.executable, BENCH, "run", "--dataset", ds, "--run-dir", run], capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(p.stderr.strip().splitlines(), [p.stderr.strip()], p.stderr)
        self.assertIn(says, p.stderr)
        self.assertEqual(sorted(os.listdir(run)), [".bench-run", "report.json"])

    def test_run_refuses_a_pass_without_its_published_entry(self):   # final review: load() missed these
        with tempfile.TemporaryDirectory() as d:
            ds = os.path.join(d, "ds")
            self.small_dataset(ds, published=())
            self.refused(ds, os.path.join(d, "run"), "%s: published.json has no entry for a.dat" % ds)

    def test_run_refuses_a_missing_annotation_file(self):
        with tempfile.TemporaryDirectory() as d:
            ds = os.path.join(d, "ds")
            self.small_dataset(ds, annot="inputs/annot.dat")
            self.refused(ds, os.path.join(d, "run"), "%s: missing inputs/annot.dat" % ds)

    def test_run_refuses_corrupt_json(self):
        with tempfile.TemporaryDirectory() as d:
            ds = os.path.join(d, "ds")
            self.small_dataset(ds)
            with open(os.path.join(ds, "answers.json"), "w") as f:
                f.write("[{")
            self.refused(ds, os.path.join(d, "run"), "%s: answers.json is not valid JSON" % ds)

    def test_run_refuses_a_pass_plan_without_its_keys(self):
        with tempfile.TemporaryDirectory() as d:
            ds = os.path.join(d, "ds")
            self.small_dataset(ds)
            with open(os.path.join(ds, "pass-plan.json")) as f:
                plan = json.load(f)
            del plan["max_file"]
            with open(os.path.join(ds, "pass-plan.json"), "w") as f:
                json.dump(plan, f)
            self.refused(ds, os.path.join(d, "run"), "%s: pass-plan.json has no max_file" % ds)

    def test_run_refuses_an_earlier_run_without_the_marker(self):     # final review (ruling): only the bench's own folders
        with tempfile.TemporaryDirectory() as d:
            ds, run = os.path.join(d, "ds"), os.path.join(d, "old")
            self.small_dataset(ds)
            os.makedirs(os.path.join(run, "uplink-measure"))
            with open(os.path.join(run, "report.json"), "w") as f:
                f.write("{}")
            p = subprocess.run([sys.executable, BENCH, "run", "--dataset", ds, "--run-dir", run], capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(len(p.stderr.strip().splitlines()), 1, p.stderr)
            self.assertIn("not a run folder", p.stderr)
            self.assertEqual(sorted(os.listdir(run)), ["report.json", "uplink-measure"])

    def test_clear_run_keeps_the_wrappers_dataset(self):
        with tempfile.TemporaryDirectory() as d:
            run = os.path.join(d, "R")
            self.small_dataset(os.path.join(run, "dataset"))
            bench.clear_run(run, os.path.join(run, "dataset"))         # a wrapper's: RUN holds only RUN/dataset
            self.assertEqual(sorted(os.listdir(run)), [".bench-run", "dataset"])
            os.makedirs(os.path.join(run, "measure", "good"))           # what a run leaves
            with open(os.path.join(run, "report.json"), "w") as f:
                f.write("{}")
            before = tree(os.path.join(run, "dataset"))
            bench.clear_run(run, os.path.join(run, "dataset"))
            self.assertEqual(sorted(os.listdir(run)), [".bench-run", "dataset"])
            self.assertEqual(tree(os.path.join(run, "dataset")), before)
            new = os.path.join(d, "new")
            bench.clear_run(new, os.path.join(run, "dataset"))           # a new folder gets the marker
            self.assertEqual(os.listdir(new), [".bench-run"])

    def test_run_refuses_foreign_run_dir(self):          # fix round 1: run deleted whatever the folder held
        with tempfile.TemporaryDirectory() as d:
            ds, run = os.path.join(d, "ds"), os.path.join(d, "mine")
            self.small_dataset(ds)
            os.makedirs(run)
            open(os.path.join(run, "notes.txt"), "w").write("keep me")
            p = subprocess.run([sys.executable, BENCH, "run", "--dataset", ds, "--run-dir", run], capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(len(p.stderr.strip().splitlines()), 1, p.stderr)
            self.assertIn("not a run folder", p.stderr)
            self.assertEqual(os.listdir(run), ["notes.txt"])

    def test_run_refuses_dataset_inside_run_dir(self):   # fix round 1: only RUN/dataset may lie inside RUN
        with tempfile.TemporaryDirectory() as d:
            run = os.path.join(d, "R")
            ds = os.path.join(run, "x", "dataset")
            self.small_dataset(ds)
            open(os.path.join(run, "report.json"), "w").write("{}")       # it looks like an earlier run
            open(os.path.join(run, "x", "evidence.txt"), "w").write("keep me")
            before = sorted(os.path.relpath(os.path.join(b, f), run) for b, _, fs in os.walk(run) for f in fs)
            p = subprocess.run([sys.executable, BENCH, "run", "--dataset", ds, "--run-dir", run], capture_output=True, text=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("inside the run folder", p.stderr)
            self.assertEqual(sorted(os.path.relpath(os.path.join(b, f), run) for b, _, fs in os.walk(run) for f in fs), before)

    def test_wrapper_equals_run(self):
        with tempfile.TemporaryDirectory() as d:
            a, ds, b = (os.path.join(d, x) for x in ("A", "D", "B"))
            for cmd in ([BENCH, "attacks", "--packets", "700", "--small", "--run-dir", a],
                        [PREPARE, "attacks", "--packets", "700", "--small", "--out", ds],
                        [BENCH, "run", "--dataset", ds, "--run-dir", b]):
                p = subprocess.run([sys.executable] + cmd, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, " ".join(cmd) + "\n" + p.stdout[-2000:] + p.stderr[-2000:])
            ra = open(os.path.join(a, "report.md")).read().replace(a, "RUN").splitlines()
            rb = open(os.path.join(b, "report.md")).read().replace(b, "RUN").splitlines()
            self.assertEqual(ra, rb)
            self.assertIn("ION's PDUs: 32 of 32 attacks named by the rule written for them; wrong decisions 0; false alarms 0.", ra)


MINI = "S1D_IW_RAW__0SDV_20261118T173833_MINI.SAFE"


@unittest.skipUnless(all(importlib.util.find_spec(m) for m in ("numpy", "scipy", "PIL")), "the picture needs numpy, scipy and Pillow")
class PictureWithoutSafe(unittest.TestCase):
    def run_ok(self, *cmd):
        p = subprocess.run([sys.executable] + list(cmd), capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, " ".join(cmd) + "\n" + p.stdout[-3000:] + p.stderr[-3000:])
        return p

    def test_picture_without_safe(self):                # Review Focus 5: the picture from the dataset and the delivered files alone
        with tempfile.TemporaryDirectory() as d:
            safe = os.path.join(d, MINI)
            mini_safe.make(safe, 5)                     # one burst of 240 pulses, over 13 pieces
            ds, bad = os.path.join(d, "D"), os.path.join(d, "other", "Dbad")     # a product's datasets share no piece: not siblings
            self.run_ok(PREPARE, "product", "--safe", safe, "--piece", "300000", "--picture", "--out", ds)
            self.run_ok(PREPARE, "product", "--safe", safe, "--piece", "300000", "--attack", "mini-vv.dat.part004=rewrite_after",
                        "--picture", "--out", bad)
            for f in ("bursts.json", "picture.json", "picture-vv.png"):
                self.assertTrue(os.path.isfile(os.path.join(ds, "inputs", "reference", f)), f)
            os.rename(safe, safe + ".away")             # the .SAFE folder is gone
            run = os.path.join(d, "R")
            self.run_ok(BENCH, "run", "--dataset", ds, "--run-dir", run, "--picture")
            passed = json.load(open(os.path.join(run, "picture", "passed.json")))
            self.assertEqual(passed["identical"], [1, 1])
            self.assertEqual([(b["state"], b["identical"]) for b in passed["channels"]["vv"]["bursts"]], [("focused", True)])
            for f in ("original-vv.png", "passed-vv.png", "passed-vv-1500.jpg"):
                self.assertTrue(os.path.isfile(os.path.join(run, "picture", f)), f)
            self.assertFalse(os.path.exists(os.path.join(run, "delivered")))         # removed once the picture is made
            self.assertIn("Bursts identical to the picture of the original pieces: 1 of 1.", open(os.path.join(run, "report.md")).read())
            run = os.path.join(d, "Rbad")               # a refused piece: its burst is refused and marked
            self.run_ok(BENCH, "run", "--dataset", bad, "--run-dir", run, "--picture")
            passed = json.load(open(os.path.join(run, "picture", "passed.json")))
            self.assertEqual(passed["identical"], [0, 0])
            b = passed["channels"]["vv"]["bursts"][0]
            self.assertEqual((b["state"], b["label"]), ("refused", "CFDP T1: repeated_data_differs"))
            self.assertIn("mini-vv.dat.part004", b["pieces"])
            self.assertIsNotNone(b["box"])
            self.assertFalse(os.path.exists(os.path.join(run, "delivered")))


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    print("test_bench: all passed (%d tests)" % result.testsRun)
