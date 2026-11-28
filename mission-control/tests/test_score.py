#!/usr/bin/env python3
"""The scoring of a live pass (mission-control/score.py). Standard library only:

  python3 mission-control/tests/test_score.py
"""
import errno
import json
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
import score  # noqa: E402
import tiers  # noqa: E402

CT = tiers.rule_tiers(os.path.join(ROOT, "annexa/constraints/cfdp/gate-cfdp-v2.json"))
PT = tiers.rule_tiers(os.path.join(ROOT, "annexa/constraints/s1/gate-s1-v1.json"))
SAMPLE = os.path.join(ROOT, "datasets/sample")
ANSWERS = {a["key"]: a for a in json.load(open(os.path.join(SAMPLE, "answers.json")))}
PUBLISHED = json.load(open(os.path.join(SAMPLE, "published.json")))
BASE = os.path.join(ROOT, "build/tmp/score")


def view(key):
    return score.answer_view(ANSWERS[key], PUBLISHED)


def delta(rules=None, decision="deliver", packets=None):
    files = [{"name": "x", "decision": decision}] if decision else []
    return {"cfdp": rules or {}, "packets": packets or {}, "files": files, "pdus": 104, "forwarded": 104, "closed": len(files),
            "delivered": int(decision == "deliver"), "quarantined": int(decision == "quarantine"), "kept": int(decision == "kept")}


def events(v, md5=None, written=True):
    if not written:
        return []
    return [{"event": "file", "t": 1.0, "name": v["file"], "md5": md5 or v["md5"], "path": "out/" + v["file"]}]


def write(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    json.dump(doc, open(path, "w"))


class T(unittest.TestCase):
    def setUp(self):
        score._SEEN.clear()                                    # the tests reuse their records folders

    def test_expectation(self):
        self.assertEqual(score.expectation(view("good")), "deliver")
        self.assertEqual(score.expectation(view("late_segment")), "deliver")
        self.assertEqual(score.expectation(view("forged_first")), "keep back")
        self.assertEqual(ANSWERS["payload_changed"]["expect"], ["file_md5_bad"])
        self.assertEqual(score.expectation(view("payload_changed")), "either")
        legal = score.answer_view({"key": "piece-1", "name": "piece-1", "attack": None, "md5": "ab"}, None)
        self.assertEqual((legal["attack"], legal["expect"], legal["md5"]), (None, [], "ab"))
        self.assertEqual(score.expectation(legal), "deliver")
        md5 = score.answer_view({"key": "piece-3", "name": "piece-3", "attack": "payload_changed", "expect": ["file_md5_bad"],
                                 "md5": "ab"}, None)
        self.assertEqual(score.expectation(md5), "either")                     # a product answer, as prepare.py writes it
        hit = score.answer_view({"key": "piece-2", "name": "piece-2", "attack": "forged_first", "md5": "ab"}, None)
        self.assertEqual(score.expectation(hit), "keep back")

    def test_legal_as_expected(self):
        v = view("good")
        self.assertIsNone(v["attack"])
        r = score.row(v, delta(), events(v), CT, PT)
        self.assertEqual((r["verdict"], r["ok"], r["decision"]), ("as expected", True, "deliver"))
        self.assertTrue(r["received"]["equal"])

    def test_legal_with_a_rule_is_a_false_alarm(self):
        v = view("good")
        r = score.row(v, delta({"repeated_data_differs": 1}), events(v), CT, PT)
        self.assertTrue(r["verdict"].startswith("unexpected"))
        self.assertFalse(r["ok"])
        t = score.totals([r], 1, 1, 1, 1)
        self.assertEqual((t["false_alarms"], t["unexpected"], t["ok"]), (1, 1, False))

    def test_attack_kept_back(self):
        v = view("forged_first")
        r = score.row(v, delta({"repeated_data_differs": 1}, "quarantine"), events(v, written=False), CT, PT)
        self.assertEqual((r["place"], r["first_rules"]), ("CFDP T1", ["repeated_data_differs"]))
        self.assertEqual((r["verdict"], r["ok"], r["received"]["files"]), ("as expected", True, []))
        self.assertEqual(r["rules"], [["CFDP T1", "repeated_data_differs", 1]])

    def test_attack_delivered_is_unexpected(self):
        v = view("forged_first")
        r = score.row(v, delta({"repeated_data_differs": 1}, "deliver"), events(v), CT, PT)
        self.assertFalse(r["ok"])
        self.assertTrue(r["verdict"].startswith("unexpected"))

    def test_kept_back_but_received_is_unexpected(self):
        v = view("forged_first")
        r = score.row(v, delta({"repeated_data_differs": 1}, "quarantine"), events(v), CT, PT)
        self.assertFalse(r["ok"])
        self.assertTrue(r["verdict"].startswith("unexpected"))

    def test_either_delivered_is_missed_not_failed(self):
        v = view("payload_changed")
        r = score.row(v, delta(), events(v, md5="0" * 32), CT, PT)
        self.assertEqual((r["verdict"], r["ok"]), ("missed: only the published MD5 sees it", True))
        t = score.totals([r], 1, 1, 1, 1)
        self.assertEqual((t["attacks"], t["attacks_caught"], t["md5_only_missed"], t["unexpected"], t["ok"]), (1, 0, 1, 0, True))
        k = score.row(v, delta({"file_md5_bad": 1}, "quarantine"), events(v, written=False), CT, PT)
        self.assertEqual((k["verdict"], k["ok"]), ("as expected", True))

    def test_late_delivered_with_rule(self):
        v = view("late_segment")
        self.assertTrue(v["late"])
        r = score.row(v, delta({"pdu_after_decision": 1}), events(v), CT, PT)
        self.assertEqual((r["verdict"], r["ok"]), ("as expected", True))
        wrong = score.row(v, delta({"pdu_after_decision": 1}), events(v, md5="0" * 32), CT, PT)
        self.assertFalse(wrong["ok"])
        t = score.totals([r], 1, 1, 1, 1)
        self.assertEqual((t["attacks"], t["attacks_caught"], t["false_alarms"]), (1, 1, 0))

    def test_lost_datagrams_fail_the_pass(self):
        v = view("good")
        r = score.row(v, delta(), events(v), CT, PT)
        t = score.totals([r], 103, 102, 100, 100)
        self.assertEqual((t["lost_to_annexa"], t["lost_to_ground"], t["ok"]), (1, 0, False))
        self.assertFalse(score.totals([r], 103, 103, 100, 99)["ok"])
        self.assertTrue(score.totals([r], 103, 103, 100, 100)["ok"])

    def test_capture_delta(self):
        shutil.rmtree(BASE, ignore_errors=True)
        rec = os.path.join(BASE, "records")
        self.assertEqual(score.snapshot(rec), {"summary": None, "content": []})
        f1 = {"name": "a", "decision": "deliver"}
        f2 = {"name": "b", "decision": "quarantine"}
        write(os.path.join(rec, "gate/summary.json"), {"pdus": 10, "forwarded_pdus": 10, "rules": {"legal_file": 1}, "files": [f1],
                                                  "transfers": 1, "transfers_listed": 1, "transfers_refused": 2, "delivered": 1, "quarantined": 0, "kept": 0})
        write(os.path.join(rec, "content/1/gate/summary.json"), {"rules": {"old_rule": 5}})
        before = score.snapshot(rec)
        self.assertEqual(before["content"], ["1"])
        write(os.path.join(rec, "gate/summary.json"),
              {"pdus": 15, "forwarded_pdus": 10, "rules": {"legal_file": 1, "repeated_data_differs": 2}, "files": [f1, f2],
               "transfers": 2, "transfers_listed": 2, "transfers_refused": 3, "delivered": 1, "quarantined": 1, "kept": 0})
        write(os.path.join(rec, "content/2/gate/summary.json"), {"rules": {"packet_rule": 3}})
        d = score.capture_delta(before, score.snapshot(rec), rec)
        self.assertEqual(d, {"cfdp": {"repeated_data_differs": 2}, "packets": {"packet_rule": 3}, "files": [f2],
                             "pdus": 5, "forwarded": 0, "closed": 1,
                             "delivered": 0, "quarantined": 1, "kept": 0, "opened": 1, "refused": 1})
        first = score.capture_delta({"summary": None, "content": []}, before, rec)
        self.assertEqual((first["cfdp"], first["packets"], first["pdus"]), ({"legal_file": 1}, {"old_rule": 5}, 10))
        self.assertEqual((first["opened"], first["refused"]), (1, 2))

    def test_summary_missing_for_a_moment(self):
        # annexa renames each new summary over the last; through a Docker Desktop bind mount another container can
        # see that moment as no file at all. A summary seen once is read again, not taken as none (which ended a pass)
        shutil.rmtree(BASE, ignore_errors=True)
        rec = os.path.join(BASE, "records-moment")
        self.assertIsNone(score.snapshot(rec)["summary"])         # none yet: annexa has decided nothing
        write(os.path.join(rec, "gate/summary.json"), {"pdus": 10})
        self.assertEqual(score.snapshot(rec)["summary"], {"pdus": 10})
        real, misses = open, []

        def flaky(path, *a, **kw):
            if path.endswith("summary.json") and len(misses) < 3:
                misses.append(path)
                raise FileNotFoundError(2, "No such file or directory", path)
            return real(path, *a, **kw)

        score.open = flaky
        try:
            self.assertEqual(score.snapshot(rec)["summary"], {"pdus": 10})
        finally:
            del score.open
        self.assertEqual(len(misses), 3)

    def test_summary_unreadable_for_a_moment(self):
        # the same rename can also come back as an I/O error (EIO), which ended two live product passes
        shutil.rmtree(BASE, ignore_errors=True)
        rec = os.path.join(BASE, "records-eio")
        write(os.path.join(rec, "gate/summary.json"), {"pdus": 7})
        self.assertEqual(score.snapshot(rec)["summary"], {"pdus": 7})
        real, misses = open, []

        def flaky(path, *a, **kw):
            if path.endswith("summary.json") and len(misses) < 3:
                misses.append(path)
                raise OSError(errno.EIO, "Input/output error", path)
            return real(path, *a, **kw)

        score.open = flaky
        try:
            self.assertEqual(score.snapshot(rec)["summary"], {"pdus": 7})
        finally:
            del score.open
        self.assertEqual(len(misses), 3)

    def test_beyond_the_32_file_cap(self):
        """the gate lists at most 32 files, but its counters go on: the 40th capture is scored from the counters"""
        shutil.rmtree(BASE, ignore_errors=True)
        rec = os.path.join(BASE, "records")
        listed = [{"name": "f%d" % i, "decision": "deliver"} for i in range(32)]
        base = {"pdus": 0, "forwarded_pdus": 0, "rules": {}, "files": listed, "transfers_listed": 32}
        write(os.path.join(rec, "gate/summary.json"), dict(base, transfers=39, delivered=39, quarantined=0, kept=0))
        before = score.snapshot(rec)
        write(os.path.join(rec, "gate/summary.json"), dict(base, transfers=40, delivered=40, quarantined=0, kept=0))
        d = score.capture_delta(before, score.snapshot(rec), rec)
        self.assertEqual((d["files"], d["closed"], d["delivered"]), ([], 1, 1))
        v = view("good")
        r = score.row(v, d, events(v), CT, PT)
        self.assertEqual((r["decision"], r["verdict"], r["ok"]), ("deliver", "as expected", True))
        write(os.path.join(rec, "gate/summary.json"), dict(base, transfers=41, delivered=40, quarantined=1, kept=0,
                                                           rules={"repeated_data_differs": 1}))
        d2 = score.capture_delta(score.snapshot(rec), score.snapshot(rec), rec)
        self.assertEqual(d2["closed"], 0)
        d3 = score.capture_delta({"summary": dict(base, transfers=40, delivered=40, quarantined=0, kept=0), "content": []},
                                 score.snapshot(rec), rec)
        self.assertEqual((d3["files"], d3["quarantined"], d3["closed"]), ([], 1, 1))
        a = view("forged_first")
        k = score.row(a, d3, events(a, written=False), CT, PT)
        self.assertEqual((k["decision"], k["verdict"], k["ok"]), ("quarantine", "as expected", True))
        t = score.totals([r, k], 2, 2, 2, 2)
        self.assertEqual((t["delivered"], t["kept_back"]), (1, 1))

    def test_two_files_one_written(self):
        v = view("good_two_transfers")
        d = delta()
        d.update(files=[{"name": "a", "decision": "deliver"}, {"name": "b", "decision": "deliver"}], closed=2, delivered=2)
        r = score.row(v, d, events(v), CT, PT)
        self.assertFalse(r["ok"])
        self.assertTrue(r["verdict"].startswith("unexpected"))
        two = events(v) + [{"event": "file", "t": 2.0, "name": "second.dat", "md5": "ab", "path": "out/second.dat"}]
        v["md5s"]["second.dat"] = "ab"
        self.assertTrue(score.row(v, d, two, CT, PT)["ok"])

    def test_nothing_decided_is_not_kept_back(self):
        v = view("forged_first")
        d = delta({"repeated_data_differs": 1}, None)
        d.update(delivered=0, quarantined=0, kept=0)
        r = score.row(v, d, events(v, written=False), CT, PT)
        self.assertEqual((r["decision"], r["ok"]), ("none", False))

    def test_two_file_capture_needs_both_transfers(self):
        v = view("good_two_transfers")
        self.assertEqual((v["transfers"], view("good")["transfers"]), (2, 1))
        two = events(v) + [{"event": "file", "t": 2.0, "name": "second.dat", "md5": "ab", "path": "out/second.dat"}]
        v["md5s"]["second.dat"] = "ab"
        d = delta()                                    # one transfer decided: the other is open or was never made
        self.assertFalse(score.row(v, d, two, CT, PT)["ok"])
        d.update(files=[{"name": "a", "decision": "deliver"}] * 2, closed=2, delivered=2, opened=2)
        self.assertTrue(score.row(v, d, two, CT, PT)["ok"])

    def test_open_or_refused_transfer_is_unexpected(self):
        v = view("good")
        d = delta()
        d["opened"] = 2                                # one delivered, one still open
        self.assertFalse(score.row(v, d, events(v), CT, PT)["ok"])
        d = delta()
        d["refused"] = 1                               # one refused a slot
        r = score.row(v, d, events(v), CT, PT)
        self.assertTrue(r["verdict"].startswith("unexpected") and "refused" in r["verdict"])

    def test_delivered_file_must_be_the_answers_file(self):
        v = view("good")
        v["md5s"]["second.dat"] = "ab"
        other = [{"event": "file", "t": 1.0, "name": "second.dat", "md5": "ab", "path": "out/second.dat"}]
        self.assertFalse(score.row(v, delta(), other, CT, PT)["ok"])

    def test_report_labels_count_transfers(self):
        v = view("good")
        md = score.report_md({"id": "p", "dataset": "s"}, [score.row(v, delta(), events(v), CT, PT)],
                             score.totals([score.row(v, delta(), events(v), CT, PT)], 1, 1, 1, 1))
        self.assertIn("transfers delivered", md)
        self.assertIn("transfers kept back", md)
        self.assertNotIn("captures delivered", md)

    def test_every_attack_has_a_cwe(self):
        # every attack prepare/ can make, and every one in the sample (its ION set included), names a weakness
        sys.path.insert(0, os.path.join(ROOT, "prepare"))
        import sets
        packet, cfdp = sets.attack_names()
        names = set(packet) | set(cfdp)
        for f in ("answers.json", "ion/answers.json"):
            names |= {a["key"] for a in json.load(open(os.path.join(SAMPLE, f))) if a.get("bad")}
        names |= {a for _, _, a, _ in sets.TIER_ATTACKS}
        self.assertEqual(sorted(names - set(score.CWE["attacks"])), [])
        used = {c for ids in score.CWE["attacks"].values() for c in ids}
        self.assertEqual(sorted(used - set(score.CWE["names"])), [])     # every CWE named
        self.assertEqual(sorted(set(score.CWE["names"]) - used), [])     # and every name used
        for c in used:
            self.assertRegex(c, r"^CWE-[1-9][0-9]*$")

    def test_row_names_its_cwe(self):
        v = view("eof_checksum_wrong")
        r = score.row(v, delta({"file_checksum_mismatch": 1}, "quarantine"), events(v, written=False), CT, PT)
        self.assertEqual(r["cwe"], [{"id": "CWE-354", "name": "Improper Validation of Integrity Check Value",
                                     "url": "https://cwe.mitre.org/data/definitions/354.html"}])
        g = view("good")
        self.assertEqual(score.row(g, delta(), events(g), CT, PT)["cwe"], [])
        t = score.totals([r], 1, 1, 1, 1)
        md = score.report_md({"id": "p8", "dataset": "sample"}, [r], t)
        self.assertIn("CWE-354 Improper Validation of Integrity Check Value (eof_checksum_wrong)", md)

    def test_report_credit_line(self):
        v = view("good")
        r = score.row(v, delta(), events(v), CT, PT)
        t = score.totals([r], 1, 1, 1, 1)
        line = "Contains modified Copernicus Sentinel data 2026."
        md = score.report_md({"id": "p7", "dataset": "sample", "copernicus": True}, [r], t)
        self.assertTrue(md.startswith("# Pass p7\n"))
        self.assertTrue(md.rstrip().endswith(line))
        self.assertNotIn(line, score.report_md({"id": "p7", "dataset": "sample", "copernicus": None}, [r], t))


def scored(name, score_, threshold=64.4):
    return {"name": name, "scored": True, "reason": None, "score": score_, "threshold": threshold,
            "anomalous": score_ > threshold, "top_packets": [[100, score_]], "packets": 2000}


def unscored(name, reason="another data take"):
    return {"name": name, "scored": False, "reason": reason, "score": None, "threshold": 64.4, "anomalous": False,
            "top_packets": [], "packets": 0}


class Notes(unittest.TestCase):
    """the plain-language reason of each rule: the comment above it in the package's tier files"""

    def test_rule_notes(self):
        notes = tiers.rule_notes(os.path.join(ROOT, "annexa/constraints/cfdp/gate-cfdp-v2.json"))
        self.assertTrue(notes["repeated_data_differs"].startswith("Two versions of the same octets were sent."))
        self.assertIn("(4.6.1.2.7 a)", notes["repeated_data_differs"])
        self.assertEqual(notes["wrong_destination"], notes["wrong_source"])        # one comment for two rules
        self.assertTrue(notes["wrong_destination"].startswith("not from the entity, or not for the entity"))
        self.assertNotIn("T1 rules", notes["repeated_data_differs"])                 # the file header is not a note
        self.assertEqual(set(notes) - set(CT), set())                                # only rules of the package
        packets = tiers.rule_notes(os.path.join(ROOT, "annexa/constraints/s1/gate-s1-v1.json"))
        self.assertTrue(packets)
        self.assertTrue(all(isinstance(v, str) and v for v in packets.values()))

    def test_row_carries_reasons(self):
        v = view("forged_first")
        notes = {"repeated_data_differs": "Two versions of the same octets were sent."}
        r = score.row(v, delta({"repeated_data_differs": 2}, "quarantine"), events(v, written=False), CT, PT,
                      notes=notes)
        self.assertEqual(r["reasons"], [{"place": "CFDP T1", "rule": "repeated_data_differs", "hits": 2, "kind": "P",
                                         "note": "Two versions of the same octets were sent."}])
        r = score.row(view("good"), delta(), events(view("good")), CT, PT)
        self.assertEqual(r["reasons"], [])


class Neural(unittest.TestCase):
    def setUp(self):
        score._SEEN.clear()

    def legal(self, mode, s=300.0):
        v = view("good")
        return score.row(v, delta(), events(v), CT, PT, neural=[scored(v["file"], s)], mode=mode)

    def test_fuse(self):
        self.assertEqual(score.fuse(False, False, True, "report"), ("deliver", None))
        self.assertEqual(score.fuse(True, True, True, "report"), ("keep back", "rules"))
        self.assertEqual(score.fuse(False, False, True, "either"), ("keep back", "neural"))
        self.assertEqual(score.fuse(True, True, True, "either"), ("keep back", "both"))
        self.assertEqual(score.fuse(False, False, True, "both"), ("deliver", None))
        self.assertEqual(score.fuse(False, True, True, "both"), ("keep back", "neural"))
        self.assertEqual(score.fuse(False, False, False, "either"), ("deliver", None))
        with self.assertRaises(ValueError):
            score.fuse(False, False, True, "x")

    def test_report_mode_shows_the_alarm_only(self):
        r = self.legal("report")
        self.assertEqual((r["verdict"], r["ok"], r["fused"], r["kept_by"], r["neural_alarm"]),
                         ("as expected", True, "deliver", None, True))
        t = score.totals([r], 1, 1, 1, 1, mode="report")
        self.assertEqual((t["neural_alarms"], t["false_alarms"], t["kept_by_neural"], t["neural_scored"], t["ok"]),
                         (1, 0, 0, 1, True))

    def test_either_mode_makes_the_alarm_a_false_alarm(self):
        r = self.legal("either")
        self.assertEqual((r["fused"], r["kept_by"], r["ok"]), ("keep back", "neural", False))
        self.assertEqual(r["verdict"], "unexpected: a legal file kept back by the neural check")
        t = score.totals([r], 1, 1, 1, 1, mode="either")
        self.assertEqual((t["false_alarms"], t["kept_by_neural"], t["mode"], t["ok"]), (1, 1, "either", False))

    def test_both_mode_needs_a_rule(self):
        r = self.legal("both")
        self.assertEqual((r["fused"], r["kept_by"], r["ok"]), ("deliver", None, True))
        v = view("late_segment")
        r = score.row(v, delta({"repeated_data_differs": 1}), events(v), CT, PT, neural=[scored(v["file"], 300.0)],
                      mode="both")
        self.assertEqual((r["fused"], r["kept_by"]), ("keep back", "neural"))

    def test_attack_kept_by_rules_in_every_mode(self):
        v = view("forged_first")
        for mode in score.MODES:
            r = score.row(v, delta({"repeated_data_differs": 1}, "quarantine"), events(v, written=False), CT, PT,
                          neural=[], mode=mode)
            self.assertEqual((r["verdict"], r["fused"], r["kept_by"]), ("as expected", "keep back", "rules"), mode)
            t = score.totals([r], 1, 1, 1, 1, mode=mode)
            self.assertEqual((t["kept_by_rules"], t["kept_by_neural"]), (1, 0))

    def test_md5_only_attack(self):
        v = view("payload_changed")
        ev = events(v, md5="0" * 32)
        r = score.row(v, delta(), ev, CT, PT, neural=[scored(v["file"], 331.1)], mode="either")
        self.assertEqual((r["verdict"], r["ok"], r["kept_by"]), ("as expected", True, "neural"))
        r = score.row(v, delta(), ev, CT, PT, neural=[scored(v["file"], 331.1)], mode="report")
        self.assertEqual((r["verdict"], r["ok"]), (score.ALARM_ONLY, True))      # the alarm is reported, not acted on
        t = score.totals([r], 1, 1, 1, 1)
        self.assertEqual((t["md5_only_missed"], t["missed_by_both"]), (1, 0))
        r = score.row(v, delta(), ev, CT, PT, neural=[scored(v["file"], 3.0)], mode="report")
        self.assertEqual((r["verdict"], r["ok"]), (score.MISSED_BOTH, True))
        t = score.totals([r], 1, 1, 1, 1)
        self.assertEqual((t["md5_only_missed"], t["missed_by_both"]), (1, 1))
        r = score.row(v, delta(), ev, CT, PT, neural=[unscored(v["file"])], mode="either")
        self.assertEqual(r["verdict"], score.MISSED)

    def test_a_late_attack_kept_by_neural_counts_as_a_false_alarm(self):
        v = view("late_segment")
        r = score.row(v, delta({"repeated_data_differs": 1}), events(v), CT, PT, neural=[scored(v["file"], 300.0)],
                      mode="either")
        self.assertFalse(r["ok"])
        t = score.totals([r], 1, 1, 1, 1, mode="either")
        self.assertEqual((t["false_alarms"], t["neural_alarms"], t["unexpected"]), (1, 1, 1))

    def test_an_attack_annexa_delivered_kept_back_by_neural_is_caught(self):
        v = view("forged_first")
        r = score.row(v, delta(), events(v), CT, PT, neural=[scored(v["file"], 300.0)], mode="either")
        self.assertEqual((r["verdict"], r["ok"], r["kept_by"]), ("as expected", True, "neural"))
        r = score.row(v, delta(), events(v), CT, PT, neural=[scored(v["file"], 300.0)], mode="report")
        self.assertFalse(r["ok"])

    def test_unscored_files_change_nothing(self):
        v = view("good")
        r = score.row(v, delta(), events(v), CT, PT, neural=[unscored(v["file"])], mode="either")
        self.assertEqual((r["verdict"], r["fused"], r["neural_alarm"]), ("as expected", "deliver", False))

    def test_report_columns(self):
        r = self.legal("either")
        t = score.totals([r], 1, 1, 1, 1, mode="either")
        md = score.report_md({"id": "p", "dataset": "product"}, [r], t)
        self.assertIn("| annexa | neural | combined |", md)
        self.assertIn("300 / 64.4 alarm", md)
        self.assertIn("keep back (neural)", md)
        self.assertIn("| kept back by the neural check | 1 |", md)
        self.assertIn("either: kept back when annexa or the neural check flags it", md)
        self.assertEqual(score.neural_text([unscored("x", "not measurement data")]), "not scored: not measurement data")


if __name__ == "__main__":
    r = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (T, Notes, Neural)]))
    if not r.wasSuccessful():
        for _, tb in r.failures + r.errors:
            print(tb)
        sys.exit(1)
    print("test_score: all passed (%d tests)" % r.testsRun)
