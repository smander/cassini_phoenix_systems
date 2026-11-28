#!/usr/bin/env python3
"""The packet inspector of the log (mission-control/packets.py). Standard library only:

  python3 mission-control/tests/test_packets.py
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import packets  # noqa: E402
import s1packets  # noqa: E402


def stream(n=60):
    pk, _ = s1packets.stream(n, 1, small=True)
    return pk, b"".join(pk)


class T(unittest.TestCase):
    def test_index_and_fields(self):
        pk, data = stream()
        spans, whole = packets.index(data)
        self.assertTrue(whole)
        self.assertEqual(len(spans), 60)
        self.assertEqual(spans[1][0], len(pk[0]))
        f = packets.fields(pk[3])
        self.assertEqual(f["seq_count"], int.from_bytes(pk[3][2:4], "big") & 0x3FFF)
        self.assertEqual(f["time"], s1packets.utc(pk[3]))
        self.assertEqual(f["data_take"], int.from_bytes(pk[3][16:20], "big"))
        self.assertEqual(f["length"], len(pk[3]))
        self.assertEqual(f["swath"], pk[3][64])
        self.assertEqual(f["word_index"], pk[3][26])
        self.assertEqual(set(f) >= {"pri_count", "space_packet_count", "baq_mode", "signal_type", "ecc", "rank",
                                    "pri", "swst", "swl", "nq", "word"}, True)

    def test_stops_at_junk(self):
        pk, data = stream()
        spans, whole = packets.index(data[:len(pk[0]) * 2] + b"junk" * 40)
        self.assertEqual((len(spans), whole), (2, False))
        self.assertEqual(packets.index(b""), ([], True))

    def test_payload_changed_is_found_against_the_original(self):
        pk, data = stream(700)
        at = s1packets.attacks(pk, 1, True)
        bad = b"".join(at["payload_changed"][0])
        good = b"".join(at["good"][0])
        r = packets.inspect(bad, good, at=[5])
        self.assertTrue(r["compared"])
        self.assertEqual(len(r["changed"]), 1)                   # one packet differs
        i = r["changed"][0]
        shown = {p["index"]: p for p in r["packets"]}
        self.assertIn(i, shown)
        self.assertIn(5, shown)
        self.assertEqual(shown[5]["why"], ["asked"])
        ch = shown[i]["changes"]
        self.assertTrue(ch and all(c["received"] != c["original"] for c in ch))
        self.assertTrue(all(c["offset"] >= packets.HDR for c in ch))   # the attack keeps every header intact
        w = shown[i]["window"]
        self.assertEqual(len(w["received"]), len(w["original"]))
        self.assertLessEqual(len(w["received"]), 64)
        self.assertEqual(len(shown[i]["header"]), packets.HDR)

    def test_identical_and_uncompared(self):
        pk, data = stream()
        r = packets.inspect(data, data, at=[0, 999])
        self.assertEqual((r["compared"], r["changed"], r["total"]), (True, [], 60))
        self.assertEqual([p["index"] for p in r["packets"]], [0])    # an index beyond the file is dropped
        r = packets.inspect(data, None, at=[2])
        self.assertEqual((r["compared"], r["changed"]), (False, []))
        self.assertIsNone(r["packets"][0]["changes"])


if __name__ == "__main__":
    r = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(unittest.defaultTestLoader.loadTestsFromTestCase(T))
    if not r.wasSuccessful():
        for _, tb in r.failures + r.errors:
            print(tb)
        sys.exit(1)
    print("test_packets: all passed (%d tests)" % r.testsRun)
