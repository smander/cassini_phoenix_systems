#!/usr/bin/env python3
"""The ground's Class 1 CFDP receiver (mission-control/cfdp_rx.py). Standard library only:

  python3 mission-control/tests/test_cfdp_rx.py
"""
import hashlib
import io
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import cfdp_pdus as P  # noqa: E402
import cfdp_rx  # noqa: E402

DATA = bytes(range(256)) * 20
MD5 = hashlib.md5(DATA).hexdigest()
BASE = os.path.join(ROOT, "build/tmp/cfdp_rx")


def feed(rx, pdus, now=0.0):
    out = []
    for p in pdus:
        out += rx.pdu(p, now)
    return out


class T(unittest.TestCase):
    def setUp(self):
        self.out = os.path.join(BASE, self.id().split(".")[-1])
        shutil.rmtree(self.out, ignore_errors=True)
        os.makedirs(self.out)
        self.rx = cfdp_rx.Receiver(self.out)

    def read(self, rel):
        with open(os.path.join(self.out, rel), "rb") as f:
            return f.read()

    def test_in_order_file(self):
        ev = feed(self.rx, P.transfer(DATA, "a.dat", 1, 1024))
        self.assertEqual(len(ev), 1)
        e = ev[0]
        self.assertEqual((e["event"], e["complete"], e["checksum_ok"], e["md5"], e["path"]),
                         ("file", True, True, MD5, "files/a.dat"))
        self.assertEqual((e["src"], e["seq"], e["name"], e["size"]), (21, 1, "a.dat", len(DATA)))
        self.assertEqual(self.read("files/a.dat"), DATA)

    def test_eof_before_last_segments(self):
        t = P.transfer(DATA, "a.dat", 1, 1024)
        ev = feed(self.rx, t[:-3] + [t[-1]] + t[-3:-1])
        self.assertEqual([e["event"] for e in ev], ["file"])
        self.assertEqual(ev[0]["md5"], MD5)
        self.assertTrue(ev[0]["complete"])

    def test_duplicates_counted_once(self):
        t = P.transfer(DATA, "a.dat", 1, 1024)
        ev = feed(self.rx, [p for x in t for p in (x, x)])
        # the file ends on the first EOF; the EOF's twin comes after it and is "late"
        self.assertEqual([e["event"] for e in ev], ["file", "late"])
        self.assertEqual(ev[0]["pdus"], 2 * len(t) - 1)
        self.assertEqual(ev[0]["md5"], MD5)

    def test_missing_segment_incomplete_after_idle(self):
        t = P.transfer(DATA, "a.dat", 1, 1024)
        self.assertEqual(feed(self.rx, t[:3] + t[4:], 100.0), [])
        self.assertEqual(self.rx.tick(104.9), [])
        ev = self.rx.tick(105.1)
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]["event"], ev[0]["complete"], ev[0]["path"]), ("file", False, None))
        self.assertFalse(os.path.exists(os.path.join(self.out, "files", "a.dat")))
        self.assertEqual(self.rx.tick(200.0), [])

    def test_late_pdu_after_file(self):
        t = P.transfer(DATA, "a.dat", 1, 1024)
        self.assertEqual(len(feed(self.rx, t)), 1)
        ev = self.rx.pdu(t[-1], 1.0)
        self.assertEqual(ev, [{"event": "late", "src": 21, "seq": 1, "kind": "eof"}])
        self.assertEqual(os.listdir(os.path.join(self.out, "files")), ["a.dat"])

    def test_bad_crc_is_undecodable(self):
        t = P.transfer(DATA, "a.dat", 1, 1024, crc=True)
        d = cfdp_rx.decode(t[1])
        self.assertTrue(d["crc_ok"])
        self.assertEqual((d["kind"], d["offset"], d["src"], d["dst"], d["seq"]), ("filedata", 0, 21, 10, 1))
        bad = t[1][:20] + bytes([t[1][20] ^ 1]) + t[1][21:]
        ev = self.rx.pdu(bad, 0.0)
        self.assertEqual(ev, [{"event": "undecodable", "octets": len(bad)}])
        self.assertIsNone(cfdp_rx.decode(b"\x20\x00"))
        self.assertIsNone(cfdp_rx.decode(t[1][:-10]))
        self.assertIsNone(cfdp_rx.decode(P.transfer(DATA, "a.dat", 1)[1])["crc_ok"])

    def kinded(self, cksum_type, checksum):
        out = [P.metadata(len(DATA), "onboard/a.dat", "a.dat", 1, cksum_type=cksum_type)]
        out += [P.segment(o, DATA[o:o + 1024], 1) for o in range(0, len(DATA), 1024)]
        return out + [P.eof(len(DATA), checksum, 1)]

    def test_crc32c_checksum(self):
        self.assertEqual(cfdp_rx.crc32c(b"123456789"), 0xE3069283)
        ev = feed(self.rx, self.kinded(2, cfdp_rx.crc32c(DATA)))
        self.assertTrue(ev[0]["checksum_ok"])
        self.assertEqual(ev[0]["path"], "files/a.dat")
        rx = cfdp_rx.Receiver(os.path.join(self.out, "b"))
        ev = feed(rx, self.kinded(2, cfdp_rx.crc32c(DATA) ^ 1))
        self.assertEqual((ev[0]["checksum_ok"], ev[0]["path"]), (False, None))

    def test_null_checksum_not_verified(self):
        ev = feed(self.rx, self.kinded(15, 0))
        self.assertIsNone(ev[0]["checksum_ok"])
        self.assertEqual(ev[0]["path"], "files/a.dat")
        self.assertEqual(self.read("files/a.dat"), DATA)

    def test_escaping_name_is_not_written(self):
        for i, name in enumerate(["../x", "/etc/x", "a/b", ""]):
            t = [P.metadata(len(DATA), "onboard/s", name, i + 1)]
            t += [P.segment(o, DATA[o:o + 1024], i + 1) for o in range(0, len(DATA), 1024)]
            t += [P.eof(len(DATA), P.modular(DATA), i + 1)]
            ev = feed(self.rx, t)
            self.assertEqual(len(ev), 1)
            self.assertEqual((ev[0]["name"], ev[0]["path"]), (name, None))
        self.assertEqual(os.listdir(self.out), ["files"] if os.path.isdir(os.path.join(self.out, "files")) else [])
        self.assertEqual(os.listdir(os.path.join(self.out, "files")) if os.path.isdir(os.path.join(self.out, "files")) else [], [])
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.out), "x")))

    def test_same_name_twice(self):
        e1 = feed(self.rx, P.transfer(DATA, "a.dat", 1, 1024))[0]
        e2 = feed(self.rx, P.transfer(DATA, "a.dat", 2, 1024))[0]
        self.assertEqual((e1["path"], e2["path"]), ("files/a.dat", "files/a.dat.2"))
        self.assertEqual(self.read("files/a.dat.2"), DATA)

    def test_huge_offset_does_not_allocate(self):
        t = P.transfer(DATA, "a.dat", 1, 1024)
        far = P.segment(0xFFFFFFF0, b"x" * 100, 1)
        ev = feed(self.rx, [t[0], far] + t[1:])
        self.assertEqual([e["event"] for e in ev], ["file"])
        self.assertEqual((ev[0]["complete"], ev[0]["md5"]), (True, MD5))
        rx = cfdp_rx.Receiver(os.path.join(self.out, "b"))
        ev = feed(rx, [far] + t)
        self.assertEqual((ev[0]["complete"], ev[0]["md5"]), (True, MD5))

    def test_long_name_gives_event_without_path(self):
        name = "n" * 255              # the longest an LV holds; the fallback name .<seq> is too long
        os.makedirs(os.path.join(self.out, "files"))
        with open(os.path.join(self.out, "files", name), "wb") as f:
            f.write(b"keep")
        t = [P.metadata(len(DATA), "onboard/s", name, 1)]
        t += [P.segment(o, DATA[o:o + 1024], 1) for o in range(0, len(DATA), 1024)]
        t += [P.eof(len(DATA), P.modular(DATA), 1)]
        ev = feed(self.rx, t)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["complete"], True)
        self.assertIsNone(ev[0]["path"])
        self.assertIn("error", ev[0])
        self.assertEqual(self.rx.pdu(t[-1], 1.0)[0]["event"], "late")

    def test_collisions_never_overwrite(self):
        os.makedirs(os.path.join(self.out, "files"))
        for n in ("a.dat", "a.dat.2"):
            with open(os.path.join(self.out, "files", n), "wb") as f:
                f.write(b"keep")
        e = feed(self.rx, P.transfer(DATA, "a.dat", 2, 1024))[0]
        self.assertNotIn(e["path"], ("files/a.dat", "files/a.dat.2"))
        self.assertEqual(self.read(e["path"]), DATA)
        self.assertEqual(self.read("files/a.dat"), b"keep")
        self.assertEqual(self.read("files/a.dat.2"), b"keep")
        e = feed(self.rx, P.transfer(DATA, ".a.dat.part", 3, 1024))[0]
        self.assertEqual(self.read(e["path"]), DATA)


if __name__ == "__main__":
    out = io.StringIO()
    result = unittest.main(exit=False, testRunner=unittest.TextTestRunner(stream=out, verbosity=1)).result
    if not result.wasSuccessful():
        sys.stderr.write(out.getvalue())
        sys.exit(1)
    print("test_cfdp_rx: all passed (%d tests)" % result.testsRun)
