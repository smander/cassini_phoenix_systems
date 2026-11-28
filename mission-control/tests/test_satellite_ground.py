#!/usr/bin/env python3
"""The satellite and ground emulators (mission-control/satellite.py, ground.py). Standard library only:

  python3 mission-control/tests/test_satellite_ground.py
"""
import json
import os
import shutil
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import dataset  # noqa: E402
import ground  # noqa: E402
import satellite  # noqa: E402

DATASETS = os.path.join(ROOT, "datasets")
BASE = os.path.join(ROOT, "build/tmp/satground")
CAP = "passes/001.cfdp"


def udp(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(("127.0.0.1", port))
    return s


def post(port, body):
    req = urllib.request.Request("http://127.0.0.1:%d/send" % port, data=body, method="POST")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


class T(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.join(BASE, self.id().split(".")[-1])
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(os.path.join(self.dir, "control"))

    def test_send_refuses_unlisted_capture(self):
        for ds, cap in (("../datasets", CAP), ("sample/../sample", CAP), ("sample", "passes/999.cfdp"),
                        ("sample", "../sample/" + CAP), ("sample", "")):
            with self.assertRaises(ValueError):
                satellite.resolve(DATASETS, ds, cap)
        self.assertEqual(satellite.resolve(DATASETS, "sample", CAP),
                         os.path.join(DATASETS, "sample", CAP))

    def test_send_paces(self):
        rx = udp()
        rx.settimeout(2)
        t0 = time.monotonic()
        r = satellite.send_capture(os.path.join(DATASETS, "sample", CAP), socket.socket(socket.AF_INET, socket.SOCK_DGRAM),
                                   ("127.0.0.1", rx.getsockname()[1]), 200000)
        el = time.monotonic() - t0
        self.assertEqual(r["pdus"], 103)
        self.assertGreaterEqual(el, 0.4)
        n = 0
        try:
            while True:
                rx.recv(70000)
                n += 1
        except socket.timeout:
            pass
        self.assertEqual(n, 103)

    def test_http_send(self):
        rx = udp()
        srv = satellite.serve(DATASETS, ("127.0.0.1", rx.getsockname()[1]), 0, 15712)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with urllib.request.urlopen("http://127.0.0.1:15712/health") as r:
                self.assertEqual(r.status, 200)
            st, body = post(15712, json.dumps({"dataset": "sample", "capture": CAP}).encode())
            self.assertEqual((st, body["pdus"]), (200, 103))
            self.assertEqual(post(15712, b"x" * 2000)[0], 413)
            st, body = post(15712, json.dumps({"dataset": "nope", "capture": CAP}).encode())
            self.assertEqual(st, 400)
            self.assertIn("error", body)
            self.assertEqual(post(15712, b"not json")[0], 400)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_send_resolves_the_name_once(self):
        rx = udp()
        rx.settimeout(2)
        calls = []

        def resolver(*a):
            calls.append(a)
            return socket.getaddrinfo(*a)

        srv = satellite.serve(DATASETS, ("localhost", rx.getsockname()[1]), 0, 15717, resolver=resolver)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, body = post(15717, json.dumps({"dataset": "sample", "capture": CAP}).encode())
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual((st, body["pdus"]), (200, 103))
        self.assertEqual(calls, [("localhost", rx.getsockname()[1], socket.AF_INET, socket.SOCK_DGRAM)])
        n = 0
        try:
            while True:
                rx.recv(70000)
                n += 1
        except socket.timeout:
            pass
        self.assertEqual(n, 103)

    def test_send_to_a_name_that_does_not_resolve(self):
        def resolver(*a):
            raise socket.gaierror(-2, "Name or service not known")

        srv = satellite.serve(DATASETS, ("annexa", 9), 0, 15718, resolver=resolver)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, body = post(15718, json.dumps({"dataset": "sample", "capture": CAP}).encode())
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual((st, body["pdus"], body["octets"]), (500, 0, 0))
        self.assertIn("annexa", body["error"])

    def start(self, pid):
        with open(os.path.join(self.dir, "control", "current"), "w") as f:
            f.write(pid)

    def run_capture(self, g, sock, port):
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        satellite.send_capture(os.path.join(DATASETS, "sample", CAP), tx, ("127.0.0.1", port), 0)
        for _ in range(20):
            time.sleep(0.05)
            g.step(sock, time.monotonic())

    def test_ground_receives_a_capture(self):
        out = os.path.join(self.dir, "out")
        g = ground.Ground(os.path.join(self.dir, "control"), out, 5.0)
        sock = udp(15710)
        sock.setblocking(False)
        try:
            g.step(sock, time.monotonic())                      # no current yet: no crash
            self.start("p1")
            g.step(sock, time.monotonic())
            self.assertTrue(os.path.exists(os.path.join(out, "p1", "ready")))
            self.run_capture(g, sock, 15710)
        finally:
            sock.close()
        with open(os.path.join(out, "p1", "events.jsonl")) as f:
            ev = [json.loads(x) for x in f]
        files = [e for e in ev if e["event"] == "file"]
        self.assertEqual(len(files), 1)
        pub = dataset.read(os.path.join(DATASETS, "sample"))["published"]["products"]
        self.assertEqual(files[0]["md5"], [p["md5"] for p in pub if p["name"] == files[0]["name"]][0])
        self.assertIn("t", files[0])
        with open(os.path.join(out, "p1", "count.json")) as f:
            self.assertEqual(json.load(f)["pdus"], 103)

    def test_ground_ignores_a_finished_pass_in_current(self):
        out = os.path.join(self.dir, "out")
        os.makedirs(os.path.join(out, "old", "files"))
        with open(os.path.join(out, "old", "events.jsonl"), "w") as f:
            f.write('{"event": "file"}\n')
        os.makedirs(os.path.join(self.dir, "control", "old"))
        open(os.path.join(self.dir, "control", "old", "end"), "w").close()
        with open(os.path.join(self.dir, "control", "current"), "w") as f:
            f.write("old\n")
        g = ground.Ground(os.path.join(self.dir, "control"), out, 5.0)
        sock = udp(15712)
        sock.setblocking(False)
        try:
            g.step(sock, time.monotonic())
        finally:
            sock.close()
        self.assertFalse(os.path.exists(os.path.join(out, "old", "ready")))
        self.assertTrue(os.path.exists(os.path.join(out, "old", "events.jsonl")))
        self.assertTrue(os.path.isdir(os.path.join(out, "old", "files")))

    def test_ground_new_pass_clears_old_files(self):
        out = os.path.join(self.dir, "out")
        g = ground.Ground(os.path.join(self.dir, "control"), out, 5.0)
        sock = udp(15711)
        sock.setblocking(False)
        try:
            self.start("p1")
            g.step(sock, time.monotonic())
            self.run_capture(g, sock, 15711)
            self.assertTrue(os.path.isdir(os.path.join(out, "p1", "files")))
            self.start("../evil")                               # refused: not a plain name
            g.step(sock, time.monotonic())
            self.assertTrue(os.path.isdir(os.path.join(out, "p1", "files")))
            self.start("p2")
            g.step(sock, time.monotonic())
        finally:
            sock.close()
        self.assertFalse(os.path.exists(os.path.join(out, "p1", "files")))
        self.assertTrue(os.path.exists(os.path.join(out, "p1", "events.jsonl")))
        self.assertTrue(os.path.exists(os.path.join(out, "p2", "ready")))

    def test_ground_keeps_the_newest_passes(self):
        out = os.path.join(self.dir, "out")
        for p in ("20260101T000000Z-a", "20260102T000000Z-a", "20260103T000000Z-a", "20260104T000000Z-a"):
            os.makedirs(os.path.join(out, p, "files"))
            open(os.path.join(out, p, "events.jsonl"), "w").close()
        os.makedirs(os.path.join(out, ".hidden"))
        g = ground.Ground(os.path.join(self.dir, "control"), out, 5.0, keep=3)
        sock = udp(15716)
        sock.setblocking(False)
        try:
            self.start("20260105T000000Z-a")
            g.step(sock, time.monotonic())
        finally:
            sock.close()
        self.assertEqual(sorted(os.listdir(out)), [".hidden", "20260103T000000Z-a", "20260104T000000Z-a",
                                                   "20260105T000000Z-a"])
        self.assertTrue(os.path.exists(os.path.join(out, "20260105T000000Z-a", "ready")))
        self.assertEqual(ground.Ground("c", "o", 5.0).keep, 20)

    def test_ground_says_its_receive_buffer(self):
        sock, msg = ground.listen_socket(0)
        try:
            got = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        finally:
            sock.close()
        self.assertIn("receive buffer: asked for 8388608 octets, got %d" % got, msg)

    def test_send_error_reports_partial(self):
        class Flaky:
            def __init__(self):
                self.n = 0

            def sendto(self, data, to):
                self.n += 1
                if self.n == 3:
                    raise OSError(55, "no buffer space")

        with self.assertRaises(satellite.SendError) as c:
            satellite.send_capture(os.path.join(DATASETS, "sample", CAP), Flaky(), ("127.0.0.1", 9), 0)
        self.assertEqual(c.exception.partial["pdus"], 2)
        self.assertGreater(c.exception.partial["octets"], 0)

    def test_http_send_error_gives_500_with_counts(self):
        orig = satellite.send_capture

        def boom(path, sock, to, rate, clock=time):
            raise satellite.SendError("boom", {"pdus": 2, "octets": 99, "start": 0, "end": 1})

        satellite.send_capture = boom
        srv = satellite.serve(DATASETS, ("127.0.0.1", 9), 0, 15713)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, body = post(15713, json.dumps({"dataset": "sample", "capture": CAP}).encode())
        finally:
            satellite.send_capture = orig
            srv.shutdown()
            srv.server_close()
        self.assertEqual(st, 500)
        self.assertEqual((body["pdus"], body["octets"]), (2, 99))
        self.assertIn("error", body)

    def test_ground_survives_errors(self):
        out = os.path.join(self.dir, "out")
        g = ground.Ground(os.path.join(self.dir, "control"), out, 5.0)
        sock = udp(15714)
        sock.setblocking(False)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.start("p1")
            g.step(sock, time.monotonic())
            real = g.rx

            class Bad:
                def pdu(self, raw, now):
                    raise RuntimeError("bad")

                def tick(self, now):
                    return []

            g.rx = Bad()
            tx.sendto(b"junk", ("127.0.0.1", 15714))
            time.sleep(0.1)
            g.step(sock, time.monotonic())                      # must not raise
            self.assertEqual(g.pdus, 1)                         # received, so counted
            g.rx = real
            os.remove(os.path.join(out, "p1", "count.json"))
            os.mkdir(os.path.join(out, "p1", "count.json"))     # writes of count.json now fail
            os.mkdir(os.path.join(out, "p1", "events.jsonl"))   # and so do writes of events
            tx.sendto(b"junk", ("127.0.0.1", 15714))
            time.sleep(0.1)
            g.step(sock, time.monotonic())                      # must not raise
            self.assertEqual(g.pdus, 2)
            os.rmdir(os.path.join(out, "p1", "count.json"))
            os.rmdir(os.path.join(out, "p1", "events.jsonl"))
            g.step(sock, time.monotonic())
            with open(os.path.join(out, "p1", "count.json")) as f:
                self.assertEqual(json.load(f)["pdus"], 2)       # the failed write is retried
            shutil.rmtree(os.path.join(out, "p1"))
            os.chmod(out, 0o500)                                # a new pass cannot be set up
            try:
                self.start("p2")
                g.step(sock, time.monotonic())                  # must not raise
            finally:
                os.chmod(out, 0o700)
        finally:
            sock.close()

    def test_unreadable_capture_gives_500_with_zero_counts(self):
        gone = os.path.join(self.dir, "gone.cfdp")
        with self.assertRaises(satellite.SendError) as c:
            satellite.send_capture(gone, socket.socket(socket.AF_INET, socket.SOCK_DGRAM), ("127.0.0.1", 9), 0)
        self.assertEqual((c.exception.partial["pdus"], c.exception.partial["octets"]), (0, 0))
        orig = satellite.resolve
        satellite.resolve = lambda d, ds, cap: gone             # the file vanished after resolve
        srv = satellite.serve(DATASETS, ("127.0.0.1", 9), 0, 15715)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, body = post(15715, json.dumps({"dataset": "sample", "capture": CAP}).encode())
        finally:
            satellite.resolve = orig
            srv.shutdown()
            srv.server_close()
        self.assertEqual(st, 500)
        self.assertEqual((body["pdus"], body["octets"]), (0, 0))
        self.assertIn("error", body)


if __name__ == "__main__":
    r = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(unittest.defaultTestLoader.loadTestsFromTestCase(T))
    if not r.wasSuccessful():
        for _, tb in r.failures + r.errors:
            print(tb)
        sys.exit(1)
    print("test_satellite_ground: all passed (%d tests)" % r.testsRun)
