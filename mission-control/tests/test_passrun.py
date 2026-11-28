#!/usr/bin/env python3
"""The pass runner (mission-control/passrun.py), with fakes for annexa, ground and satellite. Standard library only:

  python3 mission-control/tests/test_passrun.py
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import dataset  # noqa: E402
import passrun  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "tests", "tools"))
import mini_safe  # noqa: E402

SAMPLE = os.path.join(ROOT, "datasets/sample")
BASE = os.path.join(ROOT, "build/tmp/passrun")


class FakeClock:
    """time that moves only when slept; on_sleep() runs after every sleep"""

    def __init__(self, on_sleep=None):
        self.t = 1000.0
        self.on_sleep = on_sleep

    def time(self):
        return self.t

    def sleep(self, s):
        self.t += s
        if self.on_sleep:
            self.on_sleep()


class World:
    """annexa and the ground faked as files: annexa listens, the ground is ready, and annexa writes its exit when
    passrun writes the pass's end"""

    def __init__(self, root, pid):
        self.root, self.pid = root, pid
        self.rec = os.path.join(root, "records", pid)
        self.gnd = os.path.join(root, "ground", pid)
        os.makedirs(os.path.join(self.rec, "gate"))
        os.makedirs(self.gnd)
        open(os.path.join(self.rec, "cfdpd.log"), "w").write("annexa-node cfdpd: listening on 1, forwarding to x\n")
        open(os.path.join(self.gnd, "ready"), "w").close()
        self.clock = FakeClock(self.tick)

    def tick(self):
        if os.path.exists(os.path.join(self.root, "control", self.pid, "end")) and not self.exited():
            open(os.path.join(self.rec, "exit"), "w").write("0\n")

    def exited(self):
        return os.path.exists(os.path.join(self.rec, "exit"))

    def ended(self):
        return os.path.exists(os.path.join(self.root, "control", self.pid, "end"))


class T(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(BASE, ignore_errors=True)
        os.makedirs(BASE)
        self.root = os.path.join(BASE, "root")

    def test_control_never_holds_answers(self):
        ds = dataset.read(SAMPLE)
        ctl = os.path.join(BASE, "control")
        passrun.prepare_control(ds, ctl)
        got = sorted(os.path.relpath(os.path.join(d, f), ctl) for d, _, fs in os.walk(ctl) for f in fs)
        self.assertEqual(got, ["inputs/annot.dat", "pass-plan.json"])
        for bad in ("answers.json", "inputs/answers.json", "/etc/passwd", "../x", "inputs/../../x"):
            plan = json.loads(json.dumps(ds["pass_plan"]))
            plan["annot"] = bad
            evil = dict(ds, pass_plan=plan)
            with self.assertRaises(ValueError):
                passrun.prepare_control(evil, os.path.join(BASE, "c2"))
        plan = json.loads(json.dumps(ds["pass_plan"]))
        first = next(iter(plan["passes"].values()))
        first["annot"] = "answers.json"
        with self.assertRaises(ValueError):
            passrun.prepare_control(dict(ds, pass_plan=plan), os.path.join(BASE, "c3"))

    def test_annexa_never_listens(self):
        events = []
        with self.assertRaises(passrun.PassError) as c:
            passrun.run_pass(SAMPLE, "p1", self.root, lambda d, f: {}, lambda k, d: events.append((k, d)),
                             3, start_timeout=0.5)
        self.assertIn("annexa did not start", str(c.exception))
        pj = json.load(open(os.path.join(self.root, "reports/p1/pass.json")))
        self.assertIn("annexa did not start", pj["error"])
        self.assertEqual(events[-1][0], "error")

    def test_annexa_stops_mid_pass(self):
        rec = os.path.join(self.root, "records/p2")
        gnd = os.path.join(self.root, "ground/p2")
        os.makedirs(os.path.join(rec, "gate"))
        os.makedirs(gnd)
        open(os.path.join(rec, "cfdpd.log"), "w").write("annexa-node cfdpd: listening on 1, forwarding to x\n")
        open(os.path.join(gnd, "ready"), "w").close()
        calls = []

        def send(dsname, cap, **kw):
            calls.append(cap)
            if len(calls) == 2:
                open(os.path.join(rec, "exit"), "w").write("1\n")
            return {"pdus": 1, "octets": 1, "start": 0, "end": 0}

        with self.assertRaises(passrun.PassError) as c:
            passrun.run_pass(SAMPLE, "p2", self.root, send, lambda k, d: None, 0, start_timeout=2)
        self.assertIn("annexa stopped (exit 1)", str(c.exception))
        self.assertEqual(len(calls), 2)


class Watchdog(unittest.TestCase):
    """a failing satellite is not blamed on annexa, a pass cannot run for ever, and any failure ends the pass"""

    def setUp(self):
        shutil.rmtree(BASE, ignore_errors=True)
        os.makedirs(BASE)
        self.root = os.path.join(BASE, "root")

    def run_fake(self, pid, send, w=None, **kw):
        w = w or World(self.root, pid)
        events = []
        pj = passrun.run_pass(SAMPLE, pid, self.root, send, lambda k, d: events.append((k, d)), 0, clock=w.clock,
                              start_timeout=2, **kw)
        return pj, events, w

    def test_satellite_unreachable(self):
        calls = []
        base = passrun.http_send("http://127.0.0.1:1")

        def send(d, f, **kw):
            calls.append(f)
            return base(d, f, **kw)

        with self.assertRaises(passrun.PassError) as c:
            self.run_fake("u", send, captures=3)
        self.assertIn("the satellite cannot be reached: ", str(c.exception))
        self.assertEqual(len(calls), 1)
        pj = json.load(open(os.path.join(self.root, "reports/u/pass.json")))
        self.assertIn("the satellite cannot be reached", pj["error"])
        self.assertTrue(os.path.exists(os.path.join(self.root, "control/u/end")))

    def test_a_partial_send_names_the_satellite(self):
        def send(d, f, **kw):
            return {"error": "no buffer space", "pdus": 2, "octets": 99, "start": 0, "end": 1}

        pj, _, _ = self.run_fake("pt", send, captures=1)
        v = pj["rows"][0]["verdict"]
        self.assertEqual(v, "unexpected: the satellite sent only 2 of 103 PDUs (no buffer space)")
        self.assertFalse(pj["rows"][0]["ok"])

    def test_send_timeout_follows_the_capture(self):
        seen = []

        def send(d, f, **kw):
            seen.append(kw.get("timeout"))
            return {"pdus": 103, "octets": 1, "start": 0, "end": 0}

        self.run_fake("to", send, captures=1)
        self.assertEqual(seen, [30.0])
        self.assertEqual(passrun.send_timeout(60e6, 2e6), 90.0)
        self.assertEqual(passrun.send_timeout(1000, 2e6), 30.0)

    def test_the_pass_has_a_deadline(self):
        w = World(self.root, "dl")

        def send(d, f, **kw):
            w.clock.t += 10000                                  # a satellite far slower than its rate
            return {"pdus": 103, "octets": 1, "start": 0, "end": 0}

        err = io.StringIO()
        with self.assertRaises(passrun.PassError) as c, contextlib.redirect_stderr(err):
            self.run_fake("dl", send, w=w, captures=3)
        self.assertIn("the pass took too long", str(c.exception))
        self.assertNotIn("Traceback", err.getvalue())               # a foreseen error is its message, not a trace
        self.assertTrue(w.ended())

    def test_any_failure_ends_the_pass(self):
        w = World(self.root, "os")
        n = []

        def send(d, f, **kw):
            n.append(f)
            if len(n) == 2:                                     # reading annexa's summary now fails with an OSError
                os.makedirs(os.path.join(w.rec, "gate", "summary.json"))
            return {"pdus": 103, "octets": 1, "start": 0, "end": 0}

        err = io.StringIO()
        with self.assertRaises(passrun.PassError) as c, contextlib.redirect_stderr(err):
            self.run_fake("os", send, w=w, captures=3)
        self.assertTrue(str(c.exception).startswith("internal: IsADirectoryError: "), str(c.exception))
        self.assertIn("Traceback (most recent call last)", err.getvalue())   # where it failed, in the web's log
        self.assertIn("summary.json", err.getvalue())
        pj = json.load(open(os.path.join(self.root, "reports/os/pass.json")))
        self.assertTrue(pj["error"].startswith("internal: IsADirectoryError: "))
        self.assertEqual(len(pj["rows"]), 1)
        self.assertTrue(w.ended())

    def test_the_ground_count_is_awaited_after_the_end(self):
        w = World(self.root, "gc")
        summary = {"pdus": 0, "forwarded_pdus": 0, "delivered": 0, "quarantined": 0, "kept": 0, "transfers": 0}
        late = []

        def send(d, f, **kw):
            summary.update(pdus=103, forwarded_pdus=103, delivered=1, transfers=1)
            json.dump(summary, open(os.path.join(w.rec, "gate", "summary.json"), "w"))
            return {"pdus": 103, "octets": 1, "start": 0, "end": 0}

        def tick():
            World.tick(w)
            if w.exited():
                late.append(1)
                if len(late) == 5:                              # the ground's count catches up 0.25 s after the exit
                    json.dump({"pdus": 103, "late": 0}, open(os.path.join(w.gnd, "count.json"), "w"))

        w.clock.on_sleep = tick
        pj, _, _ = self.run_fake("gc", send, w=w, captures=1)
        self.assertEqual(pj["totals"]["lost_to_ground"], 0)

    def test_a_capture_waits_for_its_forwarding(self):
        # annexa forwards a delivered transfer at its own rate after deciding: a 32 MB piece at 4 MB/s reaches the
        # ground 8 s later, past idle_close_s + EXTRA_S; the capture must not be scored before the ground has it
        w = World(self.root, "fw")
        summary = {"pdus": 0, "forwarded_pdus": 0, "delivered": 0, "quarantined": 0, "kept": 0, "transfers": 0}
        sent_at, scored_at = [], []

        def send(d, f, **kw):
            sent_at.append(w.clock.t)
            summary.update(pdus=103, forwarded_pdus=103, delivered=1, transfers=1)
            json.dump(summary, open(os.path.join(w.rec, "gate", "summary.json"), "w"))
            return {"pdus": 103, "octets": 1, "start": 0, "end": 0}

        def tick():
            World.tick(w)
            if sent_at and w.clock.t >= sent_at[0] + 7.0 and not os.path.exists(os.path.join(w.gnd, "count.json")):
                json.dump({"pdus": 103, "late": 0}, open(os.path.join(w.gnd, "count.json"), "w"))

        def emit(k, d):
            if k == "capture":
                scored_at.append(w.clock.t)

        w.clock.on_sleep = tick
        size = os.path.getsize(os.path.join(SAMPLE, dataset.read(SAMPLE)["captures"][0]["file"]))
        pj = passrun.run_pass(SAMPLE, "fw", self.root, send, emit, 3, captures=1, clock=w.clock, start_timeout=2,
                              fwd_rate=size / 10.0)        # this capture takes 10 s to forward
        self.assertGreaterEqual(scored_at[0], sent_at[0] + 7.0)
        self.assertEqual(pj["totals"]["lost_to_ground"], 0)


class Neural(unittest.TestCase):
    """the neural check's part of a pass: score_neural, load_model, the mode"""

    def setUp(self):
        shutil.rmtree(BASE, ignore_errors=True)
        os.makedirs(os.path.join(BASE, "ground", "files"))
        self.ground = os.path.join(BASE, "ground")

    def stream(self):
        import s1packets
        pk, _ = s1packets.stream(120, 1, small=True)
        return b"".join(pk), int.from_bytes(pk[0][16:20], "big")

    def put(self, name, data):
        with open(os.path.join(self.ground, "files", name), "wb") as f:
            f.write(data)
        return {"event": "file", "name": name.split(".~")[0], "path": "/elsewhere/files/" + name, "md5": "x"}

    @unittest.skipUnless(passrun.neuro is not None, "numpy is not installed")
    def test_score_neural(self):
        import tiny_model
        data, take = self.stream()
        model, why = passrun.load_model(tiny_model.write(os.path.join(BASE, "m"), data_take=take, threshold=0.0))
        self.assertIsNone(why)
        plan = {"m.dat": {"packet_settings": {"policy": {"expect_dtid": take}}},
                "o.dat": {"packet_settings": {"policy": {"expect_dtid": take + 1}}},
                "x.xml": {"packet_settings": None},
                "j.dat": {"packet_settings": {"policy": {"expect_dtid": take}}}}
        evs = [self.put("m.dat.~7", data), self.put("o.dat", data), self.put("x.xml", b"<x/>"),
               self.put("j.dat", b"junk"), {"event": "late", "src": 1, "seq": 2}]
        got = {r["name"]: r for r in passrun.score_neural(evs, plan, ["m.dat", "gone.dat"], 1, model, why, self.ground)}
        self.assertTrue(got["m.dat"]["scored"])                 # the file at the event's path, not at its name
        self.assertTrue(got["m.dat"]["anomalous"])
        self.assertEqual(got["o.dat"]["reason"], "another data take")
        self.assertEqual(got["x.xml"]["reason"], "not measurement data")
        self.assertEqual(got["j.dat"]["reason"], "does not parse")
        self.assertEqual(got["gone.dat"]["reason"], "kept back by the rules")
        self.assertEqual(len(got), 5)
        nothing = passrun.score_neural([], plan, ["gone.dat"], 0, model, why, self.ground)
        self.assertEqual(nothing[0]["reason"], "not received")

    @unittest.skipUnless(passrun.neuro is not None, "numpy is not installed")
    def test_scoring_failure_does_not_stop_the_pass(self):
        import tiny_model
        data, take = self.stream()
        model, why = passrun.load_model(tiny_model.write(os.path.join(BASE, "m"), data_take=take))
        plan = {"m.dat": {"packet_settings": {"policy": {"expect_dtid": take}}}}
        ev = {"event": "file", "name": "m.dat", "path": "files/m.dat"}          # the ground has no such file
        r = passrun.score_neural([ev], plan, [], 0, model, why, self.ground)[0]
        self.assertFalse(r["scored"])
        self.assertTrue(r["reason"].startswith("scoring failed: FileNotFoundError"), r["reason"])

    def test_no_model_says_why(self):
        model, why = passrun.load_model(os.path.join(BASE, "none"))
        self.assertIsNone(model)
        self.assertTrue(why == "numpy is not installed" or why.startswith("no model: "), why)
        ev = self.put("m.dat", b"x")
        r = passrun.score_neural([ev], {"m.dat": {"packet_settings": {}}}, [], 0, model, why, self.ground)[0]
        self.assertEqual((r["scored"], r["reason"]), (False, why))

    def test_unknown_mode_is_refused_before_anything_is_written(self):
        root = os.path.join(BASE, "root")
        with self.assertRaises(ValueError):
            passrun.run_pass(SAMPLE, "p", root, lambda d, f, **k: {}, lambda k, d: None, 3, neural="x")
        self.assertFalse(os.path.exists(root))


def have_picture_modules():
    try:
        import numpy, scipy, PIL  # noqa: E401,F401
    except ImportError:
        return False
    return True


BIN = os.path.join(ROOT, "annexa/build/%s-%s/annexa-node" % (os.uname().sysname, os.uname().machine))


class PictureOfAPass(unittest.TestCase):
    """a real local pass (ground, satellite, annexa's entry script) over a mini product, ports 15750 to 15752"""

    @unittest.skipUnless(have_picture_modules(), "numpy, scipy and Pillow are needed")
    def test_picture_of_a_product_pass(self):
        base = os.path.join(ROOT, "build/tmp/passrun-picture")
        shutil.rmtree(base, ignore_errors=True)
        os.makedirs(base)
        safe = os.path.join(base, "MINI_SAFE")
        mini_safe.make(safe, 5)
        ds = os.path.join(base, "D")
        piece = "mini-vv.dat.part004"
        r = subprocess.run([sys.executable, os.path.join(ROOT, "prepare/prepare.py"), "product", "--safe", safe,
                            "--piece", "300000", "--picture", "--attack", piece + "=forged_first", "--out", ds],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        os.makedirs(os.path.join(base, "datasets"))
        os.symlink(ds, os.path.join(base, "datasets", "D"))
        root = os.path.join(base, "root")
        for d in ("control", "records", "ground", "reports"):
            os.makedirs(os.path.join(root, d))
        pkg = os.path.join(base, "pkg")
        subprocess.run([sys.executable, os.path.join(ROOT, "deploy/enforce_package.py"),
                        os.path.join(ROOT, "annexa/constraints/cfdp/gate-cfdp-v2.json"), pkg], check=True,
                       capture_output=True)
        subprocess.run([BIN, "rehash", os.path.join(pkg, "gate.json")], check=True, capture_output=True)
        procs = []
        events = []

        def start(cmd, log, env=None):
            procs.append(subprocess.Popen(cmd, stdout=open(os.path.join(base, log), "w"), stderr=subprocess.STDOUT,
                                          env=env))

        try:
            start([sys.executable, os.path.join(ROOT, "mission-control/ground.py"), "--listen", "15751", "--control",
                   os.path.join(root, "control"), "--out", os.path.join(root, "ground"), "--incomplete-s", "5"],
                  "ground.log")
            start([sys.executable, os.path.join(ROOT, "mission-control/satellite.py"), "--datasets",
                   os.path.join(base, "datasets"), "--to", "127.0.0.1:15750", "--listen", "15752", "--rate", "2000000"],
                  "satellite.log")
            env = dict(os.environ, ANNEXA_BIN=BIN, PACKAGE=os.path.join(pkg, "gate.json"),
                       CONFIG=os.path.join(ROOT, "deploy/gate-cfdp.json"),
                       CONTENT_PACKAGE=os.path.join(ROOT, "annexa/constraints/s1/gate-s1-v1.json"),
                       CONTROL=os.path.join(root, "control"), RECORDS=os.path.join(root, "records"), LISTEN="15750",
                       FORWARD="127.0.0.1:15751")
            start(["sh", os.path.join(ROOT, "deploy/annexa-entry.sh")], "entry.log", env)
            for _ in range(50):
                try:
                    urllib.request.urlopen("http://127.0.0.1:15752/health", timeout=1)
                    break
                except OSError:
                    time.sleep(0.2)
            pj = passrun.run_pass(ds, "pic", root, passrun.http_send("http://127.0.0.1:15752"),
                                  lambda k, d: events.append((k, d)), 3)
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
            subprocess.run(["pkill", "-f", "listen 15750"], capture_output=True)
        pic = pj["picture"]
        self.assertEqual(pic["exit"], 0, pic)
        self.assertIn(("phase", {"step": "picture"}), events)
        out = os.path.join(root, "reports/pic/picture")
        for f in ("passed-vv-1500.jpg", "original-vv-1500.jpg"):
            self.assertTrue(os.path.isfile(os.path.join(out, f)), f)
        labels = [b["label"] for c in pic["passed"]["channels"].values() for b in c["bursts"] if b["state"] == "refused"]
        self.assertEqual(labels, ["CFDP T1: repeated_data_differs"])
        saved = json.load(open(os.path.join(root, "reports/pic/pass.json")))
        self.assertEqual(saved["picture"]["exit"], 0)
        self.assertIn("Contains modified Copernicus Sentinel data 2026.",
                      open(os.path.join(root, "reports/pic/report.md")).read())

    @unittest.skipUnless(have_picture_modules(), "numpy, scipy and Pillow are needed")
    def test_failed_picture_tool_keeps_its_errors(self):
        base = os.path.join(ROOT, "build/tmp/passrun-picture-fail")
        shutil.rmtree(base, ignore_errors=True)
        ref = os.path.join(base, "ds", "inputs", "reference")
        os.makedirs(ref)
        for f in ("bursts.json", "picture.json"):
            open(os.path.join(ref, f), "w").write("{}")
        tool = os.path.join(base, "tool.py")
        open(tool, "w").write("import sys\nprint('out line')\nsys.stderr.write('line1\\nthe real cause\\n')\nsys.exit(1)\n")
        ds = {"dir": os.path.join(base, "ds"), "info": {"kind": "product", "name": "X"}}
        old = passrun.S1IMAGE
        passrun.S1IMAGE = tool
        try:
            pic = passrun.make_picture(ds, {}, [], os.path.join(base, "ground"), os.path.join(base, "reports"))
        finally:
            passrun.S1IMAGE = old
        self.assertEqual(pic["exit"], 1)
        self.assertIn("the real cause", pic["error"])
        self.assertLessEqual(len(pic["error"]), 500)
        log = open(os.path.join(base, "reports", "picture", "s1image.log")).read()
        self.assertIn("out line", log)
        self.assertIn("the real cause", log)

    @unittest.skipUnless(have_picture_modules(), "numpy, scipy and Pillow are needed")
    def test_a_burst_that_is_not_identical_is_a_result_not_an_error(self):
        base = os.path.join(ROOT, "build/tmp/passrun-picture-changed")
        shutil.rmtree(base, ignore_errors=True)
        ref = os.path.join(base, "ds", "inputs", "reference")
        os.makedirs(ref)
        for f in ("bursts.json", "picture.json"):
            open(os.path.join(ref, f), "w").write("{}")
        passed = {"channels": {"vv": {"bursts": [
            {"no": 25, "state": "focused", "identical": True}, {"no": 26, "state": "focused", "identical": False},
            {"no": 27, "state": "refused", "identical": None}, {"no": 28, "state": "changed", "identical": False}]},
            "vh": {"bursts": [{"no": 3, "state": "focused", "identical": True}]}},
            "identical": [43, 44], "pictures": ["passed-vv-1500.jpg"], "original": [], "detail": None}
        tool = os.path.join(base, "tool.py")
        open(tool, "w").write("import json, os, sys\nout = sys.argv[sys.argv.index('--out') + 1]\n"
                              "open(os.path.join(out, 'passed-vv-1500.jpg'), 'w').close()\n"
                              "json.dump(%r, open(os.path.join(out, 'passed.json'), 'w'))\n"
                              "print('bursts identical to the picture of the original pieces: 43 of 44')\nsys.exit(1)\n" % passed)
        ds = {"dir": os.path.join(base, "ds"), "info": {"kind": "product", "name": "X"}}
        old = passrun.S1IMAGE
        passrun.S1IMAGE = tool
        try:
            pic = passrun.make_picture(ds, {}, [], os.path.join(base, "ground"), os.path.join(base, "reports"))
        finally:
            passrun.S1IMAGE = old
        self.assertNotIn("error", pic)
        self.assertEqual(pic["exit"], 1)
        self.assertEqual(pic["identical"], [43, 44])
        self.assertEqual(pic["changed"], [{"channel": "vv", "burst": 26}, {"channel": "vv", "burst": 28}])
        self.assertEqual(pic["passed"], passed)
        self.assertEqual(passrun._picture_link(os.path.join(base, "reports"), pic), "picture/passed-vv-1500.jpg")

    def test_no_picture_without_a_product(self):
        self.assertFalse(passrun.picture_wanted(dataset.read(SAMPLE)))


if __name__ == "__main__":
    if not have_picture_modules():
        print("test_passrun: the picture test is skipped: numpy, scipy and Pillow are needed")
    suite = unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(c)
                                for c in (T, Watchdog, Neural, PictureOfAPass)])
    r = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(suite)
    if not r.wasSuccessful():
        for _, tb in r.failures + r.errors:
            print(tb)
        sys.exit(1)
    print("test_passrun: all passed (%d tests)" % r.testsRun)
