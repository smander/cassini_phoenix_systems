#!/usr/bin/env python3
"""The web page and its server (mission-control/web.py), with a fake pass runner. Standard library only:

  python3 mission-control/tests/test_web.py
"""
import json
import os
import re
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
import score  # noqa: E402
import web  # noqa: E402

PORT = 15740
URL = "http://127.0.0.1:%d" % PORT
BASE = os.path.join(ROOT, "build/tmp/web")
DATASETS = os.path.join(ROOT, "datasets")
PAGE = os.path.join(ROOT, "mission-control/page")


def fake_row(key):
    return {"key": key, "what": key, "attack": None, "decision": "deliver", "decisions": ["deliver"],
            "n_delivered": 1, "n_kept_back": 0, "place": None, "first_rules": [], "rules": [],
            "received": {"files": ["a.dat"], "equal": True, "late": 0}, "expected": "deliver",
            "verdict": score.AS_EXPECTED, "ok": True}


RUN_KW = []


def fake_runner(ds_dir, pass_id, root, send, emit, idle_close_s, **kw):
    """two capture events 0.3 s apart, then it returns the pass"""
    RUN_KW.append(kw)
    rows = []
    for key in ("one", "two"):
        if rows:
            time.sleep(0.3)
        emit("phase", {"capture": key, "key": key, "step": "sending"})
        rows.append(fake_row(key))
        emit("capture", rows[-1])
    time.sleep(0.1)
    return {"id": pass_id, "dataset": os.path.basename(ds_dir), "info": {}, "rows": rows, "totals": {"ok": True},
            "picture": None}


def get(path):
    try:
        with urllib.request.urlopen(URL + path, timeout=5) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def post(path, body):
    req = urllib.request.Request(URL + path, body if isinstance(body, bytes) else json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def state():
    return json.loads(get("/api/state")[2])


def wait(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def read_event(resp):
    """(event, data) of the next event; comment lines (the heartbeat) are skipped"""
    kind, data = None, []
    while True:
        line = resp.readline()
        if not line:
            return None
        line = line.decode().rstrip("\n").rstrip("\r")
        if line == "":
            if kind or data:
                return kind, json.loads("\n".join(data))
            continue
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if field == "event":
            kind = value
        elif field == "data":
            data.append(value)


def idle_socket():
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    return s


def closed_by_server(s, timeout=2.0):
    """True when the server closes the connection (EOF or reset) within `timeout`"""
    s.settimeout(timeout)
    try:
        return s.recv(1024) == b""
    except socket.timeout:
        return False
    except OSError:
        return True


class Originals(unittest.TestCase):
    def test_staged_original_is_used_without_the_raw_product(self):
        import s1packets
        pk, _ = s1packets.stream(700, 1, small=True)
        at = s1packets.attacks(pk, 1, True)
        bad, good = b"".join(at["payload_changed"][0]), b"".join(at["good"][0])
        d = os.path.join(BASE, "orig")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "root", "ground", "p", "files"))
        os.makedirs(os.path.join(d, "ds", "prod", "inputs", "originals"))
        with open(os.path.join(d, "root", "ground", "p", "files", "piece"), "wb") as f:
            f.write(bad)
        with open(os.path.join(d, "ds", "prod", "inputs", "originals", "piece"), "wb") as f:
            f.write(good)
        with open(os.path.join(d, "ds", "prod", "dataset.json"), "w") as f:
            json.dump({"name": "X.SAFE", "kind": "product"}, f)
        with open(os.path.join(d, "ds", "prod", "answers.json"), "w") as f:
            json.dump([{"key": "piece", "name": "piece", "source": "x.dat", "offset": 0, "octets": len(good)}], f)
        v = web.packet_view(os.path.join(d, "root"), os.path.join(d, "ds"), "p", "piece", "prod", [])
        self.assertTrue(v["compared"])
        self.assertEqual(len(v["changed"]), 1)


class Take(unittest.TestCase):
    def test_manifest_facts(self):
        d = os.path.join(BASE, "take")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(os.path.join(d, "raw", "X.SAFE"))
        with open(os.path.join(d, "raw", "X.SAFE", "manifest.safe"), "w") as f:
            f.write("<a><startTime>2026-01-01T00:00:00Z</startTime><stopTime>2026-01-01T00:00:30Z</stopTime>"
                    "<familyName>SENTINEL-1</familyName><number>C</number><s1sar:mode>EW</s1sar:mode>"
                    "<s1:pass>DESCENDING</s1:pass><orbitNumber type=\"start\">7</orbitNumber>"
                    "<relativeOrbitNumber type=\"start\">3</relativeOrbitNumber>"
                    "<coordinates>1.5,2.5 3,4 1.5,2.5</coordinates></a>")
        t = web.take_info(d, "X.SAFE")
        self.assertEqual(t, {"platform": "SENTINEL-1C", "mode": "EW", "pass": "DESCENDING", "orbit": 7,
                             "relative_orbit": 3, "start": "2026-01-01T00:00:00Z", "stop": "2026-01-01T00:00:30Z",
                             "footprint": [[1.5, 2.5], [3.0, 4.0], [1.5, 2.5]]})
        self.assertIsNone(web.take_info(d, "missing.SAFE"))
        self.assertIsNone(web.take_info(d, "../x"))
        with open(os.path.join(d, "raw", "X.SAFE", "manifest.safe"), "w") as f:
            f.write("<a>no footprint</a>")
        self.assertIsNone(web.take_info(d, "X.SAFE"))


class T(unittest.TestCase):
    FREE = [3e9]                                    # what the injected free-space function answers, in octets
    LIMITS = {"test_connections_capped": {"max_connections": 3},
              "test_streams_per_address_capped": {"max_streams_per_address": 2},
              "test_slow_request_head_cut_off": {"head_deadline_s": 1.0},
              "test_old_reports_and_control_pruned": {"keep": 3},
              "test_no_pass_when_the_disk_is_short": {"free": lambda root: T.FREE[0]},
              "test_a_gap_between_passes": {"gap_s": 1.0},
              "test_the_rates_reach_the_pass": {"rate": 8000000, "fwd_rate": 16000000}}

    def setUp(self):
        shutil.rmtree(BASE, ignore_errors=True)
        os.makedirs(BASE)
        self.srv = web.make_server(BASE, DATASETS, "http://127.0.0.1:1", 3, PORT, runner=fake_runner,
                                   **self.LIMITS.get(self._testMethodName, {}))
        self.srv.quiet = True
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    def tearDown(self):
        wait(lambda: not state()["running"])
        self.srv.shutdown()
        self.srv.server_close()
        self.th.join(5)

    def test_datasets_listed(self):
        code, _, body = get("/api/datasets")
        self.assertEqual(code, 200)
        got = json.loads(body)
        sample = [d for d in got if d["name"] == "sample"]
        self.assertEqual(sample, [{"name": "sample", "kind": "attacks", "captures": 51, "copernicus": None,
                                   "picture": False, "take": None}])
        self.assertNotIn("ion", [d["name"] for d in got])

    def test_packets_of_a_received_file(self):
        import s1packets
        pk, _ = s1packets.stream(40, 1, small=True)
        data = b"".join(pk)
        pid = "20260101T000000Z-sample"
        os.makedirs(os.path.join(BASE, "ground", pid, "files"))
        with open(os.path.join(BASE, "ground", pid, "files", "good"), "wb") as f:
            f.write(data)
        os.makedirs(os.path.join(BASE, "reports", pid))
        with open(os.path.join(BASE, "reports", pid, "pass.json"), "w") as f:
            json.dump({"id": pid, "dataset": "sample"}, f)
        code, _, body = get("/api/packets/%s/good?at=3,7" % pid)
        self.assertEqual(code, 200)
        r = json.loads(body)
        self.assertEqual((r["total"], r["whole"], [p["index"] for p in r["packets"]]), (40, True, [3, 7]))
        self.assertEqual(r["file"], "good")
        self.assertFalse(r["compared"])                       # the sample's answers name no original piece
        self.assertEqual(get("/api/packets/%s/missing" % pid)[0], 404)
        for bad in ("/api/packets/%s/../x" % pid, "/api/packets/x/good", "/api/packets/%s/good?at=a" % pid,
                    "/api/packets/%s/answers.json" % pid):
            self.assertIn(get(bad)[0], (400, 404), bad)

    def test_a_datasets_picture_is_served(self):
        self.assertEqual(get("/datasets/sample/picture.jpg")[0], 404)          # generated data: no picture
        for bad in ("/datasets/../picture.jpg", "/datasets/product-train/picture.jpg", "/datasets/x/picture.png",
                    "/datasets/sample/inputs/annot.dat", "/datasets/%2e%2e/picture.jpg"):
            self.assertEqual(get(bad)[0], 404, bad)
        if not os.path.isfile(os.path.join(DATASETS, "product/inputs/reference/picture-colour-1500.jpg")):
            self.skipTest("datasets/product is not built")
        listed = {d["name"]: d for d in json.loads(get("/api/datasets")[2])}
        self.assertTrue(listed["product"]["picture"])
        take = listed["product"]["take"]                       # from the product's manifest.safe
        self.assertEqual((take["pass"], take["orbit"], take["relative_orbit"], take["mode"], take["platform"]),
                         ("ASCENDING", 5525, 59, "IW", "SENTINEL-1D"))
        self.assertEqual((take["start"], take["stop"]), ("2026-11-18T17:38:33.573433Z", "2026-11-18T17:39:05.973335Z"))
        self.assertEqual(take["footprint"][0], [42.7966, 5.352])
        self.assertEqual(len(take["footprint"]), 5)
        self.assertEqual(take["ground_range_km"], [367.7, 619.7])
        code, headers, body = get("/datasets/product/picture.jpg")
        self.assertEqual((code, headers["Content-Type"], body[:2]), (200, "image/jpeg", b"\xff\xd8"))

    def test_one_pass_at_a_time(self):
        go = threading.Barrier(2)
        codes = []

        def start():
            go.wait()
            codes.append(post("/api/pass", {"dataset": "sample"}))

        ths = [threading.Thread(target=start) for _ in range(2)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(10)
        self.assertEqual(sorted(c for c, _ in codes), [202, 409])
        ok = [b for c, b in codes if c == 202][0]
        self.assertRegex(ok["id"], r"^\d{8}T\d{6}Z-sample$")
        self.assertEqual([b for c, b in codes if c == 409][0], {"error": "a pass is running"})
        self.assertTrue(wait(lambda: not state()["running"]))
        s = state()
        self.assertEqual([r["key"] for r in s["rows"]], ["one", "two"])
        self.assertEqual(s["totals"], {"ok": True})

    def test_the_rates_reach_the_pass(self):
        # the satellite's and annexa's rates are set once (deploy/docker-compose.yml) and reach run_pass's waits
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)
        self.assertTrue(wait(lambda: not state()["running"]))
        self.assertEqual(RUN_KW[-1], {"rate": 8000000, "fwd_rate": 16000000, "neural": "report"})

    def test_the_neural_decision_reaches_the_pass(self):
        code, _, body = get("/api/neural")
        self.assertEqual((code, json.loads(body)), (200, {"modes": ["report", "either", "both"], "default": "report"}))
        self.assertEqual(post("/api/pass", {"dataset": "sample", "neural": "either"})[0], 202)
        self.assertEqual(state()["neural"], "either")
        self.assertTrue(wait(lambda: not state()["running"]))
        self.assertEqual(RUN_KW[-1]["neural"], "either")

    def test_an_unknown_neural_decision_is_refused(self):
        n = len(RUN_KW)
        code, b = post("/api/pass", {"dataset": "sample", "neural": "x"})
        self.assertEqual(code, 400)
        self.assertIn("unknown neural decision", b["error"])
        self.assertFalse(state()["running"])
        self.assertEqual(len(RUN_KW), n)
        with self.assertRaises(ValueError):
            web.make_server(BASE, DATASETS, "http://127.0.0.1:1", 3, PORT + 2, runner=fake_runner, neural="x")

    def test_retention_defaults(self):
        self.assertEqual((self.srv.keep, self.srv.min_free_gb, self.srv.gap_s), (20, 2.0, 30.0))

    def test_old_reports_and_control_pruned(self):
        names = ["20260101T00000%dZ-sample" % i for i in range(6)]
        for sub in ("reports", "control"):
            for n in names:
                os.makedirs(os.path.join(BASE, sub, n))
                open(os.path.join(BASE, sub, n, "x"), "w").close()
        open(os.path.join(BASE, "control", "current"), "w").write(names[-1] + "\n")
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)
        self.assertTrue(wait(lambda: not state()["running"]))
        self.assertTrue(wait(lambda: len(os.listdir(os.path.join(BASE, "reports"))) == 3))
        self.assertEqual(sorted(os.listdir(os.path.join(BASE, "reports"))), names[3:])
        want = sorted(names[3:] + ["current"])
        self.assertTrue(wait(lambda: sorted(os.listdir(os.path.join(BASE, "control"))) == want))
        self.assertEqual(sorted(os.listdir(os.path.join(BASE, "control"))), want)

    def test_no_pass_when_the_disk_is_short(self):
        T.FREE[0] = 1.5e9
        try:
            code, body = post("/api/pass", {"dataset": "sample"})
            self.assertEqual(code, 503)
            self.assertIn("disk", body["error"])
            self.assertFalse(state()["running"])
        finally:
            T.FREE[0] = 3e9
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)

    def test_a_gap_between_passes(self):
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)
        self.assertTrue(wait(lambda: not state()["running"]))
        code, body = post("/api/pass", {"dataset": "sample"})
        self.assertEqual((code, body), (429, {"error": "the next pass can start in 1 s"}))
        time.sleep(1.1)
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)

    def test_the_last_phase_is_done(self):
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)
        self.assertTrue(wait(lambda: not state()["running"]))
        self.assertEqual(state()["phase"]["step"], "done")
        js = open(os.path.join(PAGE, "page.js")).read()
        for step in ("picture", "done"):
            self.assertRegex(js, r"\b%s: \"" % step, "page.js has no STEP_TEXT for " + step)
        self.assertIn("bursts identical to the original", js)       # a picture with a changed burst is a result, not an error
        self.assertIn("t.lost = Math.abs(S.totals.lost_to_annexa || 0) + Math.abs(S.totals.lost_to_ground || 0);", js)

    def test_start_up_ends_an_orphaned_pass(self):
        ctl = os.path.join(BASE, "control")
        for p in ("20260101T000000Z-sample", "20260102T000000Z-sample"):
            os.makedirs(os.path.join(ctl, p))
        os.makedirs(os.path.join(BASE, "reports", "20260101T000000Z-sample"))
        open(os.path.join(BASE, "reports", "20260101T000000Z-sample", "pass.json"), "w").write("{}\n")
        for cur, ended in (("20260101T000000Z-sample", False), ("20260102T000000Z-sample", True)):
            open(os.path.join(ctl, "current"), "w").write(cur + "\n")
            srv = web.make_server(BASE, DATASETS, "http://127.0.0.1:1", 3, PORT + 1, runner=fake_runner)
            srv.server_close()
            self.assertEqual(os.path.exists(os.path.join(ctl, cur, "end")), ended, cur)
        open(os.path.join(ctl, "current"), "w").write("../x\n")       # not a plain name: nothing is touched
        web.make_server(BASE, DATASETS, "http://127.0.0.1:1", 3, PORT + 1, runner=fake_runner).server_close()
        self.assertFalse(os.path.exists(os.path.join(BASE, "x")))

    def _roles(self):
        """a datasets folder with product datasets of each role and one with none, served instead of the real one"""
        ds = os.path.join(BASE, "roles")
        for name, role in (("a", "attack"), ("t", "train"), ("v", "validate"), ("old", None),
                           ("c", "Train"), ("h", "holdout")):
            os.makedirs(os.path.join(ds, name))
            info = {"kind": "product", "captures": [fake_row("x")]}
            if role:
                info["role"] = role
            with open(os.path.join(ds, name, "dataset.json"), "w") as f:
                json.dump(info, f)
        self.srv.datasets = ds
        return ds

    def test_train_and_validate_not_listed(self):
        ds = self._roles()
        self.assertEqual([d["name"] for d in web.list_datasets(ds)], ["a", "old"])
        self.assertEqual([d["name"] for d in json.loads(get("/api/datasets")[2])], ["a", "old"])

    def test_pass_refused_for_a_train_dataset(self):
        self._roles()
        for name in ("t", "v", "c", "h"):
            self.assertEqual(post("/api/pass", {"dataset": name}), (400, {"error": "unknown dataset"}))
        self.assertFalse(state()["running"])

    def test_unknown_dataset_and_big_body(self):
        self.assertEqual(post("/api/pass", {"dataset": "../x"})[0], 400)
        self.assertEqual(post("/api/pass", {"dataset": "ion"})[0], 400)
        self.assertEqual(post("/api/pass", b"[1]")[0], 400)
        self.assertEqual(post("/api/pass", b"{not json")[0], 400)
        self.assertEqual(post("/api/pass", b"[" * 1024)[0], 400)                 # nested too deep for json
        self.assertEqual(post("/api/pass", json.dumps({"dataset": "sample", "pad": "x" * 2048}).encode())[0], 413)
        self.assertFalse(state()["running"])

    def test_a_late_viewer_gets_the_state_first(self):
        self.assertEqual(post("/api/pass", {"dataset": "sample"})[0], 202)
        self.assertTrue(wait(lambda: len(state()["rows"]) == 1, 2))
        with urllib.request.urlopen(URL + "/events", timeout=5) as r:
            self.assertEqual(r.headers["Content-Type"], "text/event-stream")
            self.assertEqual(r.headers["Cache-Control"], "no-cache")
            kind, data = read_event(r)
            self.assertEqual(kind, "state")
            self.assertTrue(data["running"])
            self.assertEqual([x["key"] for x in data["rows"]], ["one"])
            later = []
            while not later or later[-1][0] != "end":
                kind, data = read_event(r)
                if kind != "phase":                     # the fake's phase events come and go between captures
                    later.append((kind, data.get("key")))
            self.assertEqual(later, [("capture", "two"), ("end", None)])

    def test_reports_path_refused(self):
        pic = os.path.join(BASE, "reports", "x", "picture")
        os.makedirs(pic)
        open(os.path.join(BASE, "reports", "x", "pass.json"), "w").write("{}\n")
        open(os.path.join(pic, "a.jpg"), "wb").write(b"\xff\xd8\xff")
        os.makedirs(os.path.join(BASE, "reports", "x", "other"))
        open(os.path.join(BASE, "reports", "x", "other", "a.jpg"), "wb").write(b"\xff\xd8\xff")
        for bad in ("/reports/x/picture/..%2Fpass.json", "/reports/x/other/a.jpg", "/reports/../x/picture/a.jpg",
                    "/reports/x/picture/..", "/reports/x/picture/.hidden", "/reports/%2e%2e/picture/a.jpg"):
            self.assertEqual(get(bad)[0], 404, bad)
        code, headers, body = get("/reports/x/picture/a.jpg")
        self.assertEqual((code, headers["Content-Type"], body), (200, "image/jpeg", b"\xff\xd8\xff"))

    def test_page_served(self):
        code, headers, body = get("/")
        self.assertEqual(code, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        self.assertIn(b"Start pass", body)
        for name in ("page.js", "page.css"):
            self.assertEqual(get("/" + name)[0], 200)
        js = open(os.path.join(PAGE, "page.js")).read()
        # nothing is loaded from elsewhere; the one outside address is the pattern a CWE link must match, opened only
        # when a visitor clicks it (mitre.org's page of that weakness)
        cwe_link = r"https:\/\/cwe\.mitre\.org\/data\/definitions\/"
        self.assertEqual(js.count(cwe_link), 1)
        for name in ("index.html", "page.js", "page.css"):
            text = open(os.path.join(PAGE, name)).read().replace(cwe_link, "")
            self.assertIsNone(re.search(r"https?:", text), name)
        self.assertNotIn("innerHTML", js)
        self.assertIn(score.CREDIT, js)

    def test_connections_capped(self):
        held = [idle_socket() for _ in range(3)]
        try:
            self.assertTrue(wait(lambda: self.srv.connections == 3, 2), self.srv.connections)
            extra = idle_socket()
            self.assertTrue(closed_by_server(extra), "the 4th connection is closed at once")
            extra.close()
            self.assertTrue(wait(lambda: self.srv.connections == 3, 1))
            held.pop().close()                          # one slot comes free when its handler ends
            self.assertTrue(wait(lambda: self.srv.connections == 2, 2), self.srv.connections)
            self.assertEqual(get("/api/state")[0], 200)
        finally:
            for x in held:
                x.close()
        self.assertTrue(wait(lambda: self.srv.connections == 0, 2), self.srv.connections)

    def test_streams_per_address_capped(self):
        streams = []
        try:
            for _ in range(2):
                r = urllib.request.urlopen(URL + "/events", timeout=5)
                streams.append(r)
                self.assertEqual(read_event(r)[0], "state")
            code, _, body = get("/events")
            self.assertEqual(code, 429)
            self.assertIn("error", json.loads(body))
            streams.pop().close()
            self.assertTrue(wait(lambda: len(self.srv.clients) == 1, 3), len(self.srv.clients))
            with urllib.request.urlopen(URL + "/events", timeout=5) as r:
                self.assertEqual(read_event(r)[0], "state")
        finally:
            for r in streams:
                r.close()

    def test_slow_request_head_cut_off(self):
        s = idle_socket()
        t0 = time.time()
        s.sendall(b"GET /api/state HTTP/1.0\r\n")
        cut, got = False, b""
        while time.time() - t0 < 5 and not cut:
            try:
                s.sendall(b"X")                         # one header byte at a time, well inside any recv timeout
            except OSError:
                cut = True
                break
            s.settimeout(0.3)
            try:
                d = s.recv(1024)
                got += d
                cut = d == b""
            except socket.timeout:
                pass
            except OSError:
                cut = True
        took = time.time() - t0
        s.close()
        self.assertTrue(cut, "still connected after %.1f s" % took)
        self.assertLess(took, 3.0)
        self.assertGreater(took, 0.8)
        self.assertNotIn(b"200", got)
        self.assertTrue(wait(lambda: self.srv.connections == 0, 2), self.srv.connections)
        self.assertEqual(get("/api/state")[0], 200)


if __name__ == "__main__":
    r = unittest.TextTestRunner(stream=open(os.devnull, "w")).run(unittest.TestSuite([unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Originals, Take, T)]))
    if not r.wasSuccessful():
        for _, tb in r.failures + r.errors:
            print(tb)
        sys.exit(1)
    print("test_web: all passed (%d tests)" % r.testsRun)
