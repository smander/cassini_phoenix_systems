#!/usr/bin/env python3
"""Mission Control's live page and its server (standard library only).

  web.py --root DIR --datasets DIR --satellite URL --idle-close-s S --port P [--host H]
         [--keep 20] [--min-free-gb 2] [--gap-s 30]

A visitor picks a dataset and presses "Start pass"; the pass (passrun.run_pass) runs in a thread of this server, and
every viewer follows it by server-sent events. Only one pass runs at a time; everyone else watches it. The page
offers nothing else: no upload, no settings.

  GET  /                           the page (page/index.html), /page.js and /page.css
  GET  /api/datasets               [{"name", "kind", "captures", "copernicus"}]: the folders of --datasets whose
                                   dataset.json has kind attacks or product, sorted by name (nested sets are not)
  GET  /api/neural                 {"modes": ["report", "either", "both"], "default"}: the neural decisions
  POST /api/pass                   {"dataset", "neural" (optional: one of the modes, else --neural)} (at most
                                   1 KiB): 202 {"id"}, 409 while a pass runs, 429 within
                                   --gap-s of the end of the last pass, 503 while --root has less than
                                   --min-free-gb free, 400, 413; every refusal is {"error"}
  GET  /api/state                  {"running", "id", "dataset", "info", "phase", "sent", "rows", "totals", "error",
                                   "picture", "neural" (the pass's neural decision)}; after the end event, phase is {"step": "done"}
  GET  /events                     the event stream: first `state` (the same object as /api/state), then `phase`,
                                   `send_error`, `capture`, `end` and `error` as the pass emits them, and a new
                                   `state` when a pass starts; at most 100 viewers (503 beyond) and 4 from one
                                   address (429 beyond; the page retries)
  GET  /reports/<id>/picture/<n>   a .jpg, .png or .json file of reports/<id>/picture/ under --root
  GET  /datasets/<name>/picture.jpg the reference radar picture of a listed dataset (a product prepared with --picture)
  GET  /api/packets/<id>/<file>?at=N,M  the Sentinel-1 packets of a file the ground received in pass <id> (packets.py
                                   inspect): the packets asked for and those that differ from the original piece of
                                   the product; 404 when the ground no longer has the file (it keeps the last pass's)

On start-up the server ends a pass that control/current names and that has no reports/<id>/pass.json (it was cut
off when the server stopped), by touching control/<id>/end. The pass id is YYYYMMDDTHHMMSSZ-<dataset> (UTC). --host is 0.0.0.0 by default, as the container needs. When a pass
ends, only the newest --keep pass folders of reports/ and of control/ stay (the order of the ids' names is the order
of time; the pass that just ran is never pruned). annexa prunes records/ and the ground ground/ the same way.

One host cannot take the server down: at most 256 open connections in all and 32 from one address (one more is
closed at once, before a thread starts for it), and a request's line, headers and body must arrive within 10 s in
all (a watchdog thread cuts the socket), not 30 s per read. make_server takes these four limits as keywords.
"""
import argparse
import json
import math
import os
import queue
import re
import select
import shutil
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import passrun  # noqa: E402 - it puts prepare/ on the path, which packets needs
import packets  # noqa: E402
import score  # noqa: E402

PAGE = os.path.join(HERE, "page")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/page.js": ("page.js", "text/javascript; charset=utf-8"),
          "/page.css": ("page.css", "text/css; charset=utf-8")}
PICTURE_TYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".json": "application/json"}
PLAIN = re.compile(r"^[A-Za-z0-9._-]+$")
KINDS = ("attacks", "product")
MAX_BODY = 1024
MAX_CLIENTS = 100
QUEUE_MAX = 256          # events a viewer may fall behind before it is dropped (its EventSource reconnects)
PING_S = 15.0
MAX_CONNECTIONS = 256    # open connections in all; one more is closed at once, before a thread starts
MAX_PER_ADDRESS = 32     # open connections from one address
MAX_STREAMS_PER_ADDRESS = 4   # /events streams from one address; one more gets 429
HEAD_DEADLINE_S = 10.0   # for the request line and headers together (and a POST body), not per recv
WATCH_S = 0.1
KEEP = 20                # pass folders of reports/ and control/ kept
MIN_FREE_GB = 2.0        # no pass starts while --root has less free
GAP_S = 30.0             # no pass starts this soon after the last one ended
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


REFERENCE_PICTURES = ("picture-colour-1500.jpg", "picture-vv-1500.jpg")   # the product's radar picture, as prepared


def reference_picture(datasets, name):
    """the path of a dataset's reference radar picture (inputs/reference/, made by prepare.py --picture), or None"""
    for f in REFERENCE_PICTURES:
        p = os.path.join(datasets, name, "inputs", "reference", f)
        if os.path.isfile(p):
            return p
    return None


def _tag(xml, pattern):
    m = re.search(pattern, xml)
    return m.group(1).strip() if m else None


def take_info(datasets, safe):
    """what a product's manifest.safe (under datasets/raw/<safe>/) says about its take: {"platform", "mode", "pass",
    "orbit", "relative_orbit", "start", "stop", "footprint": [[lat, lon], ...]}, or None without a manifest or a
    footprint. Read for the page's map; nothing here is checked by annexa"""
    if not isinstance(safe, str) or not PLAIN.match(safe) or safe.startswith("."):
        return None
    try:
        with open(os.path.join(datasets, "raw", safe, "manifest.safe"), encoding="utf-8", errors="replace") as f:
            xml = f.read(4 * 1024 * 1024)
    except OSError:
        return None
    coords = _tag(xml, r"<(?:\w+:)?coordinates[^>]*>([^<]+)<")
    try:
        footprint = [[float(a), float(b)] for a, b in (p.split(",") for p in coords.split())] if coords else []
    except ValueError:
        footprint = []
    if len(footprint) < 3:
        return None

    def num(v):
        return int(v) if v and v.isdigit() else None
    family, number = _tag(xml, r"<(?:\w+:)?familyName>([^<]+)<"), _tag(xml, r"<(?:\w+:)?number>([^<]+)<")
    return {"platform": (family + (number or "")) if family else None,
            "mode": _tag(xml, r"<(?:\w+:)?mode>([^<]+)<"), "pass": _tag(xml, r"<(?:\w+:)?pass>([^<]+)<"),
            "orbit": num(_tag(xml, r"<(?:\w+:)?orbitNumber[^>]*>([^<]+)<")),
            "relative_orbit": num(_tag(xml, r"<(?:\w+:)?relativeOrbitNumber[^>]*>([^<]+)<")),
            "start": _tag(xml, r"<(?:\w+:)?startTime>([^<]+)<"), "stop": _tag(xml, r"<(?:\w+:)?stopTime>([^<]+)<"),
            "footprint": footprint}


def _take(datasets, name, info):
    """take_info of a product dataset, with ground_range_km (the swath's near and far ground range, from its
    reference picture's picture.json) when that is there"""
    if info.get("kind") != "product":
        return None
    t = take_info(datasets, info.get("name"))
    if t is not None:
        try:
            with open(os.path.join(datasets, name, "inputs", "reference", "picture.json"), "rb") as f:
                g = json.loads(f.read()).get("ground_range_km")
            if isinstance(g, list) and len(g) == 2 and all(isinstance(x, (int, float)) for x in g):
                t["ground_range_km"] = g
        except (OSError, ValueError, AttributeError):
            pass
    return t


def packet_view(root, datasets, pass_id, name, dataset, at):
    """packets.inspect of ground/<pass_id>/files/<name>, compared with the original piece: datasets/<dataset>/inputs/
    originals/<name> when that is there (deploy/cloudflare/stage.py puts it in the lean image), else the bytes the
    dataset's answer names (source, offset, octets) in datasets/raw/<product>/; None when the ground has no such file"""
    full = os.path.join(root, "ground", pass_id, "files", name)
    if not os.path.isfile(full) or os.path.getsize(full) > 64 * 1024 * 1024:
        return None
    with open(full, "rb") as f:
        received = f.read()
    original = None
    try:
        with open(os.path.join(datasets, dataset, "dataset.json"), "rb") as f:
            product = json.loads(f.read()).get("name")
        with open(os.path.join(datasets, dataset, "answers.json"), "rb") as f:
            ans = json.loads(f.read())
        ans = ans.get("answers", []) if isinstance(ans, dict) else ans
        a = next((x for x in ans if isinstance(x, dict) and (x.get("name") or x.get("key")) == name), None)
        src, off, n = (a or {}).get("source"), (a or {}).get("offset"), (a or {}).get("octets")
        staged = os.path.join(datasets, dataset, "inputs", "originals", name)
        if os.path.isfile(staged):                   # a lean image carries only the originals that can differ
            with open(staged, "rb") as f:
                original = f.read(64 * 1024 * 1024)
        elif (isinstance(product, str) and PLAIN.match(product) and isinstance(src, str) and PLAIN.match(src)
                and isinstance(off, int) and isinstance(n, int) and 0 <= n <= 64 * 1024 * 1024):
            with open(os.path.join(datasets, "raw", product, src), "rb") as f:
                f.seek(off)
                original = f.read(n)
    except (OSError, ValueError, AttributeError, TypeError):
        original = None
    out = packets.inspect(received, original, at=at)
    out["file"] = name
    return out


def list_datasets(datasets):
    """[{"name", "kind", "captures", "copernicus", "picture"}] of the top-level folders whose dataset.json has kind
    attacks or product; a folder whose dataset.json cannot be read, or whose role is neither absent nor attack, is
    left out. picture: the dataset has a reference radar picture (GET /datasets/<name>/picture.jpg); take: take_info
    of the product it was made from, or None"""
    out = []
    try:
        names = sorted(os.listdir(datasets))
    except OSError:
        return out
    for name in names:
        if not PLAIN.match(name) or name.startswith("."):
            continue
        try:
            with open(os.path.join(datasets, name, "dataset.json"), "rb") as f:
                info = json.loads(f.read())
        except (OSError, ValueError):
            continue
        if not isinstance(info, dict) or info.get("kind") not in KINDS or not isinstance(info.get("captures"), list):
            continue
        if info.get("role") not in (None, "attack"):   # train, validate or anything else: never offered for a pass
            continue
        out.append({"name": name, "kind": info["kind"], "captures": len(info["captures"]),
                    "copernicus": info.get("copernicus"), "picture": reference_picture(datasets, name) is not None,
                    "take": _take(datasets, name, info)})
    return out


def _info(datasets, name, pass_id):
    """the dataset's info for the page: dataset.json without its capture list, with n_captures, id and dataset"""
    try:
        with open(os.path.join(datasets, name, "dataset.json"), "rb") as f:
            info = json.loads(f.read())
    except (OSError, ValueError):
        info = {}
    return _slim(info, pass_id, name)


def _slim(info, pass_id, name):
    info = dict(info) if isinstance(info, dict) else {}
    caps = info.pop("captures", None)
    if isinstance(caps, list):
        info["n_captures"] = len(caps)
    info["id"], info["dataset"] = pass_id, name
    return info


def free_octets(root):
    """the octets free on the file system of root, for an unprivileged writer"""
    st = os.statvfs(root)
    return st.f_bavail * st.f_frsize


def prune(folder, keep, never=None):
    """delete the oldest pass folders of `folder` beyond `keep` (by name: the ids begin with their UTC time); never
    `never` (the running pass), nor a name that starts with a dot, nor a file"""
    try:
        names = sorted(n for n in os.listdir(folder) if not n.startswith(".") and os.path.isdir(os.path.join(folder, n)))
    except OSError:
        return
    extra = len(names) - keep
    for n in names:
        if extra <= 0:
            break
        if n == never:
            continue
        shutil.rmtree(os.path.join(folder, n), ignore_errors=True)
        extra -= 1


def end_orphan(root):
    """a pass that control/current names and that has no reports/<id>/pass.json was cut off (this server stopped
    while it ran): touch its control/<id>/end, so annexa and the ground do not take it up again"""
    try:
        with open(os.path.join(root, "control", "current")) as f:
            pid = f.read().strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not PLAIN.match(pid) or pid.startswith(".") or os.path.exists(os.path.join(root, "reports", pid, "pass.json")):
        return None
    try:
        open(os.path.join(root, "control", pid, "end"), "a").close()
    except OSError:
        return None
    return pid


def _empty_state():
    return {"running": False, "id": None, "dataset": None, "info": None, "phase": None, "sent": 0, "rows": [],
            "totals": None, "error": None, "picture": None, "neural": None}


class _Client:
    def __init__(self, addr):
        self.q = queue.Queue(maxsize=QUEUE_MAX)
        self.dead = False
        self.addr = addr


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, root, datasets, satellite_url, idle_close_s, runner, max_connections=MAX_CONNECTIONS,
                 max_per_address=MAX_PER_ADDRESS, max_streams_per_address=MAX_STREAMS_PER_ADDRESS,
                 head_deadline_s=HEAD_DEADLINE_S, keep=KEEP, min_free_gb=MIN_FREE_GB, gap_s=GAP_S, free=free_octets,
                 rate=passrun.SAT_RATE, fwd_rate=passrun.FWD_RATE, neural="report"):
        if neural not in score.MODES:
            raise ValueError("unknown neural decision %r" % (neural,))
        self.neural = neural                     # the neural decision of a pass that names none
        self.root, self.datasets, self.satellite_url = root, datasets, satellite_url
        self.rates = {"rate": rate, "fwd_rate": fwd_rate}   # the satellite's --rate and annexa's RATE, octets/s
        self.keep, self.min_free_gb, self.gap_s, self.free = keep, float(min_free_gb), float(gap_s), free
        self.ended_at = None                     # time.monotonic() when the last pass ended
        self.idle_close_s, self.runner = idle_close_s, runner
        self.max_connections, self.max_per_address = max_connections, max_per_address
        self.max_streams_per_address, self.head_deadline_s = max_streams_per_address, head_deadline_s
        self.quiet = False
        self.conn_lock = threading.Lock()        # guards connections, per_address and deadlines
        self.connections = 0
        self.per_address = {}
        self.deadlines = {}                      # handler -> (time, socket): cut the socket when the time passes
        self.watch_stop = threading.Event()
        self.pass_lock = threading.Lock()        # held while a pass runs
        self.lock = threading.Lock()             # guards state, clients and last_id
        self.state = _empty_state()
        self.clients = []
        self.last_id = None
        self.closing = False
        super().__init__(addr, Handler)
        self.orphan = end_orphan(root)           # the id of a pass that was cut off and is now ended, or None
        threading.Thread(target=self._watch, daemon=True).start()

    # --- connections: the caps, and the deadline for a request's head ---

    def process_request(self, request, client_address):
        """count the connection, or close it at once when a cap is reached (no thread is started for it)"""
        a = client_address[0]
        with self.conn_lock:
            ok = self.connections < self.max_connections and self.per_address.get(a, 0) < self.max_per_address
            if ok:
                self.connections += 1
                self.per_address[a] = self.per_address.get(a, 0) + 1
        if not ok:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:                    # the thread did not start: give the slot back
            self._release(a)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(client_address[0])

    def _release(self, a):
        with self.conn_lock:
            self.connections -= 1
            n = self.per_address.get(a, 0) - 1
            if n > 0:
                self.per_address[a] = n
            else:
                self.per_address.pop(a, None)

    def arm(self, handler, sock):
        with self.conn_lock:
            self.deadlines[handler] = (time.monotonic() + self.head_deadline_s, sock)

    def disarm(self, handler):
        """False when the deadline had already cut the request"""
        with self.conn_lock:
            return self.deadlines.pop(handler, None) is not None or not getattr(handler, "cut", False)

    def _watch(self):
        while not self.watch_stop.wait(WATCH_S):
            now = time.monotonic()
            with self.conn_lock:
                late = [(h, sk) for h, (t, sk) in self.deadlines.items() if t <= now]
                for h, _ in late:
                    del self.deadlines[h]
                    h.cut = True
            for _, sk in late:
                try:
                    sk.shutdown(socket.SHUT_RDWR)  # the blocked read returns at once; the handler then ends
                except OSError:
                    pass

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], OSError):   # a peer gone, or a request cut by its deadline
            return
        super().handle_error(request, client_address)

    # --- the state and its viewers (callers hold self.lock) ---

    def _broadcast(self, kind, data):
        msg = ("event: %s\ndata: %s\n\n" % (kind, json.dumps(data, separators=(",", ":")))).encode()
        for c in list(self.clients):
            try:
                c.q.put_nowait(msg)
            except queue.Full:                   # a slow or dead viewer never holds up the pass
                c.dead = True
                self.clients.remove(c)

    def emit(self, kind, data):
        """passrun's emit: update the state, then send the event to every viewer, under one lock"""
        with self.lock:
            s = self.state
            if kind == "phase":
                data = dict(data, sent=s["sent"])
                s["phase"] = data
            elif kind == "capture":
                s["rows"].append(data)
            elif kind == "end":
                data = dict(data, info=_slim(data.get("info"), s["id"], s["dataset"]))
                s["rows"] = list(data.get("rows") or s["rows"])
                s["totals"], s["picture"], s["info"] = data.get("totals"), data.get("picture"), data["info"]
                s["running"] = False
                s["phase"] = {"step": "done", "sent": s["sent"]}   # the last phase, for a viewer who comes later
            elif kind == "error":
                s["error"], s["running"] = data.get("error"), False
            self._broadcast(kind, data)

    def snapshot(self):
        with self.lock:
            return json.loads(json.dumps(self.state))

    def subscribe(self, addr):
        """(client, the state as JSON) taken together, so no event is missed or repeated; or (code, error) when
        there are MAX_CLIENTS viewers (503) or max_streams_per_address from this address (429)"""
        with self.lock:
            if len(self.clients) >= MAX_CLIENTS:
                return 503, "too many viewers"
            if sum(1 for c in self.clients if c.addr == addr) >= self.max_streams_per_address:
                return 429, "too many event streams from this address"
            c = _Client(addr)
            self.clients.append(c)
            return c, json.dumps(self.state, separators=(",", ":"))

    def unsubscribe(self, c):
        with self.lock:
            c.dead = True
            if c in self.clients:
                self.clients.remove(c)

    # --- passes ---

    def _refusal(self):
        """(code, {"error"}) when no pass may start now (the caller holds pass_lock), else None"""
        if self.ended_at is not None:
            left = self.gap_s - (time.monotonic() - self.ended_at)
            if left > 0:
                return 429, {"error": "the next pass can start in %d s" % max(1, math.ceil(left))}
        try:
            free = self.free(self.root)
        except OSError as e:
            return 503, {"error": "the free disk space cannot be read (%s)" % e.strerror}
        if free < self.min_free_gb * 1e9:
            return 503, {"error": "the disk is nearly full: %.1f GB free, a pass needs %g GB" %
                         (free / 1e9, self.min_free_gb)}
        return None

    def start_pass(self, name, neural=None):
        """(202, {"id"}), or (409, 429 or 503, {"error"}); neural: one of score.MODES, or None for the default"""
        neural = neural or self.neural
        if not self.pass_lock.acquire(blocking=False):
            return 409, {"error": "a pass is running"}
        try:
            no = self._refusal()
            if no:
                self.pass_lock.release()
                return no
            pass_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + name
            with self.lock:
                if pass_id == self.last_id or os.path.exists(os.path.join(self.root, "reports", pass_id)):
                    self.pass_lock.release()
                    return 409, {"error": "a pass has just ended; try again in a second"}
                self.last_id = pass_id
                self.state = dict(_empty_state(), running=True, id=pass_id, dataset=name,
                                  info=_info(self.datasets, name, pass_id), neural=neural)
                self._broadcast("state", self.state)
            t = threading.Thread(target=self._run, args=(name, pass_id, neural), daemon=True)
            t.start()
        except BaseException:
            self.pass_lock.release()
            raise
        return 202, {"id": pass_id}

    def _send(self):
        base = passrun.http_send(self.satellite_url)

        def send(dataset_name, capture_file, **kw):
            res = base(dataset_name, capture_file, **kw)
            with self.lock:
                n = res.get("pdus", 0) if isinstance(res, dict) else 0
                self.state["sent"] += n if isinstance(n, int) else 0
            return res
        return send

    def _run(self, name, pass_id, neural):
        try:
            p = self.runner(os.path.join(self.datasets, name), pass_id, self.root, self._send(), self.emit,
                            self.idle_close_s, neural=neural, **self.rates)
            with self.lock:
                ended = not self.state["running"]
            if not ended:                        # the runner returned without its end event
                if isinstance(p, dict) and p.get("error"):
                    self.emit("error", {"error": str(p["error"])})
                else:
                    self.emit("end", p if isinstance(p, dict) else {})
        except passrun.PassError as e:           # run_pass has written pass.json and emitted the error
            with self.lock:
                ended = not self.state["running"]
            if not ended:
                self.emit("error", {"error": str(e)})
        except BaseException as e:               # noqa: BLE001 - whatever escapes is the pass's error
            self.emit("error", {"error": "%s: %s" % (type(e).__name__, e)})
        finally:
            with self.lock:
                if self.state["running"]:
                    self.state["running"] = False
                    self.state["error"] = self.state["error"] or "the pass stopped"
                    self._broadcast("error", {"error": self.state["error"]})
            try:
                for sub in ("reports", "control"):
                    prune(os.path.join(self.root, sub), self.keep, never=pass_id)
            finally:
                self.ended_at = time.monotonic()
                self.pass_lock.release()

    def server_close(self):
        self.watch_stop.set()
        with self.lock:
            self.closing = True
            for c in self.clients:
                c.dead = True
            self.clients = []
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    server_version = "mission-control"
    sys_version = ""
    timeout = 30
    cut = False

    def handle(self):
        self.server.arm(self, self.connection)
        try:
            super().handle()
        finally:
            self.server.disarm(self)

    def _head_done(self):
        """the request's head (and body) arrived in time: stop its deadline; False when the deadline cut it"""
        if not self.server.disarm(self) or self.cut:
            self.close_connection = True
            return False
        return True

    def log_message(self, fmt, *args):
        if not self.server.quiet:
            sys.stderr.write("web: %s %s\n" % (self.address_string(), fmt % args))

    def _headers(self, code, ctype, length=None, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()

    def _body(self, code, ctype, data, extra=()):
        self._headers(code, ctype, len(data), extra)
        self.wfile.write(data)

    def _json(self, code, obj):
        self._body(code, "application/json", (json.dumps(obj) + "\n").encode(), [("Cache-Control", "no-cache")])

    def _not_found(self):
        self._json(404, {"error": "not found"})

    def do_GET(self):
        if not self._head_done():
            return
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path in STATIC:
            name, ctype = STATIC[path]
            try:
                with open(os.path.join(PAGE, name), "rb") as f:
                    data = f.read()
            except OSError:
                return self._not_found()
            return self._body(200, ctype, data, [("Cache-Control", "no-cache")])
        if path == "/api/datasets":
            return self._json(200, list_datasets(self.server.datasets))
        if path == "/api/neural":
            return self._json(200, {"modes": list(score.MODES), "default": self.server.neural})
        if path == "/api/state":
            return self._json(200, self.server.snapshot())
        if path == "/events":
            return self._events()
        if path.startswith("/datasets/"):
            return self._dataset_picture(path)
        if path.startswith("/api/packets/"):
            return self._packets(path, self.path.split("?", 1)[1] if "?" in self.path else "")
        if path.startswith("/reports/"):
            return self._picture(path)
        return self._not_found()

    def _picture(self, path):
        parts = path.split("/")                  # "", "reports", id, "picture", name: never unquoted
        if len(parts) != 5 or parts[3] != "picture":
            return self._not_found()
        pid, name = parts[2], parts[4]
        if not all(PLAIN.match(x) and not x.startswith(".") for x in (pid, name)):
            return self._not_found()
        ctype = PICTURE_TYPES.get(os.path.splitext(name)[1].lower())
        if not ctype:
            return self._not_found()
        base = os.path.realpath(os.path.join(self.server.root, "reports", pid, "picture"))
        full = os.path.realpath(os.path.join(base, name))
        if os.path.dirname(full) != base or not os.path.isfile(full):
            return self._not_found()
        try:
            with open(full, "rb") as f:
                data = f.read()
        except OSError:
            return self._not_found()
        self._body(200, ctype, data, [("Cache-Control", "no-cache")])

    def _packets(self, path, query):
        parts = path.split("/")                  # "", "api", "packets", id, name: never unquoted
        if len(parts) != 5 or not all(PLAIN.match(x) and not x.startswith(".") for x in parts[3:]):
            return self._not_found()
        pid, name = parts[3], parts[4]
        if os.path.basename(name) == "answers.json":
            return self._not_found()
        at = []
        for kv in query.split("&") if query else []:
            k, _, v = kv.partition("=")
            if k == "at" and v:
                try:
                    at = [int(x) for x in v.split(",")[:16]]
                except ValueError:
                    return self._json(400, {"error": "at must be packet numbers, comma separated"})
        with self.server.lock:
            st = dict(self.server.state)
        dataset = st.get("dataset") if st.get("id") == pid else None
        if dataset is None:
            try:
                with open(os.path.join(self.server.root, "reports", pid, "pass.json"), "rb") as f:
                    dataset = json.loads(f.read()).get("dataset")
            except (OSError, ValueError, AttributeError):
                dataset = None
        if not isinstance(dataset, str) or not PLAIN.match(dataset):
            return self._not_found()
        view = packet_view(self.server.root, self.server.datasets, pid, name, dataset, at)
        if view is None:
            return self._json(404, {"error": "the ground has no such file for this pass (it keeps the last pass's files)"})
        return self._json(200, view)

    def _dataset_picture(self, path):
        parts = path.split("/")                  # "", "datasets", name, "picture.jpg": never unquoted
        if len(parts) != 4 or parts[3] != "picture.jpg":
            return self._not_found()
        name = parts[2]
        if name not in [d["name"] for d in list_datasets(self.server.datasets)]:
            return self._not_found()
        full = reference_picture(self.server.datasets, name)
        try:
            with open(full, "rb") as f:
                data = f.read()
        except (OSError, TypeError):
            return self._not_found()
        self._body(200, "image/jpeg", data, [("Cache-Control", "max-age=300")])

    def _events(self):
        c, first = self.server.subscribe(self.client_address[0])
        if isinstance(c, int):
            return self._json(c, {"error": first})
        try:
            self._headers(200, "text/event-stream", extra=[("Cache-Control", "no-cache"), ("X-Accel-Buffering", "no"),
                                                            ("Connection", "close")])
            self.wfile.write(("retry: 3000\nevent: state\ndata: %s\n\n" % first).encode())
            self.wfile.flush()
            last = time.monotonic()
            while not c.dead and not self.server.closing:
                try:
                    msg = c.q.get(timeout=1.0)
                except queue.Empty:
                    if self._peer_gone():        # free the viewer's slot within a second of it leaving
                        break
                    if time.monotonic() - last < PING_S:
                        continue
                    msg = b": ping\n\n"
                if c.dead:
                    break
                self.wfile.write(msg)
                self.wfile.flush()
                last = time.monotonic()
        except OSError:
            pass
        finally:
            self.server.unsubscribe(c)
        self.close_connection = True

    def _peer_gone(self):
        try:
            if not select.select([self.connection], [], [], 0)[0]:
                return False
            return self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True

    def do_POST(self):
        if self.cut:                             # the deadline cut the head
            self.close_connection = True
            return
        path = self.path.split("?", 1)[0]
        if path != "/api/pass":
            return self._not_found()
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._json(411, {"error": "Content-Length is needed"})
        if n < 0:
            return self._json(400, {"error": "bad Content-Length"})
        if n > MAX_BODY:                         # decided from the header; a little is read away so the client
            self.close_connection = True         # gets the answer and not a reset connection
            try:                                 # still under the deadline
                self.connection.settimeout(1)
                self.rfile.read(min(n, 64 * 1024))
            except OSError:
                pass
            if not self._head_done():
                return
            return self._json(413, {"error": "the body is larger than %d octets" % MAX_BODY})
        try:
            raw = self.rfile.read(n)             # under the same deadline as the head
        except OSError:
            raw = b""
        if not self._head_done():
            return
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):   # RecursionError: nested too deep
            return self._json(400, {"error": "the body is not JSON"})
        if not isinstance(body, dict):
            return self._json(400, {"error": "the body is not a JSON object"})
        name = body.get("dataset")
        if not isinstance(name, str) or name not in [d["name"] for d in list_datasets(self.server.datasets)]:
            return self._json(400, {"error": "unknown dataset"})
        neural = body.get("neural")
        if neural is not None and neural not in score.MODES:
            return self._json(400, {"error": "unknown neural decision (one of %s)" % ", ".join(score.MODES)})
        code, obj = self.server.start_pass(name, neural)
        self._json(code, obj)


def make_server(root, datasets, satellite_url, idle_close_s, port, runner=passrun.run_pass, host="127.0.0.1",
                max_connections=MAX_CONNECTIONS, max_per_address=MAX_PER_ADDRESS,
                max_streams_per_address=MAX_STREAMS_PER_ADDRESS, head_deadline_s=HEAD_DEADLINE_S, keep=KEEP,
                min_free_gb=MIN_FREE_GB, gap_s=GAP_S, free=free_octets, rate=passrun.SAT_RATE,
                fwd_rate=passrun.FWD_RATE, neural="report"):
    return Server((host, port), root, datasets, satellite_url, idle_close_s, runner, max_connections,
                  max_per_address, max_streams_per_address, head_deadline_s, keep=keep, min_free_gb=min_free_gb,
                  gap_s=gap_s, free=free, rate=rate, fwd_rate=fwd_rate, neural=neural)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--datasets", required=True)
    ap.add_argument("--satellite", required=True)
    ap.add_argument("--idle-close-s", type=float, default=3.0)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--keep", type=int, default=KEEP, help="pass folders of reports/ and control/ kept (the newest)")
    ap.add_argument("--min-free-gb", type=float, default=MIN_FREE_GB, help="no pass starts with less free on --root")
    ap.add_argument("--gap-s", type=float, default=GAP_S, help="no pass starts this soon after the last one ended")
    ap.add_argument("--rate", type=int, default=passrun.SAT_RATE, help="the satellite's --rate, octets/s")
    ap.add_argument("--fwd-rate", type=int, default=passrun.FWD_RATE, help="annexa's RATE (its forward rate), octets/s")
    ap.add_argument("--neural", default="report", choices=score.MODES,
                    help="the neural decision of a pass that names none (DEMO_NEURO_MODE)")
    a = ap.parse_args()
    if a.rate < 1 or a.fwd_rate < 1:
        sys.exit("web: --rate and --fwd-rate must be at least 1 octet/s")
    srv = make_server(a.root, a.datasets, a.satellite, a.idle_close_s, a.port, host=a.host, keep=a.keep,
                      min_free_gb=a.min_free_gb, gap_s=a.gap_s, rate=a.rate, fwd_rate=a.fwd_rate, neural=a.neural)
    if srv.orphan:
        sys.stderr.write("web: pass %s was cut off; it is ended\n" % srv.orphan)
    sys.stderr.write("web: serving on %s:%d\n" % (a.host, a.port))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
