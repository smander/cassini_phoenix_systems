#!/usr/bin/env python3
"""The satellite emulator: replays a dataset's capture as UDP datagrams, one record per datagram,
paced to a rate. Standard library only.

  satellite.py --datasets DIR --to HOST:PORT --listen PORT --rate N

  POST /send  {"dataset": "sample", "capture": "passes/001.cfdp"}  ->  {"pdus", "octets", "start", "end"}
  GET  /health

HOST of --to is resolved once for each /send (not once for each datagram): a name that does not resolve is a
500 with pdus 0.
"""
import argparse
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1024


def resolve(datasets, dataset, capture):
    """the path of a capture that the named dataset lists; ValueError for anything else"""
    if (not isinstance(dataset, str) or not isinstance(capture, str) or dataset in ("", ".", "..")
            or "/" in dataset or "\\" in dataset or os.sep in dataset or "\0" in dataset):
        raise ValueError("not a dataset name")
    folder = os.path.join(datasets, dataset)
    info = os.path.join(folder, "dataset.json")
    if not os.path.isdir(folder) or not os.path.isfile(info):
        raise ValueError("no such dataset")
    try:
        with open(info, "rb") as f:
            listed = [c["file"] for c in json.loads(f.read())["captures"]]
    except (ValueError, KeyError, TypeError):
        raise ValueError("dataset.json does not list captures") from None
    if capture not in listed:
        raise ValueError("capture is not listed by the dataset")
    return os.path.join(folder, capture)


def _records(path):
    with open(path, "rb") as f:
        while True:
            h = f.read(4)
            if len(h) < 4:
                return
            n = int.from_bytes(h, "big")
            rec = f.read(n)
            if len(rec) < n:
                return
            yield rec


class SendError(Exception):
    """a send failed part way; .partial is {"pdus", "octets", "start", "end"} for what went out"""

    def __init__(self, msg, partial):
        Exception.__init__(self, msg)
        self.partial = partial


def send_capture(path, sock, to, rate, clock=time):
    """send each record as one datagram, paced to rate octets per second (0: no pacing)"""
    pdus = octets = 0
    start = clock.time()
    t0 = clock.monotonic()
    try:
        for rec in _records(path):
            sock.sendto(rec, to)
            pdus += 1
            octets += len(rec)
            if rate > 0:
                ahead = t0 + octets / float(rate) - clock.monotonic()
                if ahead > 0.002:
                    clock.sleep(ahead)
    except OSError as e:                                        # a send, or reading the capture
        raise SendError(str(e), {"pdus": pdus, "octets": octets, "start": start, "end": clock.time()}) from None
    return {"pdus": pdus, "octets": octets, "start": start, "end": clock.time()}


def serve(datasets, to, rate, port, resolver=socket.getaddrinfo):
    """the control server; `to` is (host, port), resolved by `resolver` (socket.getaddrinfo) once for each /send"""
    lock = threading.Lock()                                     # one capture at a time

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def do_GET(self):
            if self.path == "/health":
                self.reply(200, {"ok": True})
            else:
                self.reply(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/send":
                return self.reply(404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0:
                return self.reply(400, {"error": "bad length"})
            if n > MAX_BODY:
                left = min(n, 1 << 20)                          # drain, so the client can read the answer
                while left > 0:
                    got = self.rfile.read(min(left, 65536))
                    if not got:
                        break
                    left -= len(got)
                return self.reply(413, {"error": "body too large"})
            try:
                req = json.loads(self.rfile.read(n) or b"null")
                path = resolve(datasets, req["dataset"], req["capture"])
            except (ValueError, KeyError, TypeError) as e:
                return self.reply(400, {"error": str(e) or "bad request"})
            with lock:
                try:
                    addr = resolver(to[0], to[1], socket.AF_INET, socket.SOCK_DGRAM)[0][4]
                except (OSError, IndexError) as e:
                    return self.reply(500, {"pdus": 0, "octets": 0, "start": time.time(), "end": time.time(),
                                            "error": "cannot resolve %s: %s" % (to[0], e)})
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    res = send_capture(path, s, addr, rate)
                except SendError as e:
                    return self.reply(500, dict(e.partial, error=str(e)))
                finally:
                    s.close()
            self.reply(200, res)

    ThreadingHTTPServer.daemon_threads = True
    return ThreadingHTTPServer(("0.0.0.0", port), H)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", required=True)
    ap.add_argument("--to", required=True, help="HOST:PORT")
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--rate", type=int, default=8000000)
    a = ap.parse_args()
    host, _, port = a.to.rpartition(":")
    if not host or not port.isdigit():
        sys.exit("satellite: --to must be HOST:PORT")
    srv = serve(a.datasets, (host, int(port)), a.rate, a.listen)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
