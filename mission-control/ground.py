#!/usr/bin/env python3
"""The ground station emulator: receives CFDP datagrams, one pass at a time. Standard library only.

  ground.py --listen PORT --control DIR --out DIR [--incomplete-s S] [--keep N]

control/current names the pass. On a new pass id Ground starts a fresh Receiver(out/<id>), writes
out/<id>/ready, and deletes the previous pass's files/ and .tmp/ (its events.jsonl and count.json stay).
Each event is appended, with "t" (wall clock), to out/<id>/events.jsonl; out/<id>/count.json holds
{"pdus", "late"}: every datagram received in the pass, and the late events. When a pass starts, only the newest
--keep (20) pass folders of out/ stay: the older ones are deleted whole (pass ids are YYYYMMDDTHHMMSSZ-<dataset>,
so the order of their names is the order of time).
"""
import argparse
import json
import os
import select
import shutil
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cfdp_rx  # noqa: E402


def warn(msg):
    sys.stderr.write("ground: %s\n" % msg)
    sys.stderr.flush()


def plain(name):
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name and "\0" not in name


class Ground:
    def __init__(self, control, out, incomplete_s, keep=20):
        self.control, self.out, self.incomplete_s, self.keep = control, out, incomplete_s, keep
        self.pid = None
        self.rx = None
        self.pdus = self.late = 0
        self.written = None
        self.failed = None

    def current(self):
        try:
            with open(os.path.join(self.control, "current")) as f:
                name = f.read().strip()
        except (OSError, UnicodeDecodeError):
            return None
        if not plain(name) or os.path.exists(os.path.join(self.control, name, "end")):
            return None                                         # a pass that is over (a restart): left alone
        return name

    def _begin(self, pid):
        if self.pid is not None:
            for d in ("files", ".tmp"):
                shutil.rmtree(os.path.join(self.out, self.pid, d), ignore_errors=True)
        d = os.path.join(self.out, pid)
        os.makedirs(d, exist_ok=True)
        for d2 in ("files", ".tmp"):                            # a repeated id starts clean too
            shutil.rmtree(os.path.join(d, d2), ignore_errors=True)
        for f in ("events.jsonl", "count.json"):
            if os.path.exists(os.path.join(d, f)):
                os.remove(os.path.join(d, f))
        self.pid, self.pdus, self.late, self.written = pid, 0, 0, None
        self.rx = cfdp_rx.Receiver(d, self.incomplete_s)
        self._prune(pid)
        with open(os.path.join(d, "ready"), "w") as f:
            f.write("")

    def _prune(self, pid):
        """delete the oldest pass folders of out/ beyond self.keep; never the running pass `pid`"""
        try:
            names = sorted(n for n in os.listdir(self.out)
                           if not n.startswith(".") and os.path.isdir(os.path.join(self.out, n)))
        except OSError:
            return
        extra = len(names) - self.keep
        for n in names:
            if extra <= 0:
                break
            if n == pid:
                continue
            shutil.rmtree(os.path.join(self.out, n), ignore_errors=True)
            extra -= 1

    def _log(self, events):
        if not events:
            return
        self.late += sum(1 for e in events if e.get("event") == "late")
        try:
            with open(os.path.join(self.out, self.pid, "events.jsonl"), "a") as f:
                for e in events:
                    e = dict(e)
                    e["t"] = time.time()
                    f.write(json.dumps(e) + "\n")
        except (OSError, ValueError, TypeError) as e:
            warn("cannot write events: %s" % e)

    def _count(self):
        if self.written == (self.pdus, self.late):
            return
        p = os.path.join(self.out, self.pid, "count.json")
        try:
            with open(p + ".tmp", "w") as f:
                json.dump({"pdus": self.pdus, "late": self.late}, f)
            os.replace(p + ".tmp", p)
        except OSError as e:
            warn("cannot write count: %s" % e)
            return                                              # self.written unchanged: retried next step
        self.written = (self.pdus, self.late)

    def step(self, sock, now):
        pid = self.current()
        if pid is not None and pid != self.pid:
            try:
                self._begin(pid)
            except OSError as e:
                if self.failed != pid:
                    warn("cannot start pass %s: %s" % (pid, e))
                self.failed = pid
                self.pid, self.rx = pid, None                   # nothing is counted until it is set up
        while True:                                             # receive every waiting datagram
            try:
                raw = sock.recv(70000)
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                break
            if self.rx is None:
                continue                                        # no pass yet: nobody to count it for
            self.pdus += 1                                      # received, whatever happens next
            try:
                self._log(self.rx.pdu(raw, now))
            except Exception as e:                              # noqa: BLE001 - the ground keeps running
                warn("datagram of %d octets not handled: %r" % (len(raw), e))
        if self.rx is not None:
            try:
                self._log(self.rx.tick(now))
            except Exception as e:                              # noqa: BLE001
                warn("tick failed: %r" % e)
            self._count()


RCVBUF = 8 << 20


def listen_socket(port):
    """(the ground's UDP socket on `port`, a line saying the receive buffer it got): Linux caps SO_RCVBUF at
    net.core.rmem_max (and reports twice what it set), so the line shows whether the server needs that raised"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)
    got = s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    s.bind(("0.0.0.0", port))
    s.setblocking(False)
    msg = "receive buffer: asked for %d octets, got %d" % (RCVBUF, got)
    if got < RCVBUF:
        msg += " (less: raise net.core.rmem_max to %d, see deploy/README.md)" % RCVBUF
    return s, msg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--control", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--incomplete-s", type=float, default=5.0)
    ap.add_argument("--keep", type=int, default=20, help="pass folders of --out kept (the newest)")
    a = ap.parse_args()
    s, msg = listen_socket(a.listen)
    warn(msg)
    g = Ground(a.control, a.out, a.incomplete_s, a.keep)
    try:
        while True:
            select.select([s], [], [], 0.2)
            try:
                g.step(s, time.monotonic())
            except Exception as e:                              # noqa: BLE001 - a bad step must not end the pass
                warn("step failed: %r" % e)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
