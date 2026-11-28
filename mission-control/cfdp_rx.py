#!/usr/bin/env python3
"""The ground station's Class 1 CFDP receiver (CCSDS 727.0-B-5), standard library only.

decode(raw) reads one PDU; Receiver collects the PDUs of each transaction (keyed by source entity
and sequence number), checks the file checksum and writes the finished file under out_dir/files.
Receiver.pdu() and Receiver.tick() return events (dicts with an "event" key):

  file         a transaction ended: src, seq, name, size, md5, complete, checksum_ok, pdus, path
  late         a PDU for a transaction that has already ended: src, seq, kind
  undecodable  a PDU that did not decode, or whose CRC is wrong: octets
"""
import hashlib
import os
import tempfile

KINDS = {7: "metadata", 4: "eof"}


def _crc16(b):
    c = 0xFFFF
    for x in b:
        c ^= x << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def _table():
    out = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        out.append(c)
    return out


_T = _table()


def crc32c(data):
    c = 0xFFFFFFFF
    for x in data:
        c = _T[(c ^ x) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def modular(data):
    s = 0
    for i in range(0, len(data), 4):
        s = (s + int.from_bytes(data[i:i + 4].ljust(4, b"\0"), "big")) & 0xFFFFFFFF
    return s


def _lv(b, pos):
    """(text, next position) of a length-value string, or None"""
    if pos >= len(b) or pos + 1 + b[pos] > len(b):
        return None
    try:
        return b[pos + 1:pos + 1 + b[pos]].decode("utf-8"), pos + 1 + b[pos]
    except UnicodeDecodeError:
        return None


def decode(raw):
    """a dict for one PDU, or None when the header or the body does not decode"""
    if len(raw) < 4 or raw[0] >> 5 != 1:
        return None
    crc = bool(raw[0] & 2)
    n = int.from_bytes(raw[1:3], "big")
    idl, sl = ((raw[3] >> 4) & 7) + 1, (raw[3] & 7) + 1
    h = 4 + 2 * idl + sl
    if len(raw) < h + n or n < (2 if crc else 0):
        return None
    out = {"src": int.from_bytes(raw[4:4 + idl], "big"),
           "seq": int.from_bytes(raw[4 + idl:4 + idl + sl], "big"),
           "dst": int.from_bytes(raw[4 + idl + sl:h], "big"), "crc_ok": None}
    if crc:
        out["crc_ok"] = _crc16(raw[:h + n - 2]) == int.from_bytes(raw[h + n - 2:h + n], "big")
    body = raw[h:h + n - (2 if crc else 0)]
    if raw[0] & 0x10:
        if len(body) < 4:
            return None
        out.update(kind="filedata", offset=int.from_bytes(body[:4], "big"), data=body[4:])
    elif not body:
        return None
    elif body[0] == 7:
        if len(body) < 6:
            return None
        s = _lv(body, 6)
        d = s and _lv(body, s[1])
        if not d:
            return None
        out.update(kind="metadata", cksum_type=body[1] & 15, size=int.from_bytes(body[2:6], "big"),
                   src_name=s[0], dst_name=d[0])
    elif body[0] == 4:
        if len(body) < 10:
            return None
        out.update(kind="eof", cond=body[1] >> 4, checksum=int.from_bytes(body[2:6], "big"),
                   size=int.from_bytes(body[6:10], "big"))
    else:
        out["kind"] = "other"
    return out


class _Tx:
    def __init__(self):
        self.meta = self.eof = None
        self.parts = []                  # (offset, data) in arrival order; memory is what arrived
        self.offsets = set()
        self.pdus = 0
        self.last = 0.0

    def add(self, offset, data):
        n = self.known()
        if offset in self.offsets or (n is not None and offset >= n):
            return
        self.offsets.add(offset)
        self.parts.append((offset, data if n is None else data[:n - offset]))

    def known(self):
        return self.eof["size"] if self.eof else self.meta["size"] if self.meta else None

    def complete(self):
        n = self.known()
        if not (self.meta and self.eof) or sum(len(d) for _, d in self.parts) < n:
            return False
        reach = 0
        for o, d in sorted((o, len(d)) for o, d in self.parts):
            if o > reach:
                break
            reach = max(reach, min(o + d, n))
        return reach >= n

    def assemble(self):
        """the file: the first arrival wins for every octet; only called once complete"""
        n = self.known()
        buf, have = bytearray(n), bytearray(n)
        for o, d in self.parts:
            d = d[:max(0, n - o)]
            e = o + len(d)
            if have.find(1, o, e) < 0:
                buf[o:e] = d
                have[o:e] = b"\1" * len(d)
            else:
                for i, x in enumerate(d):
                    if not have[o + i]:
                        buf[o + i] = x
                        have[o + i] = 1
        return bytes(buf)


class Receiver:
    def __init__(self, out_dir, incomplete_s=5.0):
        self.out_dir = out_dir
        self.incomplete_s = incomplete_s
        self.open = {}
        self.done = set()

    def pdu(self, raw, now):
        d = decode(raw)
        if d is None or d["crc_ok"] is False:
            return [{"event": "undecodable", "octets": len(raw)}]
        key = (d["src"], d["seq"])
        if key in self.done:
            return [{"event": "late", "src": d["src"], "seq": d["seq"], "kind": d["kind"]}]
        tx = self.open.setdefault(key, _Tx())
        tx.pdus += 1
        tx.last = now
        if d["kind"] == "metadata":
            tx.meta = tx.meta or d
        elif d["kind"] == "eof":
            tx.eof = tx.eof or d
        elif d["kind"] == "filedata":
            tx.add(d["offset"], d["data"])
        return [self._finish(key, True)] if tx.complete() else []

    def tick(self, now):
        return [self._finish(k, False) for k, tx in list(self.open.items()) if now - tx.last > self.incomplete_s]

    def _finish(self, key, complete):
        tx = self.open.pop(key)
        self.done.add(key)
        size = tx.known() or max([o + len(d) for o, d in tx.parts] or [0])
        name = tx.meta["dst_name"] if tx.meta else None
        ev = {"event": "file", "src": key[0], "seq": key[1], "name": name, "size": size, "md5": None,
              "complete": complete, "checksum_ok": None, "pdus": tx.pdus, "path": None}
        if not complete:
            return ev
        data = tx.assemble()
        ev["md5"] = hashlib.md5(data).hexdigest()
        kind = tx.meta["cksum_type"]
        if kind == 0:
            ev["checksum_ok"] = modular(data) == tx.eof["checksum"]
        elif kind == 2:
            ev["checksum_ok"] = crc32c(data) == tx.eof["checksum"]
        if ev["checksum_ok"] is not False and name not in ("", ".", "..") \
                and not any(c in name for c in "/\\\0"):
            ev["path"], err = self._write(name, key[1], data)
            if err:
                ev["error"] = err
        return ev

    def _write(self, name, seq, data):
        """(path, error): the file lands in files/ under a name that is not taken; written through a
        temporary file in .tmp/, a folder no CFDP name can reach"""
        tmp = None
        try:
            d = os.path.join(self.out_dir, "files")
            os.makedirs(d, exist_ok=True)
            os.makedirs(os.path.join(self.out_dir, ".tmp"), exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=os.path.join(self.out_dir, ".tmp"))
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            final, k = name, 0
            while os.path.lexists(os.path.join(d, final)):
                final = "%s.%d" % (name, seq) + (".%d" % k if k else "")
                k += 1
            os.replace(tmp, os.path.join(d, final))
            return "files/" + final, None
        except OSError as e:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)
            return None, str(e)
