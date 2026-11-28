"""The dataset folder: what prepare writes and the bench reads (standard library only).

  dataset.json    info, "format", "captures": [{"key", "file"}]
  passes/NNN.cfdp one capture per pass, NNN from 001 in list order
  answers.json, pass-plan.json, published.json
  inputs/<name>   annotation files, the reference

JSON is written with indent=1, sorted keys and a final newline, so the same input gives the
same bytes. renumber() gives a capture's PDUs another transaction sequence number.
"""
import json
import os
import re
import shutil

import ion_attacks as ia

FORMAT = 1
_JSON = ("answers.json", "pass-plan.json", "published.json")


def _dump(path, obj):
    with open(path, "w") as f:
        f.write(json.dumps(obj, indent=1, sort_keys=True) + "\n")


def capture_file(n):
    """the file of capture n (from 1) inside the dataset folder"""
    return "passes/%03d.cfdp" % n


def write(out_dir, info, captures, answers, pass_plan, published, files=None):
    if os.path.exists(out_dir):
        if not os.path.isdir(out_dir) or (os.listdir(out_dir) and not os.path.exists(os.path.join(out_dir, "dataset.json"))):
            raise ValueError("%s: exists, is not empty and is not a dataset" % out_dir)
        shutil.rmtree(out_dir)
    os.makedirs(os.path.join(out_dir, "passes"))
    entries = []
    for n, (key, data) in enumerate(captures, 1):
        rel = capture_file(n)
        with open(os.path.join(out_dir, rel), "wb") as f:
            f.write(data)
        entries.append({"key": key, "file": rel})
    _dump(os.path.join(out_dir, "dataset.json"), dict(info, format=FORMAT, captures=entries))
    _dump(os.path.join(out_dir, "answers.json"), answers)
    _dump(os.path.join(out_dir, "pass-plan.json"), pass_plan)
    _dump(os.path.join(out_dir, "published.json"), published)
    for name, data in (files or {}).items():
        p = os.path.join(out_dir, "inputs", name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)


def read(dir):
    def need(rel):
        p = os.path.join(dir, rel)
        if not os.path.isfile(p):
            raise ValueError("%s: missing %s" % (dir, rel))
        return p

    def load(rel):
        with open(need(rel), "rb") as f:
            try:
                return json.loads(f.read())
            except ValueError:                          # a decoding error, in the JSON or in its UTF-8
                raise ValueError("%s: %s is not valid JSON" % (dir, rel)) from None

    info = load("dataset.json")
    fmt = info.get("format") if isinstance(info, dict) else None
    if fmt != FORMAT:
        raise ValueError("%s: format %s, this bench reads format %d" % (dir, fmt, FORMAT))
    got = {n: load(n) for n in _JSON}
    try:
        caps = [{"key": c["key"], "file": c["file"], "path": need(c["file"])} for c in info["captures"]]
    except (KeyError, TypeError):
        raise ValueError("%s: dataset.json does not list its captures as {\"key\", \"file\"}" % dir) from None
    return {"info": info, "answers": got["answers.json"], "pass_plan": got["pass-plan.json"],
            "published": got["published.json"], "dir": dir, "captures": caps}


def _pdu(raw):
    """the PDU, or None if its header does not decode"""
    if len(raw) < 4:
        return None
    try:
        p = ia.Pdu(raw)
    except IndexError:
        return None
    if p.h > len(raw) - (2 if p.crc else 0):
        return None
    return p


def _one(raw, seq, rename):
    p = _pdu(raw)
    if p is None:
        return raw
    at = 4 + p.idl
    old = int.from_bytes(raw[at:at + p.sql], "big")
    new = seq + (old - 1)
    if new < 0 or new >= 1 << (8 * p.sql):
        raise ValueError("sequence number %d does not fit the %d-octet field of a PDU (old number %d)" % (new, p.sql, old))
    body = p.body
    if not p.file_data and body and body[0] == 7:
        try:
            m = ia.meta_parts(p)
        except (IndexError, ValueError):
            src = None                  # the body does not decode: the Metadata PDU stays as it is
        else:
            src, dst = rename(m["src"]), rename(m["dst"])
        if src is not None:
            if len(src) > 255 or len(dst) > 255:
                raise ValueError("a file name of %d octets does not fit a name field (255 at most)" % max(len(src), len(dst)))
            body = (bytes([7, m["flags"]]) + m["size"].to_bytes(p.fss, "big") + bytes([len(src)]) + src
                    + bytes([len(dst)]) + dst + m["options"])
    head = bytearray(p.header())
    head[at:at + p.sql] = new.to_bytes(p.sql, "big")
    # the declared length stays as it was, changed only by what renaming added or took away: a PDU cut short or
    # followed by other octets in its record (truncated_pdu, trailing) keeps saying so
    length = int.from_bytes(raw[1:3], "big") + len(body) - len(p.body)
    if not 0 <= length < 1 << 16:
        raise ValueError("a PDU data field of %d octets does not fit its length field" % length)
    head[1:3] = length.to_bytes(2, "big")
    out = bytes(head) + body
    if p.crc:
        diff = int.from_bytes(raw[-2:], "big") ^ ia.crc16(raw[:-2])     # 0 if the old CRC was right
        out += (ia.crc16(out) ^ diff).to_bytes(2, "big")
    return out


def _renamer(names):
    """bytes -> bytes: every old name of names replaced by its new one in one pass (a new name is never replaced
    again; the longest old name first where two start at the same place). A name UTF-8 cannot encode raises
    ValueError."""
    try:
        enc = {k.encode(): v.encode() for k, v in names.items()}
    except UnicodeEncodeError as e:
        raise ValueError("a file name UTF-8 cannot encode: %s" % e) from None
    if not enc:
        return lambda b: b
    pat = re.compile(b"|".join(re.escape(k) for k in sorted(enc, key=len, reverse=True)))
    return lambda b: pat.sub(lambda m: enc[m.group(0)], b)


def renumber(records, seq, names):
    """Records whose header does not decode, and Metadata PDUs whose body does not decode, are
    returned unchanged (attacked captures hold them on purpose). A number or a name that does not
    fit its field, or a name that cannot be encoded, raises ValueError: nothing is skipped quietly."""
    rename = _renamer(names)
    return [_one(r, seq, rename) for r in records]
