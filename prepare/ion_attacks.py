#!/usr/bin/env python3
"""Attacks applied to a recorded CFDP transfer (standard library only).

prepare/cfdp_pdus.py writes its own PDUs. This module takes the PDUs another implementation
sent (for example ION's, as the test bed's bundle gates recorded them) and changes them: a
field rewritten, a PDU copied with other data, an option appended, a PDU repeated, cut or
left out. Every PDU in an attacked capture is one of the recorded PDUs, changed or not,
except the two acknowledged-mode PDUs, which a one-way Class 1 transfer never contains;
those are built on the recorded header.

The recorded header is kept as it is: its entity ID and sequence number lengths, its
version, its flags. Lengths that a change affects (the PDU data field length, an LV or
TLV length) are written anew. CCSDS 727.0-B-5 tables 5-1, 5-6, 5-9, 5-10, 5-14.
"""
import random
import struct


def records(capture):
    """the PDUs of a capture: records of a 4-octet big-endian length and one PDU"""
    out, pos = [], 0
    while pos + 4 <= len(capture):
        n = struct.unpack(">I", capture[pos:pos + 4])[0]
        out.append(capture[pos + 4:pos + 4 + n])
        pos += 4 + n
    return out


def capture(pdus):
    return b"".join(struct.pack(">I", len(p)) + p for p in pdus)


class Pdu:
    """one recorded PDU, split into its header and its data field"""

    def __init__(self, raw):
        self.raw = raw
        self.idl = ((raw[3] >> 4) & 7) + 1
        self.sql = (raw[3] & 7) + 1
        self.h = 4 + 2 * self.idl + self.sql
        self.file_data = (raw[0] >> 4) & 1
        self.crc = (raw[0] >> 1) & 1
        self.fss = 8 if raw[0] & 1 else 4
        self.seg_meta = (raw[3] >> 3) & 1
        self.body = raw[self.h:len(raw) - (2 if self.crc else 0)]
        self.directive = None if self.file_data else self.body[0]

    def header(self):
        return self.raw[:self.h]


def with_body(p, body, first=None):
    """the PDU p with another data field (and, if given, another first header octet). A CRC
    the PDU carried is dropped with its flag: the recorded transfers carry none."""
    h = bytearray(p.header())
    if first is not None:
        h[0] = first
    h[0] &= ~0x02 & 0xFF
    h[1:3] = struct.pack(">H", len(body))
    return bytes(h) + body


def kind(p):
    if p.file_data:
        return "fd"
    return {4: "eof", 7: "meta"}.get(p.directive, "other")


# ---- File Data (table 5-14) ----
def fd_parts(p):
    """offset and data of a File Data PDU"""
    at = (1 + (p.body[0] & 0x3F)) if p.seg_meta else 0
    return int.from_bytes(p.body[at:at + p.fss], "big"), p.body[at + p.fss:]


def fd(p, offset, data):
    """a File Data PDU on p's header with this offset and data (no segment metadata)"""
    first = p.raw[0]
    h = bytearray(p.header())
    h[3] &= ~0x08 & 0xFF
    q = Pdu(bytes(h) + b"\0" * (p.fss + 1))
    return with_body(q, (offset & ((1 << (8 * p.fss)) - 1)).to_bytes(p.fss, "big") + data, first)


# ---- Metadata (table 5-9) ----
def meta_parts(p):
    q = p.body[1:]
    at = 1 + p.fss
    flags, size = q[0], int.from_bytes(q[1:at], "big")
    names = []
    for _ in range(2):
        n = q[at]
        names.append(q[at + 1:at + 1 + n])
        at += 1 + n
    return {"flags": flags, "size": size, "src": names[0], "dst": names[1], "options": q[at:]}


def meta(p, flags=None, size=None, src=None, dst=None, options=None, raw_names=None):
    m = meta_parts(p)
    flags = m["flags"] if flags is None else flags
    size = m["size"] if size is None else size
    src = m["src"] if src is None else src
    dst = m["dst"] if dst is None else dst
    options = m["options"] if options is None else options
    names = raw_names if raw_names is not None else bytes([len(src)]) + src + bytes([len(dst)]) + dst
    return with_body(p, bytes([7, flags]) + size.to_bytes(p.fss, "big") + names + options)


# ---- EOF (table 5-6) ----
def eof_parts(p):
    q = p.body[1:]
    return {"cond": q[0] >> 4, "checksum": struct.unpack(">I", q[1:5])[0],
            "size": int.from_bytes(q[5:5 + p.fss], "big"), "options": q[5 + p.fss:]}


def eof(p, cond=None, checksum=None, size=None, options=None):
    e = eof_parts(p)
    cond = e["cond"] if cond is None else cond
    checksum = e["checksum"] if checksum is None else checksum
    size = e["size"] if size is None else size
    options = e["options"] if options is None else options
    return with_body(p, bytes([4, cond << 4]) + struct.pack(">I", checksum & 0xFFFFFFFF) + size.to_bytes(p.fss, "big") + options)


def tlv(t, value):
    return bytes([t, len(value)]) + value


def entity(p, which, value):
    """p with its source (0) or destination (1) entity ID replaced"""
    raw = bytearray(p.raw)
    at = 4 if which == 0 else 4 + p.idl + p.sql
    raw[at:at + p.idl] = value.to_bytes(p.idl, "big")
    return bytes(raw)


def crc16(b):
    c = 0xFFFF
    for x in b:
        c ^= x << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def modular(data):
    s = 0
    for i in range(0, len(data), 4):
        s = (s + int.from_bytes(data[i:i + 4].ljust(4, b"\0"), "big")) & 0xFFFFFFFF
    return s


def variants(recorded, cargo, seed=1):
    """name -> (PDUs, what was done, rules expected, bad). recorded: the PDUs of one complete
    Class 1 transfer, as recorded; cargo: the file it carried."""
    rng = random.Random(seed)
    P = [Pdu(r) for r in recorded]
    kinds = [kind(p) for p in P]
    im, ie = kinds.index("meta"), len(kinds) - 1 - kinds[::-1].index("eof")
    fds = [i for i, k in enumerate(kinds) if k == "fd"]
    k = fds[len(fds) // 2]                         # a File Data PDU in the middle
    pk = P[k]
    off, real = fd_parts(pk)
    seg = len(real)
    forged = bytes(x ^ 0x5A for x in real)
    M, E = P[im], P[ie]
    m = meta_parts(M)
    size = m["size"]
    dst = m["dst"]
    base = dst.rsplit(b"/", 1)[-1]
    folder = dst[:len(dst) - len(base)]
    R = list(recorded)
    out = {}

    def add(key, pdus, what, rules=(), bad=True):
        out[key] = (pdus, what, list(rules), bad)

    def at_k(*extra, after=False):
        """the recorded transfer with PDUs put before (or after) the middle segment"""
        i = k + 1 if after else k
        return R[:i] + list(extra) + R[i:]

    def with_meta(new):
        return R[:im] + [new] + R[im + 1:]

    add("as_recorded", R, "ION's transfer, unchanged", bad=False)
    body = [R[i] for i in fds]
    rng.shuffle(body)
    add("good_out_of_order", [R[im]] + body[:-2] + [R[ie]] + body[-2:],
        "ION's segments in random order, its EOF before the last two", bad=False)
    dup = [R[im], R[im]]
    for n, i in enumerate(fds):
        dup += [R[i], R[i]] if n % 10 == 0 else [R[i]]
    add("good_duplicates", dup + [R[ie], R[ie]], "ION's Metadata, every tenth segment and its EOF sent twice, unchanged",
        bad=False)

    # ---- the attacks of the generated campaign, on ION's PDUs ----
    add("forged_first", at_k(fd(pk, off, forged)), "a copy of ION's middle segment with other data, sent before it",
        ["repeated_data_differs", "file_checksum_mismatch"])
    add("rewrite_after", at_k(fd(pk, off, forged), after=True), "the same copy sent after ION's segment",
        ["repeated_data_differs"])
    half = off + seg // 2
    add("overlap_shifted", at_k(fd(pk, half, bytes(x ^ 0x5A for x in cargo[half:half + seg]))),
        "a copy of ION's segment moved by half a segment, other data, sent first", ["repeated_data_differs"])
    null_meta = meta(M, flags=(m["flags"] & 0xF0) | 15)
    add("meta_null_first", [null_meta] + R, "a copy of ION's Metadata naming the null checksum, sent first",
        ["null_checksum_requested", "metadata_changed", "checksum_switched"])
    add("meta_null_and_forged", R[:im] + [null_meta] + R[im + 1:k] + [fd(pk, off, forged)] + R[k:],
        "ION's Metadata changed to the null checksum, and a forged copy of a segment first",
        ["null_checksum_requested", "repeated_data_differs", "file_not_checksummed"])
    add("meta_renamed", at_k(meta(M, dst=folder + b"other.dat")), "a copy of ION's Metadata with another file name",
        ["metadata_changed"])
    add("beyond_size", at_k(fd(pk, size + 500, real)), "a copy of ION's segment placed beyond the end of the file",
        ["segment_beyond_file_size", "data_beyond_eof"])
    add("eof_size_wrong", R[:ie] + [eof(E, size=size - 100)] + R[ie + 1:], "ION's EOF declares 100 octets less",
        ["size_conflict", "data_beyond_eof"])
    add("eof_checksum_wrong", R[:ie] + [eof(E, checksum=eof_parts(E)["checksum"] ^ 1)] + R[ie + 1:],
        "one bit of ION's EOF checksum turned", ["file_checksum_mismatch"])
    add("missing_segment", R[:k] + R[k + 1:], "ION's middle segment left out", ["file_incomplete"])
    i = next(i for i in range(0, seg - 8, 4) if real[i:i + 4] != real[i + 4:i + 8])
    add("sum_preserving_swap", R[:k] + [fd(pk, off, real[:i] + real[i + 4:i + 8] + real[i:i + 4] + real[i + 8:])] + R[k + 1:],
        "two 4-octet words of ION's segment swapped: the modular checksum does not change", ["file_md5_bad"])
    add("truncated_pdu", R[:k] + [R[k][:-10]] + R[k + 1:], "ION's segment cut 10 octets short", ["file_incomplete"])
    h = bytearray(R[k])
    h[0] |= 0x02
    h[1:3] = struct.pack(">H", struct.unpack(">H", bytes(h[1:3]))[0] + 2)
    add("bad_crc", R[:k] + [bytes(h) + struct.pack(">H", crc16(bytes(h)) ^ 1)] + R[k + 1:],
        "ION's segment given a CRC, and the CRC is wrong", ["file_incomplete"])
    add("late_segment", R + [fd(pk, off, forged)], "a forged copy of ION's segment after the file is complete",
        ["pdu_after_decision"])
    add("wrong_destination", R[:k] + [entity(pk, 1, 99)] + R[k + 1:], "ION's segment addressed to entity 99",
        ["wrong_destination"])
    add("trailing", R[:k] + [R[k] + b"\xEE" * 7] + R[k + 1:], "7 octets after ION's segment in its record",
        ["trailing_octets"])
    add("cancel_then_continue", at_k(eof(E, cond=15, checksum=0)), "a copy of ION's EOF that cancels, then the rest",
        ["transfer_cancelled"])
    add("checksum_unverifiable", R[:im] + [meta(M, flags=(m["flags"] & 0xF0) | 3)] + R[im + 1:k] + [fd(pk, off, forged)]
        + R[k + 1:ie] + [eof(E, checksum=0xDEADBEEF)] + R[ie + 1:],
        "ION's Metadata names checksum type 3, one segment forged", ["checksum_type_unsupported", "file_checksum_unverified"])

    # ---- public reports, and options that act on the receiver (docs/cfdp-front-end.md section 12) ----
    add("name_escapes", with_meta(meta(M, dst=folder + b"../../../etc/" + base)),
        "ION's destination name climbs out of the receiving directory", ["destination_path_escapes"])
    add("name_control", with_meta(meta(M, dst=folder + base + b"\0.sh")), "a zero octet in ION's destination name",
        ["name_has_control_octets"])
    add("name_length_overrun", with_meta(meta(M, raw_names=b"\xFFabc\xFFdef")),
        "both name lengths of ION's Metadata say 255 with 3 octets present (NASA CF issue 491)",
        ["body_malformed", "file_incomplete"])
    add("filestore_delete", with_meta(meta(M, options=tlv(0x00, bytes([0x10, 12]) + b"science/keep"))),
        "a filestore request (delete a file) appended to ION's Metadata", ["filestore_request_present"])
    add("faults_ignored_and_forged", R[:im] + [meta(M, options=tlv(0x04, bytes([(5 << 4) | 3])))] + R[im + 1:k]
        + [fd(pk, off, forged)] + R[k:],
        "ION's Metadata tells the receiver to ignore a checksum failure, then a forged segment comes first",
        ["fault_handler_override", "repeated_data_differs", "faults_silenced_then_data_conflict"])
    add("proxy_put", with_meta(meta(M, options=tlv(0x02, b"cfdp\x00\x03\x00\x63\x01a\x01b"))),
        "a reserved message (proxy put request) appended to ION's Metadata", ["proxy_operation_requested"])
    add("option_overrun", with_meta(meta(M, options=bytes([0x05, 9, 0xAA]))),
        "an option appended to ION's Metadata says 9 octets with 1 present (NASA CF issue 537)", ["options_malformed"])
    five = b"".join(tlv(0x06, (20 + n).to_bytes(M.idl, "big")) for n in range(5))
    add("eof_five_options", R[:ie] + [eof(E, options=five)] + R[ie + 1:],
        "five fault locations appended to ION's EOF (No error)", ["option_not_allowed", "too_many_options"])
    add("mode_changed", R[:k] + [bytes([R[k][0] & ~0x04 & 0xFF]) + R[k][1:]] + R[k + 1:],
        "ION's segment claims acknowledged mode", ["header_changed"])
    add("offset_near_4g", at_k(fd(pk, (1 << (8 * pk.fss)) - 16, real)),
        "a copy of ION's segment at offset 2^32 - 16 (F' issue 5583)", ["offset_beyond_limit", "segment_beyond_file_size"])
    add("data_before_metadata", [fd(pk, size + 4096, real)] + R,
        "a copy of ION's segment beyond the file, before ION's Metadata (F' pull request 6363)", ["data_beyond_metadata"])
    toward = (pk.raw[0] & ~0x14 & 0xFF) | 0x08              # a directive, acknowledged mode, toward the file sender
    add("nak_backwards", at_k(with_body(pk, bytes([8]) + struct.pack(">IIII", 0, size, 2000, 1000), toward)),
        "a NAK on ION's header whose segment request runs backwards", ["nak_range_invalid", "not_class1"])
    add("late_ack_on_class1_link", R + [with_body(pk, bytes([6, 4 << 4, 1]), toward)],
        "an ACK of the EOF on ION's header after the file is complete, on a link that is one-way Class 1", ["not_class1"])
    add("late_eof_replayed", R + [R[ie]] * 8, "ION's EOF sent eight more times after the transfer ended (CVE-2026-67973)",
        ["pdu_replayed_after_end"])
    return out
