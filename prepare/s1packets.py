#!/usr/bin/env python3
"""Sentinel-1 SAR space packets for the test bed (standard library only).

Builds a packet stream octet by octet from S1-IF-ASD-PL-0007 issue 13 section 3, the
ground station's annotation file (26 bytes per packet, S1PD.SP.00110.ASTR Table 9), a
catalogue entry for the good file, and attack variants of the stream.

These are generated packets, not downlinked ones: the radar samples are random bytes and
the ancillary data refresh follows what one downloaded product shows (docs, section 11).

  cd annexa && python3 ../prepare/s1packets.py fixtures --dir build/tmp/s1 --packets 700 --small     (the C tests; make runs this)
  python3 prepare/s1packets.py fixtures --dir runs/s1/sender --packets 60000
"""
import argparse
import datetime
import hashlib
import json
import math
import os
import random
import struct

SYNC = 0x352EF853
DTID = 0x00A90E00
ECC = 7                 # EW
RXCH_H, RXCH_V = 1, 0
PRI_US = 582            # about 1,720 packets per second
PRI_SMALL_US = 5000     # test fixtures: 200 packets per second, so a few hundred packets span seconds
NAME = "s1d-ew-raw-s-hh-20261118t152946-20261118t153041-005523-00a90e.dat"


def dataset(second):
    """The 64 ancillary words valid during one second: position (m), velocity (m/s), stamp."""
    r, v = 7071000.0, 7590.0
    a = second * v / r
    pos = (r * math.cos(a), r * math.sin(a), 0.0)
    vel = (-v * math.sin(a), v * math.cos(a), 0.0)
    b = b"".join(struct.pack(">d", x) for x in pos) + b"".join(struct.pack(">f", x) for x in vel)
    b += struct.pack(">HIH", 0, 1400000000 + second, 0)          # time stamp, 4 words
    words = [0] + list(struct.unpack(">22H", b))
    words += [(0x4000 + second * 7 + i) & 0xFFFF for i in range(23, 65)]   # attitude, temperatures
    return words


def packet(i, widx, word, user, dtid, rxch, t_us):
    total = 68 + len(user)
    h = struct.pack(">HHH", (1 << 11) | (65 << 4) | 12, (3 << 14) | (i & 0x3FFF), total - 7)
    h += struct.pack(">IH", 1400000000 + t_us // 1000000, (t_us % 1000000) * 65536 // 1000000)
    h += struct.pack(">IIBBI", SYNC, dtid, ECC, rxch & 0xF, 0x11223344)
    h += struct.pack(">BH", widx, word)
    h += struct.pack(">II", i, i + 2)
    radar = bytearray(28)
    radar[0] = 12                      # BAQ mode: FDBAQ mode 0
    radar[1] = 31                      # BAQ block length
    radar[25] = (0 << 6) | 1           # calibration mode, Tx pulse number
    radar[26] = 0 << 4                 # signal type: echo
    radar[27] = 1 + (i // 300) % 5     # swath number
    h += bytes(radar) + struct.pack(">HB", len(user) // 4, 0)
    assert len(h) == 68
    return h + user


def stream(n, seed=1, small=False, dtid=DTID, rxch=RXCH_H, start=0):
    """n packets and their annotation records. The ancillary block cycles 1..64; at each
    new second the cycle restarts at 1 with new data, after one packet with index 0 or
    (every fourth second) directly, as observed in a downloaded product.
    start is the first packet's count (16000: the 14-bit sequence count wraps in the file)."""
    rng = random.Random(seed)
    pk, an = [], []
    second, widx, pause = 0, 1, 0
    words = dataset(0)
    pri = PRI_SMALL_US if small else PRI_US
    for i in range(n):
        t = i * pri
        if t // 1000000 != second:
            # as in a real product: usually one packet with index 0, sometimes none
            second, words, widx = t // 1000000, dataset(t // 1000000), 1
            pause = 0 if second % 4 == 3 else 1
        if pause:
            pause -= 1
            w, word = 0, 0
        else:
            w, word = widx, words[widx]
            widx = widx % 64 + 1
        ulen = 4 * rng.randrange(10, 30) if small else 4 * rng.randrange(900, 1300)
        p = packet(start + i, w, word, rng.randbytes(ulen), dtid, rxch, t)
        pk.append(p)
        ms = 55786000 + t // 1000
        an.append(struct.pack(">HIH", 9818, ms, t % 1000) + struct.pack(">HIH", 9818, ms + 3600000, 0)
                  + struct.pack(">HHHBBBB", len(p) - 7, (len(p) + 1114) // 1115, 0, 0, 0x80 | 17, 1 << 6, 0))
    return pk, an


def set_word(p, word):
    return p[:27] + struct.pack(">H", word) + p[29:]


def attacks(pk, seed=1, small=False, start=0):
    """name -> (packets or bytes, description, rules expected to name it)"""
    n = len(pk)
    k = n // 2
    other, _ = stream(n, seed + 100, small=small, dtid=0x00B00B00, start=start)
    out = {}
    out["good"] = (pk, "the stream unchanged", [])
    out["duplicate"] = (pk[:k + 1] + [pk[k]] + pk[k + 1:], "one packet sent twice", ["duplicate_packet"])
    out["dropped_run"] = (pk[:k] + pk[k + 5:], "five packets removed", ["packets_lost"])
    out["swapped"] = (pk[:k] + [pk[k + 1], pk[k]] + pk[k + 2:], "two neighbouring packets swapped", ["swapped_pair"])
    out["replayed_old"] = (pk[:k + 200] + [pk[k]] + pk[k + 200:], "a packet from 200 packets earlier sent again",
                           ["older_packet"])
    # one word of the position changed in one complete cycle whose previous cycle is complete
    # too and carries the same data set (same time stamp, words 19-22)
    def stamp(i1):      # i1: index of the packet with word index 1
        return b"".join(pk[i1 + w][27:29] for w in range(18, 22))
    j = next(i for i in range(max(k, 66), n - 62) if pk[i][26] == 3 and pk[i + 61][26] == 64 and pk[i - 3][26] == 64
             and pk[i - 66][26] == 1 and pk[i - 2][26] == 1 and stamp(i - 66) == stamp(i - 2))
    w = struct.unpack(">H", pk[j][27:29])[0]
    out["word_rewritten"] = (pk[:j] + [set_word(pk[j], w ^ 0x0040)] + pk[j + 1:],
                             "one ancillary word (position) rewritten in one packet", ["ancillary_word_rewritten"])
    # the position of one whole data set moved to a 9,000 km radius, consistently in every
    # cycle that carries it (from one refresh of the ancillary data to the next)
    def refresh(i):
        return pk[i][26] == 0 or (pk[i][26] == 1 and pk[i - 1][26] not in (0, 64))
    lo = max([i for i in range(1, j) if refresh(i)] or [0])
    hi = min([i for i in range(j + 1, n) if refresh(i)] or [n])
    far = struct.unpack(">4H", struct.pack(">d", 9000000.0))
    moved = list(pk)
    for i in range(lo, hi):
        if 1 <= pk[i][26] <= 4:
            moved[i] = set_word(pk[i], far[pk[i][26] - 1])
    out["orbit_shift"] = (moved, "the satellite position of one data set replaced in every packet that carries it",
                          ["orbit_radius_implausible"])
    out["spliced"] = (pk[:k] + other[k:k + 10] + pk[k + 10:], "ten packets replaced by packets of another data take",
                      ["data_take_changed"])
    bad = pk[k][:12] + b"\0\0\0\0" + pk[k][16:]
    out["broken_sync"] = (pk[:k] + [bad] + pk[k + 1:], "the sync marker of one packet zeroed", ["sync_marker_bad"])
    short = pk[k][:4] + struct.pack(">H", len(pk[k]) - 7 - 8) + pk[k][6:]
    out["wrong_length"] = (pk[:k] + [short] + pk[k + 1:], "the length field of one packet 8 octets too small",
                           ["stream_desynchronised"])
    vv = [p[:21] + bytes([p[21] ^ 1]) + p[22:] for p in pk]
    out["channel_swapped"] = (vv, "every packet carries the other receive channel", ["wrong_channel"])
    flipped = pk[k][:100] + bytes(x ^ 0xFF for x in pk[k][100:110]) + pk[k][110:]
    out["payload_changed"] = (pk[:k] + [flipped] + pk[k + 1:], "ten octets of radar samples changed, headers intact",
                              ["file_checksum_bad"])
    # one packet carries a word index three ahead of its place in the cycle
    j2 = next(i for i in range(k, n) if pk[i][26] == 40)
    out["index_jump"] = (pk[:j2] + [pk[j2][:26] + bytes([43]) + pk[j2][27:]] + pk[j2 + 1:],
                         "the ancillary word index of one packet moved three ahead", ["word_index_broken"])
    # the file ends inside a run of ancillary words whose position is wrong: nothing follows
    # that could close the run
    i0 = max(i for i in range(n - 30) if pk[i][26] == 1 and pk[i + 29][26] == 30)
    tail = pk[:i0 + 30]
    for i in range(i0, i0 + 4):
        tail[i] = set_word(pk[i], far[pk[i][26] - 1])
    out["tail_orbit"] = (tail, "the file ends inside an ancillary block whose position was replaced",
                         ["orbit_radius_implausible"])
    out["junk_gap"] = (pk[:k] + [b"\xEE" * 300000] + pk[k:], "300,000 octets that are not packets inserted",
                       ["stream_desynchronised"])
    whole = b"".join(pk)
    out["truncated_file"] = (whole[:len(whole) - len(pk[-1]) // 2], "the file cut inside the last packet",
                             ["stream_desynchronised"])
    return out


def read_packets(isp, annot, n, first=0):
    """n packets as they are in a product's measurement file, and their annotation records"""
    pk, an = [], []
    with open(isp, "rb") as f, open(annot, "rb") as a:
        for i in range(first + n):
            h = f.read(6)
            if len(h) < 6:
                break
            body = f.read(struct.unpack(">H", h[4:6])[0] + 1)
            rec = a.read(26)
            if i >= first:
                pk.append(h + body)
                an.append(rec)
    return pk, an


GPS_EPOCH = datetime.datetime(1980, 1, 6)
GPS_UTC = 18            # leap seconds between GPS time and UTC since 2017, as tools/cfdp_show.py


def utc(p):
    """the packet's time (octets 6-11: GPS seconds and 1/65536 s) in UTC, "YYYY-MM-DD HH:MM:SS.mmm\""""
    coarse, fine = struct.unpack(">IH", p[6:12])
    t = GPS_EPOCH + datetime.timedelta(seconds=coarse + fine / 65536) - datetime.timedelta(seconds=GPS_UTC)
    return t.isoformat(sep=" ", timespec="milliseconds")


def span(data):
    """the packets in data: their count, the first and last space packet count (octets 29-32) and
    the first and last time in UTC. A packet starts with 0x0C 0x1C (version 0, secondary header,
    PID 65, PCAT 12) and its length (octets 4-5, plus 7) fits; any other octet is skipped."""
    n, first, last, pos = 0, None, None, 0
    while pos + 68 <= len(data):
        if data[pos] == 0x0C and data[pos + 1] == 0x1C:
            ln = struct.unpack(">H", data[pos + 4:pos + 6])[0] + 7
            if ln >= 68 and pos + ln <= len(data):
                first = pos if first is None else first
                last, n, pos = pos, n + 1, pos + ln
                continue
        pos += 1
    if not n:
        return {"count": 0, "first": None, "last": None, "first_utc": None, "last_utc": None}

    def count(at):
        return struct.unpack(">I", data[at + 29:at + 33])[0]
    return {"count": n, "first": count(first), "last": count(last),
            "first_utc": utc(data[first:first + 12]), "last_utc": utc(data[last:last + 12])}


def expect(p):
    """the packet gate's policy for a stream like this packet's: its data take (octets 16-19), mode
    (octet 20) and receive channel (the low four bits of octet 21)"""
    return {"expect_dtid": struct.unpack(">I", p[16:20])[0], "expect_ecc": p[20], "expect_rxch": p[21] & 0xF}


def write_files(dirname, pk, an, name, source, seed=1, small=False, start=0, only=None):
    os.makedirs(dirname, exist_ok=True)
    good = b"".join(pk)
    open(os.path.join(dirname, "annot.dat"), "wb").write(b"".join(an))
    cat = {"source": source + ": the entry a product's manifest.safe gives",
           "products": [{"name": name, "id": "test bed", "size": len(good), "md5": hashlib.md5(good).hexdigest()}]}
    json.dump(cat, open(os.path.join(dirname, "catalogue.json"), "w"), indent=1)
    e = expect(pk[0])
    man = {"name": name, "packets": len(pk), "seed": seed, "source": source, "dtid": e["expect_dtid"], "ecc": e["expect_ecc"],
           "rxch": e["expect_rxch"], "files": []}
    for fname, (data, desc, rules) in attacks(pk, seed, small, start).items():
        if only and fname not in only:
            continue
        b = data if isinstance(data, bytes) else b"".join(data)
        open(os.path.join(dirname, fname + ".dat"), "wb").write(b)
        man["files"].append({"file": fname + ".dat", "bad": bool(rules), "what": desc, "expect": rules, "bytes": len(b)})
    json.dump(man, open(os.path.join(dirname, "manifest.json"), "w"), indent=1)
    return man


def write(dirname, n, seed=1, small=False, start=0, only=None):
    pk, an = stream(n, seed, small, start=start)
    return write_files(dirname, pk, an, NAME, "generated Sentinel-1 packet stream (prepare/s1packets.py, seed %d)" % seed,
                       seed, small, start, only)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["fixtures"])
    ap.add_argument("--dir", required=True)
    ap.add_argument("--packets", type=int, default=700)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--small", action="store_true", help="short packets (test fixtures)")
    ap.add_argument("--start", type=int, default=0, help="count of the first packet")
    ap.add_argument("--only", help="comma-separated file names to write (default: all)")
    a = ap.parse_args()
    m = write(a.dir, a.packets, a.seed, a.small, a.start, a.only.split(",") if a.only else None)
    print("%s: %d packets, %d files, good file %d bytes" % (a.dir, a.packets, len(m["files"]), m["files"][0]["bytes"]))
