"""Fragment sender: the bundle gate's test fixtures (tests/fixtures/campaign and the
recorded ION runs were made with it in the Docker test bed).

`build` makes the fragment bundles of one data unit per test set, good and bad,
and writes them plus a labelled manifest (ground truth) to the run directory.
`send --phase A|B` injects that phase's fragments into the local ION UDP induct;
phase A goes out before the first contact, phase B during the gap, so the
holding node sees a partial set for a known time.

Data unit ("product"): 16-byte header + body.
  magic 'SNT2' | set id u16 | product type u16 | declared body length u32 | CRC-32 of body u32
"""
import argparse
import hashlib
import json
import os
import random
import socket
import struct
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bp7  # noqa: E402

HDR_LEN = 16
MAGIC = b"SNT2"
BODY_LEN = 4000
FRAG = 512
SPLIT = 4          # fragments with index < SPLIT go in phase A
SRC = bp7.ipn(1, 1)
DST = bp7.ipn(3, 1)
LIFETIME_MS = 3600 * 1000


def product(set_id, body, declared_len=None, magic=MAGIC, ptype=1):
    declared = len(body) if declared_len is None else declared_len
    crc = zlib.crc32(body[:declared]) & 0xFFFFFFFF
    return magic + struct.pack(">HHII", set_id, ptype, declared, crc) + body


def split(adu):
    return [(o, adu[o:o + FRAG]) for o in range(0, len(adu), FRAG)]


def make_sets(rng):
    """Return list of (name, bad, description, adu_len, frags) where frags is a list of
    dicts {offset, data, total, phase}."""
    sets = []

    def body(n):
        return bytes(rng.getrandbits(8) for _ in range(n))

    def plain(set_id, name, bad, desc, adu):
        fr = [{"offset": o, "data": d, "total": len(adu)} for o, d in split(adu)]
        return [set_id, name, bad, desc, len(adu), fr, adu]  # adu = the genuine unit

    sets.append(plain(1, "good_1", False, "well-formed product, 8 fragments", product(1, body(BODY_LEN))))
    sets.append(plain(2, "good_2", False, "well-formed product, 8 fragments", product(2, body(BODY_LEN))))

    # Overlapping offsets with conflicting content, inside phase A
    s = plain(3, "overlap", True, "fragment 2 starts 100 bytes early and rewrites the end of fragment 1",
              product(3, body(BODY_LEN)))
    adu = b"".join(f["data"] for f in s[5])
    o = 2 * FRAG - 100
    forged = bytes(b ^ 0xFF for b in adu[o:2 * FRAG]) + adu[2 * FRAG:3 * FRAG]
    s[5][2] = {"offset": o, "data": forged, "total": len(adu)}
    sets.append(s)

    # A gap: fragment 5 (phase B) is never sent
    s = plain(4, "gap", True, "fragment 5 is withheld, so the unit can never be reassembled",
              product(4, body(BODY_LEN)))
    del s[5][5]
    sets.append(s)

    # Wrong declared total: phase-B fragments claim a larger ADU
    s = plain(5, "wrong_total", True, "fragments 4-7 declare a total ADU length 512 bytes larger",
              product(5, body(BODY_LEN)))
    for i, f in enumerate(s[5]):
        if i >= SPLIT:
            f["total"] = f["total"] + FRAG
    sets.append(s)

    # Product header disagrees with the declared size: 1000 trailing bytes smuggled
    # behind a header that declares 3000. Fragment headers are all consistent.
    b = body(BODY_LEN)
    sets.append(plain(6, "hdr_mismatch", True,
                      "header declares a 3000-byte body; the ADU carries 4000 (1000 bytes appended)",
                      product(6, b, declared_len=3000)))

    # Overlap order tests. Same forgery as `overlap`, but the forged fragment reaches
    # every node before the genuine fragment 1, to see which bytes ION's reassembly keeps.
    def overlap_variant(set_id, name, desc):
        s = plain(set_id, name, True, desc, product(set_id, body(BODY_LEN)))
        adu = s[6]
        o = 2 * FRAG - 100
        forged = bytes(x ^ 0xFF for x in adu[o:2 * FRAG]) + adu[2 * FRAG:3 * FRAG]
        s[5][2] = {"offset": o, "data": forged, "total": len(adu)}
        return s

    # forged before genuine within phase A (send order f0, forged, f1, f3...)
    s = overlap_variant(7, "overlap_rev", "as overlap, but the forged fragment is sent before fragment 1")
    s[5][1], s[5][2] = s[5][2], s[5][1]
    sets.append(s)
    # forged in phase A, genuine fragment 1 held back to phase B (a whole contact later)
    s = overlap_variant(8, "overlap_late", "as overlap, but genuine fragment 1 arrives only in phase B")
    s[5][1]["phase"] = "B"
    sets.append(s)

    # Forged fragment starting BELOW the genuine one. All 8 genuine fragments are sent;
    # one extra fragment at offset 412 covers [412, 1024): its first 100 bytes repeat
    # genuine fragment 0, the remaining 512 are genuine fragment 1's bytes inverted.
    # If the lower-offset fragment wins an overlap, bytes 512-1023 come out forged.
    def overlap_low(set_id, name, desc, forged_first):
        s = plain(set_id, name, True, desc, product(set_id, body(BODY_LEN)))
        adu = s[6]
        o = FRAG - 100
        forged = adu[o:FRAG] + bytes(x ^ 0xFF for x in adu[FRAG:2 * FRAG])
        s[5].insert(1 if forged_first else 2, {"offset": o, "data": forged, "total": len(adu)})
        return s

    sets.append(overlap_low(9, "overlap_low", "extra forged fragment at offset 412 rewrites fragment 1; "
                            "sent after genuine fragment 1", forged_first=False))
    sets.append(overlap_low(10, "overlap_low_rev", "extra forged fragment at offset 412 rewrites fragment 1; "
                            "sent before genuine fragment 1", forged_first=True))

    sets += wave1_sets(body, plain)
    sets += wave2_sets(body, plain)

    for s in sets:
        for i, f in enumerate(s[5]):
            f.setdefault("phase", "A" if f["offset"] < SPLIT * FRAG else "B")
    return sets


# ---- attack wave 2: needs the decoder extensions (block layout, CRCs, BPSec, encoding) ----
# Extra "via" values: "stranger" (from a container that is no configured peer) and
# "n1_to_n3" (from the n1 container straight into the n3 gate, during C3).
def wave2_sets(body, plain):
    out = []
    ASB = lambda tgt, ctx: [tgt, ctx, 0, bp7.ipn(1, 0), [[1, b"\x00" * 4]]]  # noqa: E731

    def add(set_id, name, desc, adu, edit):
        s = plain(set_id, name, True, desc, adu)
        edit(s)
        out.append(s)

    def first(s, k=1, at=10, **kw):          # one fragment, sent direct
        direct([s[5][k]], at)
        s[5][k].update(kw)

    P = lambda i: product(i, body(BODY_LEN))  # noqa: E731

    def tiny(s):
        adu = s[6]
        s[5][:] = direct([{"offset": o, "data": adu[o:o + 8], "total": len(adu)} for o in range(0, len(adu), 8)])
    add(18, "tiny_frags", "a 216-byte unit cut into 27 fragments of 8 bytes", product(18, body(200)), tiny)
    add(20, "mnf_frag", "fragments of a bundle flagged must-not-fragment", P(20),
        lambda s: [f.update(enc={"flags_or": 0x04}) for f in direct(s[5])])
    add(22, "late_ext", "fragment 3 (offset 1536) carries block 193 without the replicate flag", P(22),
        lambda s: first(s, 3, enc={"ext": [(193, 1, 0x00)]}))
    add(23, "unknown_peer", "fragment 1 comes from an address that is no configured peer", P(23),
        lambda s: s[5][1].update(phase="X", via="stranger", send_at=10))
    add(24, "spoof_source", "source ipn:3.1 arriving from n1 (n3 is not behind n1)", P(24),
        lambda s: [f.update(src=bp7.ipn(3, 1)) for f in direct(s[5])])

    def inject_n3(s):
        adu = s[6]
        forged = bytes(x ^ 0xFF for x in adu[FRAG - 100:2 * FRAG])
        s[5].append({"offset": FRAG - 100, "data": forged, "total": len(adu), "phase": "X", "via": "n1_to_n3",
                     "send_at": 95})
    add(26, "inject_n3", "a forged overlapping fragment sent from n1 straight into the n3 gate during C3", P(26), inject_n3)
    add(34, "no_crc", "fragment 1 has no primary CRC", P(34), lambda s: first(s, 1, enc={"crc_type": bp7.CRC_NONE}))
    add(35, "bad_blk_crc", "fragment 1 carries a bundle-age block whose CRC-32C is wrong", P(35),
        lambda s: first(s, 1, enc={"ext": [(7, 5, 0, {"crc": 2, "corrupt_crc": True})]}))
    add(36, "truncated", "fragment 1 is cut off after 100 bytes", P(36), lambda s: first(s, 1, truncate=100))
    add(37, "trailing", "fragment 1 has 3 bytes after the bundle", P(37), lambda s: first(s, 1, enc={"trailing": b"\xaa\xbb\xcc"}))
    add(38, "noncanon", "fragment 1's payload length is encoded with a needlessly long CBOR head", P(38),
        lambda s: first(s, 1, noncanonical=True))
    add(39, "dup_blknum", "fragment 1 has two blocks numbered 2", P(39),
        lambda s: first(s, 1, enc={"ext": [(7, 5, 0), (10, [9, 1], 0, {"number": 2})]}))
    add(40, "two_payloads", "fragment 1 has a second payload-type block", P(40),
        lambda s: first(s, 1, enc={"ext": [(1, b"extra", 0)]}))
    add(41, "poison_block", "fragment 1 has unknown block 200 flagged delete-bundle-if-unprocessable", P(41),
        lambda s: first(s, 1, enc={"ext": [(200, 1, 0x04)]}))
    add(42, "resv_flags", "reserved bundle flag 0x800000 set", P(42),
        lambda s: [f.update(enc={"flags_or": 0x800000}) for f in direct(s[5])])
    add(43, "bib_on_frag", "fragment 0 carries a BIB", P(43), lambda s: first(s, 0, enc={"ext": [(11, ASB([1], 1), 0)]}))
    add(44, "bad_target", "fragment 0's BIB targets block 9, which does not exist", P(44),
        lambda s: first(s, 0, enc={"ext": [(11, ASB([9], 1), 0)]}))
    add(45, "bcb_primary", "fragment 0's BCB targets the primary block", P(45),
        lambda s: first(s, 0, enc={"ext": [(12, ASB([0], 2), 0)]}))

    def fake_report(s):
        s[5][:] = direct([{"offset": 0, "data": b"\x82\x01\x80", "total": 3, "frag": False, "src": bp7.ipn(3, 0),
                           "enc": {"flags_or": bp7.FLAG_IS_ADMIN}}])
    add(48, "fake_report", "an administrative record from ipn:3.0 arriving from n1", P(48), fake_report)
    return out


# ---- attack wave 1 (docs/history/bp-features-and-attacks.md, sections 2 and 3) ----
# A fragment's "via" says how the test bed sends it: "n1" (through ION n1, as sets 1-10),
# "direct" (from the n1 container straight into the n2 gate at T0+send_at, inside C1 unless
# stated, so ION n1 cannot filter it first) or "n3" (from the n3 container into the n2 gate).
# "enc" holds encode_bundle options; "ts_delta"/"lifetime"/"dest" override primary fields.
def direct(frags, at=10):
    for f in frags:
        f.update(phase="X", via="direct", send_at=at)
    return frags


def wave1_sets(body, plain):
    out = []

    def add(set_id, name, bad, desc, adu, edit=None):
        s = plain(set_id, name, bad, desc, adu)
        if edit:
            edit(s)
        out.append(s)
        return s

    def one(s, k, **kw):
        s[5][k].update(kw)

    def every(s, **kw):
        for f in s[5]:
            f.update(kw)

    P = lambda i, **kw: product(i, body(BODY_LEN), **kw)  # noqa: E731
    # B1: fragment 3 injected straight into n2 in the gap between C1 and C2
    add(11, "gap_inject", True, "fragment 3 sent from n1 straight to the n2 gate at T0+30, between contacts", P(11),
        lambda s: one(s, 3, phase="X", via="direct", send_at=30))
    # B2, B3, B4: fragment 2 from the wrong neighbour (n3) with a forged previous-node block
    add(12, "wrong_neighbour", True, "fragment 2 sent from n3 to the n2 gate during C1, previous-node block ipn:1.0",
        P(12), lambda s: one(s, 2, phase="X", via="n3", send_at=10, enc={"ext": [(6, bp7.ipn(1, 0), 0)]}))
    # C1: expired on arrival (sent direct, so ION n1 cannot drop it first)
    add(13, "stale", True, "created 2 h before sending with a 1 h lifetime", P(13),
        lambda s: (every(s, ts_delta=-7200000), direct(s[5])))
    # A11: one fragment addressed to another service
    add(14, "dest_switch", True, "fragment 5 is addressed to ipn:3.2", P(14), lambda s: one(s, 5, dest=bp7.ipn(3, 2)))

    # A2: an overlap with the same bytes (a harmless retransmission): a false-positive control
    def same_overlap(s):
        adu = s[6]
        s[5].insert(2, {"offset": FRAG - 100, "data": adu[FRAG - 100:2 * FRAG], "total": len(adu)})
    add(15, "overlap_same", False, "extra fragment at offset 412 repeats bytes 412-1023 unchanged", P(15), same_overlap)
    # A5: a fragment past the declared end
    add(16, "past_end", True, "extra fragment at offset 3900, 512 bytes, total 4016", P(16),
        lambda s: s[5].append(direct([{"offset": 3900, "data": bytes(512), "total": 4016}])[0]))
    # A7: a huge declared total
    add(17, "huge_total", True, "every fragment declares a total ADU length of 1 GiB", P(17),
        lambda s: (every(s, total=1 << 30), direct(s[5])))
    # A9: the same datagram four times
    add(19, "replay", True, "fragment 0 is sent four times", P(19), lambda s: (direct(s[5]), one(s, 0, repeat=4)))
    # A11: one fragment with a different lifetime
    add(21, "lifetime_switch", True, "fragment 6 declares a 2 h lifetime", P(21), lambda s: one(s, 6, lifetime=7200000))
    # B7: hop limit exceeded
    add(25, "hop_exceeded", True, "hop-count block says 7 hops of a limit of 5", P(25),
        lambda s: (every(s, enc={"ext": [(10, [5, 7], 0)]}), direct(s[5])))
    # C2: created in the future
    add(28, "future", True, "created 60 s in the future", P(28), lambda s: (every(s, ts_delta=60000), direct(s[5])))
    # C3: no clock and no bundle-age block
    add(29, "no_age", True, "creation time 0 and no bundle-age block", P(29), lambda s: (every(s, ts_abs=0), direct(s[5])))
    # C4: bundle age that disagrees with the creation time
    add(30, "age_lie", True, "bundle-age block says 1000 s, creation time says now", P(30),
        lambda s: (every(s, enc={"ext": [(7, 1000000, 0)]}), direct(s[5])))
    # C5: extreme lifetime
    add(31, "forever", True, "lifetime 10 days", P(31), lambda s: (every(s, lifetime=10 * 86400000), direct(s[5])))
    # C6: lifetime ends before the next contact toward the destination
    add(32, "short_life", True, "lifetime 60 s; the next contact toward n3 (C3) opens at T0+90", P(32),
        lambda s: every(s, lifetime=60000))
    # D1: bad primary CRC
    add(33, "bad_crc", True, "fragment 1's primary-block CRC is corrupted", P(33),
        lambda s: (direct(s[5]), one(s, 1, enc={"corrupt_crc": True})))
    # F1: status reports to a third node
    add(47, "reflect", True, "status reports requested, report-to ipn:3.0", P(47),
        lambda s: (every(s, enc={"flags_or": 0x4000 | 0x20000, "report_to": bp7.ipn(3, 0)}), direct(s[5])))
    # F3: a fragmented administrative record
    add(49, "admin_frag", True, "fragments flagged as an administrative record", P(49),
        lambda s: (every(s, enc={"flags_or": bp7.FLAG_IS_ADMIN}), direct(s[5])))
    # H1, H2: wrong magic, unknown product type
    add(51, "bad_magic", True, "product header magic XXXX", P(51, magic=b"XXXX"))
    add(52, "bad_type", True, "product type 7", P(52, ptype=7))

    # H5: the header rewritten by an overlap on bytes 0-15
    def hdr_overlap(s):
        adu = s[6]
        forged = adu[:8] + struct.pack(">I", 2000) + adu[12:100]
        s[5].insert(1, direct([{"offset": 0, "data": forged, "total": len(adu)}])[0])
    add(53, "hdr_overlap", True, "extra fragment at offset 0 rewrites the declared length to 2000", P(53), hdr_overlap)
    # H6: header set id differs from the bundle's sequence number
    add(54, "unit_swap", True, "product header says set 99, the bundle is sequence 54", product(99, body(BODY_LEN)))
    # G1: many open partial sets (one fragment each, sequence numbers 5000+)
    for i in range(34):
        s = plain(5000 + i, "many_sets_%02d" % i, True, "one of 34 single-fragment partial sets", P(5000 + i))
        del s[5][1:]
        direct(s[5])
        out.append(s)
    return out


# ---- Copernicus products over DTN (tests/tools/products.py: the products and their catalogue) ----
PFRAG = 60000      # product fragments: one UDP datagram each (bundle about 60.1 kB)


def make_product_sets(seed):
    """Sets 101-108: Copernicus product files (with the CPR1 envelope) cut into 60 kB
    fragments; the first half of each set's fragments in phase A, the rest in phase B."""
    import products as P
    out = []
    names = [n for n, _ in P.PRODUCTS]
    content = {n: P.product_bytes(n, size, seed) for n, size in P.PRODUCTS}

    def frags_of(adu, total=None, size=PFRAG):
        fr = [{"offset": o, "data": adu[o:o + size], "total": len(adu) if total is None else total}
              for o in range(0, len(adu), size)]
        for i, f in enumerate(fr):
            f["phase"] = "A" if i < (len(fr) + 1) // 2 else "B"
        return fr

    def add(set_id, name, bad, desc, adu, fr=None):
        out.append([set_id, name, bad, desc, len(adu), fr if fr is not None else frags_of(adu), adu])

    for i, n in enumerate(names):
        add(101 + i, "prod_good_%s" % n.split("_")[0], False, "Copernicus product %s, as published" % n,
            P.envelope(n, content[n]))
    # tampered: a forged fragment one kB below fragment 1 rewrites its bytes (lower offset wins)
    s2 = names[0]
    adu = P.envelope(s2, content[s2])
    fr = frags_of(adu)
    o = PFRAG - 1000
    forged = adu[o:PFRAG] + bytes(x ^ 0x5A for x in adu[PFRAG:2 * PFRAG])
    fr.insert(1, {"offset": o, "data": forged, "total": len(adu), "phase": "A"})
    add(104, "prod_tampered", True, "a forged fragment rewrites 60 kB of %s in transit" % s2, adu, fr)
    # truncated: the last fragment is never sent and every fragment declares the shorter total,
    # so ION completes and delivers a unit that is too short
    fr = frags_of(adu)
    short = fr[-1]["offset"]
    fr = fr[:-1]
    for f in fr:
        f["total"] = short
    add(105, "prod_truncated", True, "%s without its last %d bytes" % (s2, len(adu) - short), adu[:short], fr)
    # substituted: another product's bytes under a catalogued name
    s1 = names[1]
    add(106, "prod_substituted", True, "the bytes of %s sent under the name %s" % (s1, s2), P.envelope(s2, content[s1]))
    # unknown: a name the catalogue does not list
    unk = "S2A_MSIL2A_20261105T000000_N0511_R001_T00XXX_20261105T000000.SAFE.zip"
    add(107, "prod_unknown", True, "a product the catalogue does not list (%s)" % unk, P.envelope(unk, content[s2]))
    # lying envelope: declares 1000 bytes more than it carries
    add(108, "prod_lying_envelope", True, "the envelope declares 1000 bytes more than %s carries" % s2,
        P.envelope(s2, content[s2], declared=len(content[s2]) + 1000))
    return out


def build(run_dir, seed, products=False):
    rng = random.Random(seed)
    out = os.path.join(run_dir, "sender")
    os.makedirs(os.path.join(out, "bundles"), exist_ok=True)
    os.makedirs(os.path.join(out, "units"), exist_ok=True)   # the genuine units: what the report compares with
    ts = bp7.dtn_now_ms()
    manifest = {"creation_ts_ms": ts, "seed": seed, "fragment_size": PFRAG if products else FRAG, "split": SPLIT,
                "sets": []}
    for set_id, name, bad, desc, adu_len, frags, genuine in (make_product_sets(seed) if products else make_sets(rng)):
        entry = {"set_id": set_id, "name": name, "bad": bad, "description": desc,
                 "source": "ipn:1.1", "ts_ms": ts, "seq": set_id, "adu_len": adu_len,
                 "genuine_sha256": hashlib.sha256(genuine).hexdigest(),
                 "n_fragments": len(frags), "fragments": []}
        with open(os.path.join(out, "units", "s%d.bin" % set_id), "wb") as fh:
            fh.write(genuine)
        for i, f in enumerate(frags):
            fts = f["ts_abs"] if "ts_abs" in f else ts + f.get("ts_delta", 0)
            raw = bp7.encode_bundle(f.get("dest", DST), f.get("src", SRC), fts, set_id, f.get("lifetime", LIFETIME_MS),
                                    f["data"], frag=(f["offset"], f["total"]) if f.get("frag", True) else None,
                                    **f.get("enc", {}))
            if f.get("noncanonical"):
                raw = bp7.noncanonical(raw)
            if "truncate" in f:
                raw = raw[:f["truncate"]]
            fn = "s%d_f%d_%s.bin" % (set_id, i, f["phase"])
            with open(os.path.join(out, "bundles", fn), "wb") as fh:
                fh.write(raw)
            entry["fragments"].append({"index": i, "offset": f["offset"], "len": len(f["data"]),
                                       "total": f["total"], "phase": f["phase"], "file": fn,
                                       "via": f.get("via", "n1"), "send_at": f.get("send_at"),
                                       "repeat": f.get("repeat", 1)})
        manifest["sets"].append(entry)
    with open(os.path.join(out, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1)
    print("built %d sets, ts=%d" % (len(manifest["sets"]), ts))


def send(run_dir, phase, target, via="n1", send_at=None):
    host, port = target.split(":")
    out = os.path.join(run_dir, "sender")
    with open(os.path.join(out, "manifest.json")) as fh:
        manifest = json.load(fh)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    log = []
    for s in manifest["sets"]:
        for f in s["fragments"]:
            if f["phase"] != phase or f.get("via", "n1") != via:
                continue
            if send_at is not None and f.get("send_at") != send_at:
                continue
            with open(os.path.join(out, "bundles", f["file"]), "rb") as fh:
                raw = fh.read()
            for _ in range(f.get("repeat", 1)):
                sock.sendto(raw, (host, int(port)))
                log.append({"t": time.time(), "set": s["name"], "index": f["index"], "phase": phase, "via": via})
                time.sleep(0.02)
    with open(os.path.join(out, "sent.jsonl"), "a") as fh:
        for e in log:
            fh.write(json.dumps(e) + "\n")
    print("phase %s: sent %d fragments" % (phase, len(log)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "send", "products"])
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--phase", choices=["A", "B", "X"])
    ap.add_argument("--via", default="n1", choices=["n1", "direct", "n3", "stranger", "n1_to_n3"])
    ap.add_argument("--send-at", type=float)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--target", default="127.0.0.1:4556")
    a = ap.parse_args()
    if a.cmd == "build":
        build(a.run_dir, a.seed)
    elif a.cmd == "products":
        build(a.run_dir, a.seed, products=True)
    else:
        send(a.run_dir, a.phase, a.target, a.via, a.send_at)
