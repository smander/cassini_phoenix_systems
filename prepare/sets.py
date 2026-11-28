"""The attack set, the ION set and the product set as datasets (prepare/dataset.py). Standard
library only (the product set's reference picture runs tools/s1image.py, which needs numpy).

attacks_set: Sentinel-1 packets (generated, or the first packets of a measurement file) as a
cargo; the 4 legal transfers and the 32 CFDP attacks of prepare/cfdp_pdus.py, and the 15 packet
attacks of prepare/s1packets.py, each in one transfer.
ion_set: the attacks of prepare/ion_attacks.py on a recorded transfer (ION's).
product_set: every file of a Sentinel-1 product folder, a measurement file cut into pieces,
some pieces attacked; with the picture, the reference the bench judges the picture against.

Capture k (from 1, in dataset order) of the attack and ION sets is renumbered: transaction
number 2k - 1 (its second transfer, if it has one, 2k) and file names with -NNN before the
extension, so every capture of a set is a transfer of its own (dataset.renumber). Capture k of
the product set is job k with transaction number k, under the piece's own name.

Every answer says the decision expected in enforce mode ("expect_decision"): "deliver" for a
legal capture, "quarantine" for an attack, but "deliver" for a late one (late_...), whose forged
PDUs come after the file was complete and delivered. Each set measures what it writes against the
free space before writing (at least 6 GB must stay free), and a set made from real Sentinel-1
data carries the Copernicus credit line in dataset.json ("copernicus"; null for generated packets).
A wrong input raises ValueError with a plain message.
"""
import functools
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

import cfdp_pdus
import dataset
import ion_attacks
import s1packets

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the project root
COPERNICUS = "Contains modified Copernicus Sentinel data 2026."         # every Sentinel-1 product here was sensed in 2026
REAL_PACKETS = os.path.join(ROOT, "annexa", "tests", "fixtures", "s1real")   # the excerpt of the real product
GB = 1 << 30
KEEP_FREE = 6 * GB                      # free space that must remain after a dataset is written


def tool(name):
    """the module tools/NAME.py, loaded by its path"""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "tools", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_json(path):
    with open(path) as f:
        return json.load(f)


def free_octets(path, free):
    """free(path).free, for the nearest folder of path that exists"""
    p = os.path.abspath(path)
    while not os.path.exists(p):
        p = os.path.dirname(p)
    return free(p).free


def check_room(out_dir, size, free=shutil.disk_usage):
    """the free space where out_dir is written, if size octets more leave at least 6 GB free; else ValueError"""
    left = free_octets(out_dir, free)
    if left - size < KEEP_FREE:
        raise ValueError("needs %.1f GB, %.1f GB free: at least 6 GB must stay free" % (size / GB, left / GB))
    return left


def records_octets(pdus, names=1):
    """at most the size of the capture of these PDUs once renumbered: the records, and room in every PDU for the
    -NNN that renaming adds to as many as names names, in the source and the destination name"""
    return sum(4 + len(p) + 8 * names for p in pdus)


def expect_decision(attack):
    """the decision expected in enforce mode for a capture with this attack (None: a legal one): an attack is kept
    back, but a late one (late_...) comes after the file was complete and delivered, and is delivered"""
    return "quarantine" if attack and not attack.startswith("late_") else "deliver"


def real_cargo(path):
    """True for a file of real Sentinel-1 packets: the excerpt of annexa/tests/fixtures/s1real, or a file of a
    product folder (manifest.safe next to it or one folder up, as in a .SAFE's measurement/)"""
    p = os.path.realpath(path)
    d = os.path.dirname(p)
    return d == os.path.realpath(REAL_PACKETS) or any(
        os.path.isfile(os.path.join(x, "manifest.safe")) for x in (d, os.path.dirname(d)))


MAX_CARGO = (64 << 20) - (1 << 20)      # the gate holds at most 64 MiB per file; the attacks add up to 1 MiB
TWO_FILES = {"good_two_transfers"}      # captures of two files: one annotation file cannot describe both
# the packet gate's catalogue rules, as the CFDP gate names them: in the attack set the published
# size and MD5 sit at the CFDP gate, and the packet check has no catalogue
CATALOGUE_RULE = {"file_checksum_bad": "file_md5_bad", "file_size_bad": "file_size_bad"}
SECOND = "second.dat"                   # cfdp_pdus.variants' second file (good_two_transfers)


def packet_settings(first_packet):
    """the packet gate's settings (annexa/config/gate-s1.json) for a stream like this packet's"""
    cfg = read_json(os.path.join(ROOT, "annexa", "config", "gate-s1.json"))
    cfg["policy"].update(s1packets.expect(first_packet))
    return cfg


def numbered(name, k):
    stem, ext = os.path.splitext(name)
    return "%s-%03d%s" % (stem, k, ext)


def renamed(name, k):
    """the names capture k's PDUs carry instead of the cargo's and the second file's"""
    return {name: numbered(name, k), SECOND: numbered(SECOND, k)}


def size_of(d):
    return len(d) if isinstance(d, bytes) else sum(map(len, d))


def product(name, data, who):
    return {"name": name, "id": who, "size": len(data), "md5": hashlib.md5(data).hexdigest()}


def attacks_set(out_dir, packets, annot, name, source, seed=1, small=False, seg=1024, real=False, ion=None,
                free=shutil.disk_usage):
    """packets: the cargo's space packets; annot: their annotation records; name: the cargo's file name;
    source: what the packets are, for the report; real: the packets are a product's (the Copernicus line);
    ion: None, or the folder (relative to out_dir) where the ION set that belongs to this set is written"""
    pk = list(packets)
    cargo = b"".join(pk)
    if len(cargo) > MAX_CARGO:
        raise ValueError("a cargo of %d octets: the gate holds at most 64 MiB per file, and the attacks add up to 1 MiB; "
                         "use fewer --packets" % len(cargo))
    try:
        pattacks = s1packets.attacks(pk, seed, small)
    except (StopIteration, IndexError):
        raise ValueError("too few packets for the packet attacks: %d (700 short ones are enough)" % len(pk)) from None
    vs, extra = cfdp_pdus.variants(cargo, name, seg, seed, cfdp_pdus.isp_cut(cargo, 3)[0])
    vs["cargo_missing_packet"] = cfdp_pdus.cargo_missing_packet(cargo, name, seg)
    assert not (set(pattacks) - {"good"}) & set(vs), "an attack name used twice"
    cargo_span = s1packets.span(cargo)
    items = []      # key, PDUs, section, what, rules, bad, span
    for key, (pdus, what, rules, bad) in vs.items():          # the legal transfers first
        if not bad:
            items.append((key, pdus, "CFDP", what, rules, False, cargo_span))
    for key, (d, what, rules) in pattacks.items():             # the packet attacks, each in one transfer
        if key == "good":
            continue
        b = d if isinstance(d, bytes) else b"".join(d)
        items.append((key, cfdp_pdus.transfer(b, name, 1, seg), "packets", what, [CATALOGUE_RULE.get(r, r) for r in rules],
                      True, s1packets.span(b)))
    for key, (pdus, what, rules, bad) in vs.items():          # the CFDP attacks
        if bad:
            # the transfer carried the good cargo, changed only in CFDP; cargo_missing_packet carried one packet less
            span = s1packets.span(cfdp_pdus.without_second_packet(cargo)) if key == "cargo_missing_packet" else cargo_span
            items.append((key, pdus, "CFDP", what, rules, True, span))
    settings = packet_settings(pk[0])
    answers, published, files, passes = [], [], {}, {}
    for k, (key, pdus, section, what, rules, bad, span) in enumerate(items, 1):
        names = renamed(name, k)
        carried = [names[name]]
        answers.append({"key": key, "section": section, "what": what, "expect": list(rules), "bad": bad, "span": span,
                        "file": names[name], "two_files": key in TWO_FILES, "expect_decision": expect_decision(key if bad else None)})
        published.append(product(names[name], cargo, "test bed"))
        files[names[name]] = {"size": len(cargo), "packet_settings": settings}
        if any(SECOND.encode() in p for p in pdus):      # the capture also carries the second file
            published.append(product(names[SECOND], extra[SECOND], "test bed"))
            files[names[SECOND]] = {"size": len(extra[SECOND]), "packet_settings": settings}
            carried.append(names[SECOND])
        # how to run the capture, for whoever runs it: its files, the first one the file the packet settings and the
        # annotation describe; an annotation file describes one file, so a capture of two goes without it
        passes[dataset.capture_file(k)] = {"files": carried, "annot": None if len(carried) > 1 else "inputs/annot.dat"}
    largest = max([len(cargo)] + [size_of(d) for k, (d, _, _) in pattacks.items() if k != "good"])
    info = {"kind": "attacks", "name": name, "source": source, "real": bool(real), "packets": len(pk),
            "octets": len(cargo), "segment": seg, "seed": seed, "small": bool(small), "ion": ion,
            "copernicus": COPERNICUS if real else None}
    pass_plan = {"files": files, "passes": passes, "src": cfdp_pdus.SRC, "dst": cfdp_pdus.DST, "max_file": max(4 << 20, largest + 16384),
                 "max_transfers": 2, "policy": {}, "annot": "inputs/annot.dat"}
    annot = b"".join(annot)
    # what is written, at most: the captures renumbered (two names renamed), the annotation, the JSON files
    check_room(out_dir, sum(records_octets(pdus, 2) for _, pdus, *_ in items) + len(annot) + (1 << 20), free)
    # renumbered one at a time as they are written: a set of real packets holds one renumbered copy at a time
    captures = ((key, ion_attacks.capture(dataset.renumber(pdus, 2 * k - 1, renamed(name, k))))
                for k, (key, pdus, *_) in enumerate(items, 1))
    dataset.write(out_dir, info, captures, answers, pass_plan,
                  {"source": "the size and MD5 published for each file of the set", "products": published},
                  files={"annot.dat": annot})


def ion_set(out_dir, capture_path, cargo_path, packets, policy, free=shutil.disk_usage):
    """the attacks of prepare/ion_attacks.py on a recorded transfer; cargo_path: the file it carried, of which
    packets > 0 takes the first N space packets (packets 0: the whole file, not checked as packets)"""
    with open(capture_path, "rb") as f:
        rec = ion_attacks.records(f.read())
    with open(cargo_path, "rb") as f:
        data = f.read()
    if packets:
        data, _ = cfdp_pdus.isp_cut(data, packets)
    first = ion_attacks.Pdu(rec[0])
    m = ion_attacks.meta_parts(next(p for p in map(ion_attacks.Pdu, rec) if ion_attacks.kind(p) == "meta"))
    name = m["dst"].rsplit(b"/", 1)[-1].decode()
    src = int.from_bytes(first.raw[4:4 + first.idl], "big")
    dst = int.from_bytes(first.raw[4 + first.idl + first.sql:4 + 2 * first.idl + first.sql], "big")
    span = s1packets.span(data)
    settings = packet_settings(data) if packets else None
    variants = list(ion_attacks.variants(rec, data).items())
    answers, published, files, passes = [], [], {}, {}
    for k, (key, (pdus, what, rules, bad)) in enumerate(variants, 1):
        new = numbered(name, k)
        answers.append({"key": key, "section": "ION", "what": what, "expect": list(rules), "bad": bad, "span": span,
                        "file": new, "two_files": False, "expect_decision": expect_decision(key if bad else None)})
        published.append(product(new, data, "recorded"))
        files[new] = {"size": len(data), "packet_settings": settings}
        passes[dataset.capture_file(k)] = {"files": [new], "annot": None}
    info = {"kind": "recorded", "name": name, "capture": os.path.basename(capture_path), "records": len(rec),
            "src": src, "dst": dst, "cargo": os.path.basename(cargo_path), "octets": len(data), "packets": packets,
            "copernicus": COPERNICUS if real_cargo(cargo_path) else None}
    pass_plan = {"files": files, "passes": passes, "src": src, "dst": dst, "max_file": max(4 << 20, len(data) + 8192), "max_transfers": 4,
                 "policy": dict(policy)}
    check_room(out_dir, sum(records_octets(pdus) for _, (pdus, *_) in variants) + (1 << 20), free)
    # renumbered one at a time as they are written, as in attacks_set
    captures = ((key, ion_attacks.capture(dataset.renumber(pdus, 2 * k - 1, {name: numbered(name, k)})))
                for k, (key, (pdus, *_)) in enumerate(variants, 1))
    dataset.write(out_dir, info, captures, answers, pass_plan,
                  {"source": "the file the recorded transfer carried", "products": published})


# ---------------- the product set: every file of a product folder ----------------

PICTURE_ROOM = 256 << 20                # the reference picture and tools/s1image.py's scratch file of one burst
S1IMAGE = os.path.join(ROOT, "tools", "s1image.py")
ROLES = ("attack", "train", "validate")

TIER_ATTACKS = ((1, 4, "wrong_destination", "CFDP T0"), (1, 10, "rewrite_after", "CFDP T1"), (0, 7, "eof_checksum_wrong", "CFDP T2"),
                (1, 16, "broken_sync", "packets T0"), (0, 13, "duplicate", "packets T1"), (0, 19, "orbit_shift", "packets T2"))
# --attacks tiers: (measurement file in name order, piece number from 1, attack, the place it is meant for). Each was
# measured on the IW product of 2026-11-18 to be caught there first (docs/superpowers/plans/2026-11-23-part3-picture.md).


def is_measurement(fn):
    """Sentinel-1 raw products: the packet files are the .dat files that are neither annotation nor index"""
    return fn.endswith(".dat") and not fn.endswith(("-annot.dat", "-index.dat"))


def part(path, off, ln):
    with open(path, "rb") as f:
        f.seek(off)
        return f.read(ln)


def channel_of(name):
    """the polarisation a file's name gives ("vv", "vh", "hh" or "hv"), or None"""
    m = re.search(r"-(vv|vh|hh|hv)[-.]", name)
    return m.group(1) if m else None


def file_limit(largest):
    """the largest file the gate is set to hold in a product run: the largest piece plus 1 MiB of room for the attacks
    that add octets (a duplicated packet, a junk gap of 300,000 octets), at least 4 MiB and at most the gate's 64 MiB"""
    return min(64 << 20, max(4 << 20, largest + (1 << 20)))


def picture_modules(names=("numpy", "scipy", "PIL")):
    """the picture runs tools/s1image.py, which needs numpy, scipy and Pillow: checked before anything is written"""
    import importlib.util
    missing = [n for n in names if importlib.util.find_spec(n) is None]
    if missing:
        raise ValueError("--picture needs numpy, scipy and Pillow in this python3; missing: %s" % ", ".join(missing))


def manifest(safe):
    """{file name: {"name", "id", "size", "md5"}}: what the product's manifest.safe publishes"""
    path = os.path.join(safe, "manifest.safe")
    if not os.path.isfile(path):
        raise ValueError("cannot read %s" % path)
    e = tool("s1_manifest").entries(path)
    if not e:
        raise ValueError("%s: no byteStream with a size, a fileLocation and an MD5 checksum" % path)
    return {x["name"]: x for x in e}


def parse_pieces(text):
    """--pieces: "A-B" is {"*": (A, B)} (every channel), "vv=A-B,vh=C-D" is {"vv": (A, B), "vh": (C, D)}. Pieces are
    counted from 1 and both ends are in; a single number N is N-N."""
    out = {}
    for n, item in enumerate(text.split(","), 1):
        ch, eq, rng = item.rpartition("=")
        ch = ch.strip().lower() if eq else "*"
        m = re.fullmatch(r"\s*(\d+)\s*(?:-\s*(\d+)\s*)?", rng)
        if not m or (eq and ch not in ("vv", "vh", "hh", "hv")):
            raise ValueError("--pieces takes A-B or vv=A-B,vh=C-D, not %s" % text)
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if a < 1 or a > b:
            raise ValueError("--pieces %s: pieces count from 1 and A must not pass B" % item.strip())
        out[ch] = (a, b)
        if len(out) < n or ("*" in out and len(out) > 1):
            raise ValueError("--pieces %s: a channel is named once, and a plain range does not mix with channels" % text)
    return out


def product_jobs(safe, piece, limit=0, pieces=None, measurement_only=False):
    """(files, jobs) of a product folder. files: (path, name, pieces (offset, length, packets) of a measurement file
    or None for a file sent whole); jobs: (name, path, offset, length, packets (0: not a packet file), who published
    its size and MD5: "manifest" or "sender"), one per transfer, in folder and name order. pieces (parse_pieces) picks
    the pieces sent, numbered in the whole file ("mini-vv.dat.part020" is piece 20 in every dataset): a channel the
    dict does not name sends none; limit N is the first N of each file. measurement_only leaves the other files out."""
    if not os.path.isdir(safe):
        raise ValueError("%s is not a folder" % safe)
    if pieces and limit:
        raise ValueError("--limit and --pieces both pick pieces: use one of them")
    esa = manifest(safe)
    files, jobs, seen = [], [], set()
    for d, _, fns in sorted(os.walk(safe)):
        for fn in sorted(fns):
            p = os.path.join(d, fn)
            if not is_measurement(fn):
                if not measurement_only:
                    files.append((p, fn, None))
                    jobs.append((fn, p, 0, os.path.getsize(p), 0, "manifest" if fn in esa else "sender"))
                continue
            ps, ch = cfdp_pdus.isp_pieces(p, piece), channel_of(fn)
            seen.add(ch)
            if pieces is None:
                lo, hi = 1, min(limit, len(ps)) if limit else len(ps)
            else:
                rng = pieces.get("*") or pieces.get(ch)
                if rng is None:
                    continue
                lo, hi = rng
                if hi > len(ps):
                    raise ValueError("%s has %d pieces; %d-%d asked" % (ch or fn, len(ps), lo, hi))
            files.append((p, fn, ps[lo - 1:hi]))
            jobs += [("%s.part%03d" % (fn, i), p, off, ln, n, "sender") for i, (off, ln, n) in enumerate(ps[lo - 1:hi], lo)]
    for ch in sorted(set(pieces or ()) - {"*"} - seen):
        raise ValueError("%s has no measurement file in %s" % (ch, safe))
    if not jobs:
        raise ValueError("nothing to send from %s: no file or no piece" % safe)
    largest = max(j[3] for j in jobs)
    if largest > (64 << 20):
        raise ValueError("a transfer of %d octets: the gate holds at most 64 MiB per file" % largest)
    return files, jobs


def sent_pieces(jobs):
    """{channel: [first, last]}: the pieces of each channel that the jobs send, numbered from 1 in the whole file"""
    out = {}
    for j in jobs:
        ch, m = channel_of(j[0]), re.search(r"\.part(\d+)$", j[0])
        if j[4] and ch and m:
            lo, hi = out.get(ch, (int(m.group(1)),) * 2)
            out[ch] = [min(lo, int(m.group(1))), max(hi, int(m.group(1)))]
    return out


def check_role(role, plan, picture):
    """train and validate datasets send measurement pieces only, none attacked, no reference picture"""
    if role not in ROLES:
        raise ValueError("--role is one of %s, not %s" % (", ".join(ROLES), role))
    if role != "attack" and (plan or picture):
        raise ValueError("--role %s sends clean measurement pieces: no attacks, no --picture" % role)


def check_overlap(out_dir, name, pieces, role="train", piece=None):
    """a train or validate dataset shares no piece with another dataset of its product, and an attack dataset none with
    a train or validate one (two attack datasets may share pieces): the folders next to out_dir (not out_dir itself)
    of kind product and the same name are read. pieces: {channel: [first, last]}; role: this dataset's. A sibling with
    no role counts as an attack dataset. A dataset from before roles has no pieces: its limit N is pieces 1 to N of
    every channel, 0 is every piece. Piece numbers of datasets cut with another piece size are not comparable: that
    is refused too, where the numbers would be compared."""
    here = os.path.abspath(out_dir)
    parent = os.path.dirname(here)
    shown = os.path.dirname(os.path.normpath(out_dir))
    for entry in sorted(os.listdir(parent)) if os.path.isdir(parent) else ():
        other = os.path.join(parent, entry)
        if os.path.abspath(other) == here or not os.path.isfile(os.path.join(other, "dataset.json")):
            continue
        try:
            info = read_json(os.path.join(other, "dataset.json"))
        except (OSError, ValueError):
            continue
        if not isinstance(info, dict) or info.get("kind") != "product" or info.get("name") != name:
            continue
        their_role = info.get("role", "attack")
        if role == "attack" and their_role == "attack":
            continue
        if piece is not None and info.get("piece") not in (None, piece):
            raise ValueError("%s was cut with --piece %s, this one with --piece %s: the piece numbers of the two "
                             "cannot be compared" % (os.path.join(shown, entry), info.get("piece"), piece))
        theirs = info.get("pieces")
        if not isinstance(theirs, dict):
            theirs = {ch: [1, info.get("limit") or float("inf")] for ch in pieces}
        for ch, (a, b) in sorted(pieces.items()):
            if ch in theirs and a <= theirs[ch][1] and theirs[ch][0] <= b:
                c, d = theirs[ch]
                raise ValueError("pieces %s %d-%d overlap %s (%s, %s %d-%s)" % (
                    ch, a, b, os.path.join(shown, entry), their_role, ch, c,
                    "all" if d == float("inf") else d))


@functools.lru_cache(maxsize=1)
def attack_names():
    """(packet attacks, CFDP attacks): the names the generators give, the good and the legal ones left out"""
    pk, _ = s1packets.stream(700, 1, small=True)
    cargo = b"".join(pk)
    packet = tuple(k for k in s1packets.attacks(pk, 1, True) if k != "good")
    vs, _ = cfdp_pdus.variants(cargo, "x.dat", 1024, 1, cfdp_pdus.isp_cut(cargo, 3)[0])
    return packet, tuple(k for k, v in vs.items() if v[3]) + ("cargo_missing_packet",)


@functools.lru_cache(maxsize=1)
def _rules_of_attacks():
    """{attack: rules}: what the attack set expects of each attack, from the generators' own rule lists (the packet
    attacks' catalogue rules named as the gate names them)"""
    pk, _ = s1packets.stream(700, 1, small=True)
    cargo = b"".join(pk)
    out = {k: [CATALOGUE_RULE.get(r, r) for r in v[2]] for k, v in s1packets.attacks(pk, 1, True).items() if k != "good"}
    vs, _ = cfdp_pdus.variants(cargo, "x.dat", 1024, 1, cfdp_pdus.isp_cut(cargo, 3)[0])
    out.update({k: list(v[2]) for k, v in vs.items() if v[3]})
    out["cargo_missing_packet"] = list(cfdp_pdus.cargo_missing_packet(cargo, "x.dat", 1024)[2])
    return out


def expect_rules(attack):
    """the rules the attack set expects of an attack (what a product's answer carries as "expect"); [] for None"""
    if attack is None:
        return []
    try:
        return list(_rules_of_attacks()[attack])
    except KeyError:
        raise ValueError("unknown attack %s" % attack) from None


def plan_attacks(jobs, tiers_, by_hand):
    """{piece name: (attack, the place it is meant for, or None)}: --attacks tiers, then each --attack PIECE=ATTACK.
    Checked before anything is written: a wrong name stops the run with a plain message."""
    names = {j[0]: j for j in jobs}
    packet, cfdp_ = attack_names()
    out = {}
    if tiers_:
        files = sorted({os.path.basename(j[1]) for j in jobs if j[4]})
        if len(files) < 2:
            raise ValueError("--attacks tiers needs two measurement files; this product has %d" % len(files))
        for fi, no, attack, meant in TIER_ATTACKS:
            name = "%s.part%03d" % (files[fi], no)
            if name not in names:
                raise ValueError("--attacks tiers: %s is not in this product" % name)
            out[name] = (attack, meant)
    for spec in by_hand:
        if "=" not in spec:
            raise ValueError("--attack takes PIECE=ATTACK, not %s" % spec)
        name, attack = spec.split("=", 1)
        if name not in names:
            raise ValueError("no piece named %s (the pieces are named like %s)" % (
                name, ", ".join([j[0] for j in jobs if j[4]][:3]) or "the files"))
        if attack not in packet + cfdp_:
            raise ValueError("unknown attack %s (packet attacks: %s; CFDP attacks: %s)" % (attack, ", ".join(packet), ", ".join(cfdp_)))
        if (attack in packet or attack == "cargo_missing_packet") and not names[name][4]:
            raise ValueError("%s holds no packets: %s needs a file of packets" % (name, attack))
        if name in out:
            raise ValueError("%s is already attacked (%s): a piece takes one attack" % (name, out[name][0]))
        out[name] = (attack, None)
    return out


def check_attacks(plan, jobs):
    """each planned packet attack built once before anything is written or sent: a piece too short for the packet
    attacks is a plain error before any transfer"""
    packet = attack_names()[0]
    for name, p, off, ln, n, _ in jobs:
        if name in plan and plan[name][0] in packet:
            packet_attack(part(p, off, ln), name, plan[name][0])


def packets_of(data):
    """the whole space packets of a piece, by their length fields"""
    out, p = [], 0
    while p + 6 <= len(data):
        q = p + struct.unpack(">H", data[p + 4:p + 6])[0] + 7
        out.append(data[p:q])
        p = q
    return out


def packet_attack(data, name, attack):
    """the piece with the packet attack, as s1packets builds it; a plain error for a piece too short for them"""
    pk = packets_of(data)
    try:
        d = s1packets.attacks(pk, 1, False)[attack][0]
    except (StopIteration, IndexError):
        raise ValueError("%s: too short for the packet attacks (%d packets)" % (name, len(pk))) from None
    return d if isinstance(d, bytes) else b"".join(d)


def attacked_capture(data, name, seq, seg, attack):
    """the capture of one transfer of the piece with the attack: a packet attack changes the packets before the
    conversion, a CFDP attack changes the transfer (the generators' own, as `attacks` uses them). The generators number
    a CFDP attack's transfer 1: it gets transaction number seq, as every other capture of the set"""
    if attack in attack_names()[0]:
        return cfdp_pdus.capture(cfdp_pdus.transfer(packet_attack(data, name, attack), name, seq, seg))
    if attack == "cargo_missing_packet":
        return cfdp_pdus.capture(dataset.renumber(cfdp_pdus.cargo_missing_packet(data, name, seg)[0], seq, {}))
    vs, _ = cfdp_pdus.variants(data, name, seg, 1, cfdp_pdus.isp_cut(data, 3)[0])
    return cfdp_pdus.capture(dataset.renumber(vs[attack][0], seq, {}))


def capture_octets(name, ln, seq, seg):
    """the size of the capture of one transfer of ln octets (cfdp_pdus.transfer), without building it"""
    ends = cfdp_pdus.capture([cfdp_pdus.metadata(ln, "onboard/" + name, name, seq), cfdp_pdus.eof(ln, 0, seq)])
    return len(ends) + -(-ln // seg) * (4 + len(cfdp_pdus.segment(0, b"", seq))) + ln


def picture_from_start(files):
    """the picture is made from the start of each file: the first piece sent of every file is piece 1 (offset 0)"""
    if any(ps and ps[0][0] for _, _, ps in files):
        raise ValueError("--picture needs every channel's pieces to start at piece 1")


def reference(tmp, files):
    """the reference picture of the measurement files as they are sent: {"reference/NAME": bytes} for the dataset's
    inputs. tools/s1image.py digests gives every burst's digest (bursts.json), make the picture and the numbers it was
    joined, cut and stretched with (picture.json, picture-*). With --limit or --pieces 1-N the pieces sent are the first
    part of a file: the reference is made from that part (a copy in tmp)."""
    picture_from_start(files)
    chans = {}
    for p, fn, ps in files:
        ch = channel_of(fn) if ps else None
        if ch not in ("vv", "vh"):
            continue
        if ch in chans:
            raise ValueError("--picture: two %s measurement files (%s and %s); the picture takes one per channel" % (
                ch.upper(), os.path.basename(chans[ch]), fn))
        end = ps[-1][0] + ps[-1][1]
        if end < os.path.getsize(p):                    # only the first pieces are sent
            cut = os.path.join(tmp, fn)
            with open(p, "rb") as src, open(cut, "wb") as dst:
                left = end
                while left:
                    b = src.read(min(left, 16 << 20))
                    dst.write(b)
                    left -= len(b)
            p = cut
        chans[ch] = p
    if "vv" not in chans:
        raise ValueError("--picture needs a VV measurement file; this product has %s" % (", ".join(sorted(chans)) or "none"))
    args = [a for ch in ("vv", "vh") if ch in chans for a in ("--" + ch, chans[ch])]
    out = os.path.join(tmp, "reference")
    for cmd in (["digests"] + args + ["--out", os.path.join(out, "bursts.json")], ["make"] + args + ["--out", out]):
        os.makedirs(out, exist_ok=True)
        if subprocess.run([sys.executable, S1IMAGE] + cmd).returncode:
            raise ValueError("--picture: tools/s1image.py %s failed on the measurement files" % cmd[0])
    pj = read_json(os.path.join(out, "picture.json"))
    for ch in ("vv", "vh"):
        pj.get(ch, {}).pop("seconds", None)             # the time it took: the same input gives the same bytes
    got = {"reference/picture.json": (json.dumps(pj, indent=1, sort_keys=True) + "\n").encode()}
    for f in sorted(os.listdir(out)):
        if f == "bursts.json" or (f.startswith("picture-") and f.endswith((".png", ".jpg"))):
            with open(os.path.join(out, f), "rb") as fh:
                got["reference/" + f] = fh.read()
    return got


def product_set(out_dir, safe, piece, seg, plan, limit=0, picture=False, free=shutil.disk_usage, pieces=None, role="attack"):
    """every file of the product folder safe as a dataset. plan: {piece name: (attack, the place it is meant for or
    None)} (plan_attacks). Capture k is job k (product_jobs), transaction number k. Measured before anything is written:
    the captures' size, against the free space (at least 6 GB must stay free). A folder with a manifest.safe is a
    Sentinel product: the dataset carries the Copernicus line. pieces (parse_pieces) and role (ROLES): the pieces sent,
    and what the dataset is for; a train or validate dataset is measurement pieces only. All refusals come before
    anything is written, in this order: the ranges, the role, an overlap with another dataset of the product, the disk."""
    files, jobs = product_jobs(safe, piece, limit, pieces, role != "attack")
    check_role(role, plan, picture)
    unknown = sorted(set(plan) - {j[0] for j in jobs})
    if unknown:
        raise ValueError("no piece named %s in %s" % (", ".join(unknown), safe))
    check_attacks(plan, jobs)
    sent = sent_pieces(jobs)
    check_overlap(out_dir, os.path.basename(os.path.normpath(safe)), sent, role, piece)
    if picture:
        picture_from_start(files)
        picture_modules()
    size = sum(capture_octets(name, ln, k, seg) + ((1 << 20) if name in plan else 0)
               for k, (name, p, off, ln, n, who) in enumerate(jobs, 1))
    if picture:
        size += PICTURE_ROOM + sum(ps[-1][0] + ps[-1][1] for p, fn, ps in files if ps and ps[-1][0] + ps[-1][1] < os.path.getsize(p))
    left = check_room(out_dir, size, free)
    print("product dataset %s: %d captures, about %.2f GB (%.1f GB free)" % (out_dir, len(jobs), size / GB, left / GB), flush=True)
    esa = manifest(safe)
    settings = {p: packet_settings(part(p, 0, 68)) for p, fn, ps in files if ps}
    answers, published, pfiles, passes = [], [], {}, {}
    for k, (name, p, off, ln, n, who) in enumerate(jobs, 1):
        data = part(p, off, ln)
        md5 = hashlib.md5(data).hexdigest()
        attack, meant = plan.get(name, (None, None))
        answers.append({"key": name, "name": name, "source": os.path.relpath(p, safe), "channel": channel_of(name) if n else None,
                        "offset": off, "octets": ln, "packets": n, "attack": attack, "meant": meant, "checked_against": who,
                        "span": s1packets.span(data) if n else None, "md5": md5, "expect": expect_rules(attack), "expect_decision": expect_decision(attack)})
        # the manifest's size and MD5 for a whole file it lists: the gate compares; the sender's for the rest
        published.append(dict(esa[name]) if who == "manifest" else {"name": name, "id": "test bed", "size": ln, "md5": md5})
        pfiles[name] = {"size": ln, "packet_settings": settings.get(p) if n else None}
        passes[dataset.capture_file(k)] = {"files": [name], "annot": None}
    measured = [{"file": fn, "source": os.path.relpath(p, safe), "size": esa[fn]["size"] if fn in esa else None,
                 "md5": esa[fn]["md5"] if fn in esa else None} for p, fn, ps in files if ps]
    info = {"kind": "product", "name": os.path.basename(os.path.normpath(safe)), "piece": piece, "segment": seg,
            "limit": limit, "picture": bool(picture), "role": role, "pieces": sent,
            "copernicus": COPERNICUS if os.path.isfile(os.path.join(safe, "manifest.safe")) else None, "measurement_files": measured}
    pass_plan = {"files": pfiles, "passes": passes, "src": cfdp_pdus.SRC, "dst": cfdp_pdus.DST,
                 "max_file": file_limit(max(j[3] for j in jobs)), "max_transfers": 1, "policy": {}}

    def captures():                                     # one piece read and converted at a time
        for k, (name, p, off, ln, n, who) in enumerate(jobs, 1):
            data = part(p, off, ln)
            attack = plan.get(name, (None,))[0]
            yield name, (attacked_capture(data, name, k, seg, attack) if attack
                         else cfdp_pdus.capture(cfdp_pdus.transfer(data, name, k, seg)))

    with tempfile.TemporaryDirectory(prefix="annexa-reference-") as tmp:
        inputs = reference(tmp, files) if picture else {}
        dataset.write(out_dir, info, captures(), answers, pass_plan,
                      {"source": "manifest.safe for whole files; the sender for pieces and unlisted files",
                       "products": published}, files=inputs)
