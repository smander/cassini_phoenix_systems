#!/usr/bin/env python3
"""Which tier caught an attack first, from the gates' records (standard library only).

`annexa-node cfdp` checks a capture in three tiers: CFDP T0 each PDU, T1 the transfer, T2 the
file. Inside T2 the packet check runs the packet gate on the file's packets, in that gate's
own tiers: packets T0 each packet, T1 the window, T2 the blocks and the file. A run writes the
CFDP gate's records to OUT/gate/ and the packet gate's records for transfer ID to
OUT/content/ID/gate/.

"First" is the lowest of these places where a pattern (a P rule: an attack signature) fired:
1. a CFDP pattern other than file_content_rejected, at its tier (CFDP T0, T1, then T2): the
   CFDP gate's own file checks come before the packet tiers;
2. otherwise, when file_content_rejected fired, the packet patterns, at their tier (packets
   T0, T1, T2): the refusal is traced into the packet gate's records for the file;
3. file_content_rejected with no packet pattern stays at CFDP T2.
The specifications (S rules: legal behaviour) count, in the same way, only when no pattern
fired at all. They mirror the patterns, and CFDP T2's legal_file fires whenever the content is
rejected, which would otherwise hide the packet tiers.

The tier of a rule comes from the package's tier files (P(...) and S(...) in t0, t1 and t2),
not from the verdict lines, which stop after max_records. The verdict lines give the sequence
counts of the packets a rule named.
"""
import glob
import json
import os
import re

PLACES = ("CFDP T0", "CFDP T1", "CFDP T2", "packets T0", "packets T1", "packets T2")
PUBLISHED = "published checksum"
NOT_CAUGHT = "not caught"
REJECTED = "file_content_rejected"
RULE = re.compile(r"^([PS])\((\w+)\)\s*=")


def rule_tiers(package):
    """{rule: (tier 0..2, "P" or "S")}: every rule and specification of the package's tier files"""
    pkg = json.load(open(package))
    folder = os.path.dirname(package)
    out = {}
    for key, t in pkg["tiers"].items():
        tier = int(key[1:])                          # "t0" -> 0
        for name in (t["rules"], t["specs"]):
            for line in open(os.path.join(folder, name)):
                m = RULE.match(line)
                if m:
                    out[m.group(2)] = (tier, m.group(1))
    return out


def rule_notes(package):
    """{rule: the plain-language reason written above it in the package's tier files}: the comment lines directly
    above a P(...) or S(...) line (no blank line between), shared by the rule lines that follow the same comment;
    a rule with no comment above it is left out"""
    pkg = json.load(open(package))
    folder = os.path.dirname(package)
    out = {}
    for t in pkg["tiers"].values():
        for name in (t["rules"], t["specs"]):
            comment, after_rule = [], False
            for line in open(os.path.join(folder, name)):
                text = line.strip()
                if not text:
                    comment, after_rule = [], False
                elif text.startswith("#"):
                    if after_rule:                   # a new comment, for the rules that follow it
                        comment, after_rule = [], False
                    comment.append(text.lstrip("#").strip())
                else:
                    m = RULE.match(line)
                    if m:
                        after_rule = True
                        if comment:
                            out[m.group(2)] = " ".join(comment)
    return out


def _lowest(rules, tiers_of, kind, skip=()):
    """(tier, sorted rules) of the lowest tier where a rule of `kind` fired, or None"""
    found = [(tiers_of[r][0], r) for r in rules if r not in skip and tiers_of[r][1] == kind]
    if not found:
        return None
    t = min(x[0] for x in found)
    return t, sorted(r for x, r in found if x == t)


def first_tier(cfdp, packets, ct, pt):
    """(place or None, sorted rules at that place): cfdp and packets are {rule: hits} of the CFDP
    gate and of the packet gate (over the capture's files); ct and pt their rule_tiers"""
    for r in cfdp:
        ct[r]                                        # a rule the package does not have: KeyError
    for r in packets:
        pt[r]
    for kind in ("P", "S"):
        c = _lowest(cfdp, ct, kind, skip=(REJECTED,))
        if c:
            return "CFDP T%d" % c[0], c[1]
        if REJECTED in cfdp:
            p = _lowest(packets, pt, kind)
            if p:
                return "packets T%d" % p[0], p[1]
            if kind == "P":
                return "CFDP T2", [REJECTED]
    return None, []


def caught(alone, enforce, ct, pt):
    """(place, rules) of an attack: its first tier in the "alone" mode; else PUBLISHED with the
    patterns that fired in enforce mode (the published MD5 and size, or the annotation); else
    NOT_CAUGHT. alone and enforce: mode results with "cfdp" and "packets" {rule: hits}"""
    place, rules = first_tier(alone["cfdp"], alone["packets"], ct, pt)
    if place:
        return place, rules
    pats = sorted([r for r in enforce["cfdp"] if ct[r][1] == "P"] + [r for r in enforce["packets"] if pt[r][1] == "P"])
    if pats:
        return PUBLISHED, pats
    return NOT_CAUGHT, []


PUBLISHED_RULES = ("file_md5_bad", "file_size_bad", "file_unknown")   # the CFDP T2 checks against the catalogue


def without_published(result, ct, pt):
    """(place, rules) of a run that had the published size and MD5, as the "alone" mode of `attacks` would give it:
    the first tier of the patterns that fired, the checks against the catalogue left out; else PUBLISHED with those
    checks; else the specifications (which then fired for no catalogue reason); else NOT_CAUGHT. The order matters:
    legal_file, a specification, fires whenever the published MD5 or size does not match."""
    cf = {r: n for r, n in result["cfdp"].items() if r not in PUBLISHED_RULES}
    place, rules = first_tier({r: n for r, n in cf.items() if ct[r][1] == "P"},
                              {r: n for r, n in result["packets"].items() if pt[r][1] == "P"}, ct, pt)
    if place:
        return place, rules
    published = sorted(r for r in result["cfdp"] if r in PUBLISHED_RULES)
    if published:
        return PUBLISHED, published
    place, rules = first_tier(cf, result["packets"], ct, pt)
    return (place, rules) if place else (NOT_CAUGHT, [])


def fired(result, ct, pt):
    """[(place, rule, hits)]: the patterns of a mode result, in PLACES order, then by rule"""
    out = [("CFDP T%d" % ct[r][0], r, n) for r, n in result["cfdp"].items() if ct[r][1] == "P"]
    out += [("packets T%d" % pt[r][0], r, n) for r, n in result["packets"].items() if pt[r][1] == "P"]
    return sorted(out, key=lambda x: (PLACES.index(x[0]), x[1]))


def read_run(out_dir):
    """{"summary": the CFDP gate's gate/summary.json, "packets": {rule: hits} of the packet gate
    over every file of the capture, "named": {rule: [seq, ...]}, the sequence counts of the packet
    and window records whose patterns named them}"""
    summary = json.load(open(os.path.join(out_dir, "gate", "summary.json")))
    packets, named = {}, {}
    dirs = glob.glob(os.path.join(out_dir, "content", "*", "gate"))
    for d in sorted(dirs, key=lambda p: int(os.path.basename(os.path.dirname(p)))):
        s = os.path.join(d, "summary.json")
        if os.path.exists(s):
            for r, n in json.load(open(s))["rules"].items():
                packets[r] = packets.get(r, 0) + n
        v = os.path.join(d, "verdicts.jsonl")
        if os.path.exists(v):
            for line in open(v):
                if not line.strip():
                    continue
                rec = json.loads(line)
                if "seq" not in rec:
                    continue
                for reason in rec["reasons"]:
                    if reason["kind"] == "P":
                        named.setdefault(reason["rule"], []).append(rec["seq"])
    return {"summary": summary, "packets": packets, "named": named}


def read_expected(path):
    """{attack: place} from lines "NAME PLACE"; "#" comments and blank lines are skipped"""
    out = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, place = line.split(None, 1)
        out[name] = " ".join(place.split())
    return out


def mismatches(rows, expected):
    """[(attack, expected or None, found or None)]: the rows whose place is not the expected one,
    in row order, then the expected attacks no row has, in file order"""
    out = [(r["key"], expected.get(r["key"]), r["place"]) for r in rows if expected.get(r["key"]) != r["place"]]
    keys = {r["key"] for r in rows}
    return out + [(k, v, None) for k, v in expected.items() if k not in keys]
