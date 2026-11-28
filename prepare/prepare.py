#!/usr/bin/env python3
"""Writes test inputs as datasets (prepare/dataset.py), for mission-control/bench.py run --dataset.

  python3 prepare/prepare.py attacks --packets 700 --small --out datasets/NAME
        the attack set on generated packets, with the ION set in NAME/ion
  python3 prepare/prepare.py attacks --isp FILE.dat --annot FILE-annot.dat --packets 3000 --out datasets/NAME
        the same on the first packets of a measurement file of a downloaded product
  python3 prepare/prepare.py recorded --capture ION.cfdp --cargo FILE --packets 12 --out datasets/NAME
        the attacks on a recorded transfer (ION's)
  python3 prepare/prepare.py product --safe PRODUCT.SAFE [--attacks tiers] [--attack PIECE=ATTACK ...] [--picture] --out datasets/NAME
        every file of a downloaded Sentinel-1 raw product, measurement files in pieces of --piece octets
        (default 32 MiB), some pieces attacked; --picture adds the reference picture (inputs/reference/)
  python3 prepare/prepare.py product --safe PRODUCT.SAFE --pieces vv=1-20,vh=1-19 --role train --out datasets/NAME
        only those pieces (counted from 1, both ends in; A-B is every channel; --limit N is --pieces 1-N). --role
        attack (default) is the demo; train and validate send measurement pieces only, no attacks, no --picture.
        A product's datasets never share a piece: the new one is refused if a dataset next to --out does

Each prints one line per dataset it writes: "dataset DIR: N captures, M octets".
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import dataset  # noqa: E402
import s1packets  # noqa: E402
import sets  # noqa: E402

ION_CAPTURE = os.path.join(ROOT, "annexa", "tests", "fixtures", "ion", "ion-12-packets.cfdp")
ION_CARGO = os.path.join(ROOT, "annexa", "tests", "fixtures", "s1real", "excerpt-vv.dat")
POLICY = "allow_absolute_destination=1,class1_only=1"      # ION names files by full path; the link is one-way Class 1


def policy_of(text):
    return dict((k, int(v)) for k, v in (kv.split("=") for kv in text.split(",") if kv))


def readable(*paths):
    """every input file is checked before anything is written: a wrong path must not cost a whole run"""
    for f in paths:
        if f and not (os.path.isfile(f) and os.access(f, os.R_OK)):
            raise SystemExit("cannot read %s" % f)


def said(out):
    ds = dataset.read(out)
    print("dataset %s: %d captures, %d octets" % (out, len(ds["captures"]), sum(os.path.getsize(c["path"]) for c in ds["captures"])))


def attacks(out, packets=3000, small=False, seed=1, seg=1024, isp=None, annot=None, first=0, ion=None):
    """the attack set into OUT; ion: None, or (recorded capture, the cargo it carried, its packets, the link policy),
    whose ION set goes into OUT/ion and is named in OUT's dataset.json"""
    readable(isp, annot, *(ion[:2] if ion else ()))
    if isp:
        pk, an = s1packets.read_packets(isp, annot, packets, first)
        if len(pk) < packets:
            raise SystemExit("%s has only %d packets from packet %d on" % (isp, len(pk), first))
        name = os.path.basename(isp)
        source = "packets %d to %d of %s, as downlinked" % (first, first + len(pk) - 1, name)
    else:
        pk, an = s1packets.stream(packets, seed, small)
        name = s1packets.NAME
        source = "%d generated packets (prepare/s1packets.py, seed %d%s)" % (packets, seed, ", short ones" if small else "")
    sets.attacks_set(out, pk, an, name, source, seed, small, seg, real=bool(isp), ion="ion" if ion else None)
    said(out)
    if ion:
        recorded(os.path.join(out, "ion"), *ion)


def recorded(out, capture, cargo, packets, policy):
    readable(capture, cargo)
    sets.ion_set(out, capture, cargo, packets, policy)
    said(out)


def product_plan(safe, piece, limit=0, tiers_=False, by_hand=(), pieces=None, role="attack"):
    """the attacks on the pieces, {piece: (attack, the place it is meant for or None)}, checked before anything is
    written: a wrong piece, range or attack stops with a plain message; train and validate take no attacks"""
    sets.check_role(role, tiers_ or by_hand, False)
    _, jobs = sets.product_jobs(safe, piece, limit, pieces, role != "attack")
    plan = sets.plan_attacks(jobs, tiers_, list(by_hand))
    sets.check_attacks(plan, jobs)
    return plan


def product(out, safe, piece, seg, plan, limit=0, picture=False, pieces=None, role="attack"):
    sets.product_set(out, safe, piece, seg, plan, limit, picture, pieces=pieces, role=role)
    said(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Writes test inputs as datasets.")
    ap.add_argument("cmd", choices=["attacks", "recorded", "product"])
    ap.add_argument("--out", required=True, help="the dataset folder (replaced if it is a dataset)")
    ap.add_argument("--packets", type=int, default=None,
                    help="attacks: the cargo's packets (default 3000); recorded: the cargo is the first N packets of --cargo")
    ap.add_argument("--small", action="store_true", help="attacks: short generated packets (the test suite)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seg", type=int, default=1024, help="attacks, product: the File Data PDUs' data, octets")
    ap.add_argument("--isp", help="attacks: a measurement file of a downloaded product; its packets are the cargo")
    ap.add_argument("--annot", help="attacks: the annotation file that belongs to --isp")
    ap.add_argument("--first", type=int, default=0, help="attacks: the first packet to take from --isp")
    ap.add_argument("--ion-capture", default=ION_CAPTURE, help="attacks: ION's recorded PDUs for the ION set in OUT/ion, or none")
    ap.add_argument("--ion-cargo", default=ION_CARGO, help="attacks: the file ION's transfer carried")
    ap.add_argument("--ion-packets", type=int, default=12, help="attacks: ION's file is the first N packets of --ion-cargo")
    ap.add_argument("--capture", help="recorded: the recorded transfer (records of a 4-octet length and a PDU)")
    ap.add_argument("--cargo", default=ION_CARGO, help="recorded: the file the recorded transfer carried")
    ap.add_argument("--policy", default=POLICY, help="the link's policy switches for the recorded transfer")
    ap.add_argument("--safe", help="product: the product folder (holds manifest.safe)")
    ap.add_argument("--piece", type=int, default=32 << 20, help="product: the largest piece of a measurement file, octets")
    ap.add_argument("--limit", type=int, default=0, help="product: only the first N pieces of each measurement file (--pieces 1-N)")
    ap.add_argument("--pieces", help="product: A-B, or vv=A-B,vh=C-D: these pieces (from 1, both ends in) of each measurement file")
    ap.add_argument("--role", choices=sets.ROLES, default="attack",
                    help="product: attack (the demo), or train / validate (measurement pieces only, no attacks)")
    ap.add_argument("--attacks", choices=["tiers"], help="product: attack six pieces, one for each place a tier catches it")
    ap.add_argument("--attack", action="append", default=[], help="product: PIECE=ATTACK, a piece attacked by hand (repeatable)")
    ap.add_argument("--picture", action="store_true", help="product: the reference picture (tools/s1image.py digests and make)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "attacks":
            if bool(a.isp) != bool(a.annot):
                ap.error("--isp and --annot go together")
            if a.small and a.isp:
                ap.error("--small is for generated packets, not with --isp")
            ion = None if a.ion_capture == "none" else (a.ion_capture, a.ion_cargo, a.ion_packets, policy_of(a.policy))
            attacks(a.out, a.packets if a.packets is not None else 3000, a.small, a.seed, a.seg, a.isp, a.annot, a.first, ion)
        elif a.cmd == "recorded":
            if not a.capture:
                ap.error("recorded needs --capture FILE")
            recorded(a.out, a.capture, a.cargo, a.packets or 0, policy_of(a.policy))
        else:
            if not a.safe:
                ap.error("product needs --safe PRODUCT.SAFE")
            if a.pieces is not None and a.limit:
                ap.error("--limit and --pieces both pick pieces: use one of them")
            pieces = sets.parse_pieces(a.pieces) if a.pieces is not None else None
            plan = product_plan(a.safe, a.piece, a.limit, a.attacks == "tiers", a.attack, pieces, a.role)
            product(a.out, a.safe, a.piece, a.seg, plan, a.limit, a.picture, pieces, a.role)
    except ValueError as e:                             # sets, dataset.write and renumber: a wrong input, folder or number
        raise SystemExit(str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
