#!/usr/bin/env python3
"""CFDP runs through the CFDP gate (standard library only).

Checks the captures of a dataset (prepare/prepare.py writes it; prepare/dataset.py reads it)
with `annexa-node cfdp` and writes the report. `attacks`, `recorded` and `product` prepare
their dataset into RUN/dataset and run it.

  python3 mission-control/bench.py run --dataset DIR --run-dir RUN        a dataset of kind attacks, recorded or product
  python3 mission-control/bench.py run --dataset DIR --run-dir RUN --picture   a product dataset made with --picture, and the
                                    picture of what passed, judged against the dataset's reference
  python3 mission-control/bench.py attacks --packets 700 --small              15 packet and 32 CFDP attacks on generated packets
  python3 mission-control/bench.py attacks --isp FILE.dat --annot FILE-annot.dat --packets 3000 --label attacks-real \\
                                    --report results/attacks.md        the same on the first packets of a downloaded product
  python3 mission-control/bench.py product --safe PRODUCT.SAFE                every file of a downloaded Sentinel-1 raw product
  python3 mission-control/bench.py product --safe PRODUCT.SAFE --attacks tiers   six pieces attacked, one for each tier
  python3 mission-control/bench.py product --safe PRODUCT.SAFE --attack PIECE=ATTACK ...   pieces attacked by hand
  python3 mission-control/bench.py recorded --capture ION.cfdp --cargo FILE   the attacks applied to another implementation's PDUs

`attacks` takes Sentinel-1 packets (generated, or the first packets of a measurement file),
adds the 15 packet attacks of prepare/s1packets.py before conversion and the 32 CFDP
attacks of prepare/cfdp_pdus.py after it, and checks every capture three times, one
capture at a time: in measure mode and in enforce mode with the published size and MD5, the
packet check, its settings and the annotation; and in enforce mode with the packet check and
its settings only ("alone"), which decides the tier each attack is credited to
(mission-control/tiers.py). The attacks on ION's recorded PDUs get a section of their own.

`recorded` checks each capture three times: in measure mode; in enforce mode with the cargo's
published size and MD5 and (for packet cargo) the packet check on the reassembled file; and
in enforce mode with neither ("alone"), where only the CFDP tiers decide.

`product` sends every file of a product folder as transfers, in enforce mode. A
measurement file (a file of space packets) is cut at packet boundaries into pieces the gate
can hold, each piece one transfer, as an on-board file of instrument packets would be. The
catalogue takes size and MD5 from the product's manifest.safe for the whole files; for the
pieces, and for files the manifest does not list, the sender computes them. The pieces also
get the packet check, with the packet gate's settings for their file. Each delivered file is
compared with what was sent and deleted (kept in RUN/kept/ when it differs; with --picture a
delivered piece is kept in RUN/delivered/ until the picture is made); the delivered pieces of
a measurement file are joined on the way and compared with the manifest's MD5 of the whole
file. --attacks tiers or --attack PIECE=ATTACK attack some pieces with the attacks of
`attacks`; the report then says which tier caught each one first.
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the project root
sys.path.insert(0, os.path.join(ROOT, "prepare"))
sys.path.insert(0, os.path.join(ROOT, "mission-control"))
import ion_attacks as cfdpmutate  # noqa: E402
import dataset  # noqa: E402
import prepare as prep  # noqa: E402
import sets  # noqa: E402
import tiers  # noqa: E402

BIN = os.path.join(ROOT, "annexa", "build", "%s-%s" % (platform.system(), platform.machine()), "annexa-node")
S1_PACKAGE = os.path.join(ROOT, "annexa", "constraints", "s1", "gate-s1-v1.json")
CT = tiers.rule_tiers(os.path.join(ROOT, "annexa", "constraints", "cfdp", "gate-cfdp-v2.json"))
PT = tiers.rule_tiers(S1_PACKAGE)
MODES = {"measure": ("measure", True), "enforce": ("enforce", True), "alone": ("enforce", False)}
MARKER = ".bench-run"                       # RUN/.bench-run: a folder this bench made or cleared, and may clear again
PASS_PLAN_KEYS = ("files", "passes", "src", "dst", "max_file", "max_transfers", "policy")   # what every run reads


def picture_modules(names=("numpy", "scipy", "PIL")):
    """--picture needs numpy, scipy and Pillow: checked before anything runs"""
    try:
        sets.picture_modules(names)
    except ValueError as e:
        raise SystemExit(str(e))


def picture_room(ds, run, free=shutil.disk_usage):
    """--picture keeps every delivered piece of a measurement file in RUN/delivered until the picture is made: their
    total must leave at least 6 GB free, checked before any capture"""
    size = sum(a["octets"] for a in ds["answers"] if a.get("channel"))
    try:
        sets.check_room(run, size, free)
    except ValueError as e:
        raise SystemExit("--picture keeps the delivered pieces until the picture is made: %s" % e)


def uplink(run, mode, catalogue=True):
    d = os.path.join(run, "uplink-" + mode + ("" if catalogue else "-nocat"))
    os.makedirs(d, exist_ok=True)
    src = os.path.join(ROOT, "annexa", "constraints", "cfdp")
    pkg = json.load(open(os.path.join(src, "gate-cfdp-v2.json")))
    names = [pkg["semantics"]] + [pkg["gate"][k] for k in ("semantics", "process", "audit")]
    for t in pkg["tiers"].values():
        names += [t["rules"], t["specs"]]
        t["mode"] = t["spec_mode"] = mode
    for n in names:
        shutil.copy(os.path.join(src, n), os.path.join(d, n))
    if catalogue:
        shutil.copy(os.path.join(run, "sender", "catalogue.json"), os.path.join(d, "catalogue.json"))
        pkg["catalogue"] = {"file": "catalogue.json", "sha256": {"file": ""}}
    path = os.path.join(d, "gate.json")
    json.dump(pkg, open(path, "w"), indent=1)
    subprocess.run([BIN, "rehash", path], check=True)
    return path


def decision(s):
    """the first transfer's decision: every capture's attack is on transfer 1"""
    return s["files"][0]["decision"] if s["files"] else "none"


def run_recorded(ds, run, label):
    """the attacks of prepare/ion_attacks.py on a recorded transfer (a dataset of kind "recorded"), each capture
    checked three times as the module docstring says. The files the gate delivered are deleted after each capture,
    so a large transfer needs room for one copy at a time."""
    info, pp = ds["info"], ds["pass_plan"]
    cfg_path = gate_files(ds, run)
    md5 = published_md5(ds)
    pkgs = {mo: uplink(run, mode, full) for mo, (mode, full) in MODES.items()}
    rows = []
    for a, c in zip(ds["answers"], ds["captures"]):
        key, name = a["key"], pp["passes"][c["file"]]["files"][0]
        row = {"file": key + ".cfdp", "bad": a["bad"], "what": a["what"], "expect": a["expect"],
               "pdus": len(cfdpmutate.records(open(c["path"], "rb").read()))}
        for mo, (mode, full) in MODES.items():
            out = os.path.join(run, mo, key)
            os.makedirs(out, exist_ok=True)
            cmd = [BIN, "cfdp", "--package", pkgs[mo], "--config", cfg_path, "--pdus", c["path"], "--out-dir", out]
            if full and info["packets"]:
                cmd += ["--content-package", S1_PACKAGE]
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode not in (0, 3):
                raise SystemExit("%s %s: exit %d\n%s%s" % (mo, key, p.returncode, p.stdout, p.stderr))
            st = json.loads(open(os.path.join(out, "gate", "summary.json")).read())
            got = os.path.join(out, "inbox", name)
            st["is_cargo"] = os.path.exists(got) and hashlib.md5(open(got, "rb").read()).hexdigest() == md5[name]
            row[mo] = st
            for sub in ("inbox", "quarantine"):
                shutil.rmtree(os.path.join(out, sub), ignore_errors=True)
        rows.append(row)
        print("  %-26s %s" % (key, decision(row["enforce"])), flush=True)
    man = {"cargo": "%s (%d octets)" % (info["cargo"], info["octets"]), "segment": 0, "isp": bool(info["packets"]),
           "source": "Recorded transfer `%s`: %d PDUs from entity %d to entity %d, carrying %s (%d octets%s). Every PDU of an "
                     "attacked capture is one of these, changed or not (`prepare/ion_attacks.py`); only the NAK and the ACK are "
                     "built on a recorded header. Link policy: %s. Package `gate-cfdp-v2`." % (
                         info["capture"], info["records"], info["src"], info["dst"], info["name"], info["octets"],
                         ", the first %d packets of %s" % (info["packets"], info["cargo"]) if info["packets"] else "",
                         ", ".join("%s %s" % kv for kv in sorted(pp["policy"].items())) or "the default")}
    return report(run, label, man, rows)


def report(run, label, man, rows):
    def rules(s, spec):
        return sorted(r for r in s["rules"] if r.startswith("legal_") == spec)

    L = ["# CFDP transfers through the CFDP gate: `%s`" % label, "",
         man.get("source") or "Cargo: %s, sent as CFDP Class 1 PDUs of %d octets generated by `prepare/cfdp_pdus.py`. Package `gate-cfdp-v2`." % (
             man["cargo"], man["segment"]), "",
         "Each capture was checked three times: in measure mode; in enforce mode with the cargo's published size and MD5"
         + (" and the packet check on the reassembled file" if man["isp"] else "")
         + "; and in enforce mode with neither (\"alone\"), where only the CFDP tiers decide.", "",
         "\"Plain receiver\" is what a receiver that follows the standard and checks nothing more would hand on: the file "
         "the gate delivers in measure mode, compared with the cargo. It assumes the receiver's checksum-failure fault "
         "handler is Ignore (4.6.1.2.8 note); with the default handler a receiver would declare a fault instead.", "",
         "| Capture | What was done | Rules written for it | Patterns that fired (count) | Named | Plain receiver | Enforce | Enforce alone |",
         "|---|---|---|---|---|---|---|---|"]
    named = bad = wrong = alone = reported = 0
    for r in rows:
        m, e, x = r["measure"], r["enforce"], r["alone"]
        fired = ", ".join("%s (%d)" % (n, m["rules"][n]) for n in rules(m, False)) or "-"
        ok = all(n in m["rules"] for n in r["expect"])
        late = r["file"].startswith("late_")           # the file is complete and decided before the forged PDU arrives
        plain = ("the cargo" if m["is_cargo"] else "a changed file") if decision(m) == "deliver" else "nothing (incomplete)"
        if r["bad"]:
            bad += 1
            named += ok
            alone += decision(x) != "deliver"
            reported += decision(x) == "deliver" and bool(x["rules"])
            wrong += (decision(e) == "deliver") != late or m["quarantined"] > 0
        else:
            wrong += bool(m["rules"]) or bool(x["rules"]) or e["quarantined"] > 0 or x["quarantined"] > 0 or not m["is_cargo"]
        L.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
            r["file"][:-5], r["what"], ", ".join(r["expect"]) or "-", fired,
            ("yes" if ok else "**no**") if r["bad"] else "-", plain, decision(e), decision(x)))
    g = rows[0]["measure"]
    L += ["", "Attacks named by their rule: %d of %d. Kept back by the CFDP tiers alone (no catalogue, no packet check): %d "
          "of %d; delivered but reported: %d. Wrong decisions (legal transfer flagged, kept back or changed; attacked file "
          "delivered in enforce; anything kept back in measure): %d." % (named, bad, alone, bad, reported, wrong), "",
          "## Specifications (legal behaviour) that fired in measure mode", "",
          "| Capture | Specifications (count) | Flagged events T0 / T1 / T2 | Malformed | Checksum | Octets sent in two versions |",
          "|---|---|---|---|---|---|"]
    ck = {1: "agrees", 0: "**differs**", -1: "not checked"}
    for r in rows:
        m = r["measure"]
        f = m["files"][0] if m["files"] else {"checksum_ok": -1, "octets_sent_in_two_versions": 0}
        L.append("| %s | %s | %d / %d / %d | %d | %s | %d |" % (
            r["file"][:-5], ", ".join("%s (%d)" % (n, m["rules"][n]) for n in rules(m, True)) or "-",
            m["flagged"][0], m["flagged"][1], m["flagged"][2], m["malformed"], ck[f["checksum_ok"]],
            f["octets_sent_in_two_versions"]))
    modes = ("measure", "enforce", "alone")
    L += ["", "Good transfer: %d PDUs in %.3f s. Self-audit violations: %d. Self-audit errors: %d. Check errors: %d." % (
        g["pdus"], g["seconds"], sum(r[m]["audit_violation"] for r in rows for m in modes),
        sum(r[m]["audit_error"] for r in rows for m in modes), sum(r[m]["errors"] for r in rows for m in modes))]
    open(os.path.join(run, "report.md"), "w").write("\n".join(L) + "\n")
    json.dump(rows, open(os.path.join(run, "report.json"), "w"), indent=1)
    print("\n".join(L))
    return 0 if named == bad and wrong == 0 else 1


def late(attack):
    """late_segment and late_eof_replayed: forged PDUs sent after the file was complete and delivered. The gate reports
    them, and cannot keep back what it has already delivered: such a piece is delivered, with a rule fired"""
    return bool(attack) and attack.startswith("late_")


def product_ok(rows, whole, attacked, tiers_):
    """the run's verdict. Without attacks: everything delivered, unchanged, with no rule fired, and every measurement
    file's joined pieces with the manifest's MD5. With attacks: exactly the attacked pieces kept back (with --attacks
    tiers, each first caught where it is meant to be), and everything else delivered, unchanged, with no rule fired."""
    if any(r["audit"] or r["errors"] for r in rows):
        return False
    if not attacked:
        return all(r["decision"] == "deliver" and r["md5_equal"] and not r["cfdp"] and not r["packet_rules"] for r in rows) \
            and all(w["equal"] or w["limited"] for w in whole)
    if {r["name"] for r in rows if r["decision"] != "deliver"} != {n for n, (a, _) in attacked.items() if not late(a)}:
        return False
    if not all(r["md5_equal"] and (r["cfdp"] or r["packet_rules"]) for r in rows if late(attacked.get(r["name"], (None,))[0])):
        return False                                    # a late attack: delivered unchanged, and reported
    if tiers_ and any(r["place"] != attacked[r["name"]][1] for r in rows if r["name"] in attacked and attacked[r["name"]][1]):
        return False                                    # each attack of --attacks tiers caught where it is meant to be
    return all(r["md5_equal"] and not r["cfdp"] and not r["packet_rules"] for r in rows if r["name"] not in attacked)


def pieces_json(rows, paths, product):
    """the input of tools/s1image.py passed: per measurement file (one per channel), its pieces in order with what the
    gate decided: delivered or not, the delivered file (paths: {piece: RUN/delivered/PIECE, or RUN/kept/PIECE when the
    delivered bytes were not the original's}), and for a piece not delivered the tier and rule that refused it"""
    out = {}
    for r in rows:
        if not r["channel"]:
            continue
        ok = r["decision"] == "deliver"
        out.setdefault(r["channel"], {"pieces": []})["pieces"].append(
            {"name": r["name"], "length": r["octets"], "path": paths.get(r["name"]) if ok else None, "delivered": ok,
             "label": "%s: %s" % (r["place"], ", ".join(r["first_rules"])) if not ok and r["place"] else None})
    return {"product": product, "channels": out}


def picture_table(rows, passed):
    """the packets not accepted: one line per piece not delivered, with the bursts of the picture it touches"""
    L = ["| Channel | Piece | Packet counts | Time (UTC) | Sub-swaths and bursts | Caught first |", "|---|---|---|---|---|---|"]
    for r in rows:
        if not r["channel"] or r["decision"] == "deliver":
            continue
        bl = passed["channels"].get(r["channel"], {}).get("bursts", [])
        s = r["span"] or {}
        L.append("| %s | %s | %s to %s | %s to %s | %s | %s |" % (
            r["channel"].upper(), r["name"], s.get("first"), s.get("last"), s.get("first_utc"), s.get("last_utc"),
            ", ".join("IW%d burst %d" % (b["swath"] - 9, b["no"]) for b in bl if r["name"] in b["pieces"]) or "-",
            "%s: %s" % (r["place"], ", ".join(r["first_rules"])) if r["place"] else "-"))
    return L


def detail_box(text):
    """--detail X0,Y0,X1,Y1 in picture pixels, checked when the options are read, before anything is sent"""
    try:
        x0, y0, x1, y1 = (int(v) for v in text.split(","))
    except ValueError:
        raise argparse.ArgumentTypeError("X0,Y0,X1,Y1 in picture pixels, not %s" % text)
    if min(x0, y0) < 0 or x1 <= x0 or y1 <= y0:
        raise argparse.ArgumentTypeError("X0,Y0,X1,Y1 in picture pixels, with X0 < X1 and Y0 < Y1, not %s" % text)
    return "%d,%d,%d,%d" % (x0, y0, x1, y1)


def picture_note(big):
    """the paragraph above the picture of what passed; big: the picture shown, the colour one or the VV one"""
    colours = ("In the colour picture, red is VV, green is VH and blue their ratio, as in the picture of the original pieces. "
               "A refused burst is blank in its own channel only: a refused VH burst shows the VV channel alone, in red, and a "
               "refused VV burst the VH channel alone, in green. " if big == "passed-colour-1500.jpg" else "")
    return ("Made by `tools/s1image.py passed` from exactly the bytes the gate delivered (the delivered files; the product "
            "folder is not read). A burst is focused only when every packet of it was delivered. The refused bursts "
            "are blank, outlined in yellow (VV) or cyan (VH) and labelled with the tier and the rule that refused them. "
            + colours +
            "Every focused burst is compared with the same burst focused from the original pieces, as the dataset's "
            "reference keeps it: its own pixels (its "
            "power and weight, before the sub-swaths are joined), bit for bit. The picture is joined, cut and stretched "
            "with the numbers of the picture of the original pieces, so what passed looks the same in both.")


def product_report(run, label, info, rows, whole, wall, plan=None, tiers_=False, pic=None, report_dir=None):
    """the report of a product run; info: the dataset's (its product name, piece size, segment and Copernicus line)"""
    def fired(rs):
        c = {}
        for r in rs:
            for k, v in r["cfdp"].items():
                c[k] = c.get(k, 0) + v
        return ", ".join("%s (%d)" % kv for kv in sorted(c.items())) or "-"

    plan = plan or {}
    delivered = sum(r["decision"] == "deliver" for r in rows)
    L = ["# A whole product through the CFDP gate: `%s`" % label, "",
         "Product folder `%s`. Every file was sent as a CFDP Class 1 transfer (PDUs of %d octets generated by "
         "`prepare/cfdp_pdus.py`)%s and checked by `annexa-node cfdp` in enforce mode, package `gate-cfdp-v2`, with a "
         "catalogue. A measurement file is cut at packet boundaries into pieces of at most %d octets; each piece is one "
         "transfer and also gets the Sentinel-1 packet check on the reassembled file, with the packet gate's settings for "
         "its file. Each delivered file was compared with what was sent, then deleted." % (
             info["name"], info["segment"], "; %d pieces were attacked (below)" % len(plan) if plan else "", info["piece"]),
         "",
         "| File | Transfers | Octets | Packets | PDUs | Size and MD5 from | Delivered | Delivered equals sent | Rules that fired |",
         "|---|---|---|---|---|---|---|---|---|"]
    for src in sorted({r["source"] for r in rows}):
        rs = [r for r in rows if r["source"] == src]
        L.append("| %s | %d | %d | %s | %d | %s | %d of %d | %s | %s |" % (
            src, len(rs), sum(r["octets"] for r in rs), sum(r["packets"] for r in rs) or "-", sum(r["pdus"] for r in rs),
            "the sender, per piece" if rs[0]["packets"] else ("manifest.safe" if rs[0]["checked_against"] == "manifest" else "the sender"),
            sum(r["decision"] == "deliver" for r in rs), len(rs),
            "yes" if all(r["same"] for r in rs if r["decision"] == "deliver") else "**no**", fired(rs)))
    L += ["", "%d transfers: %d delivered, %d kept back. %d octets in %d PDUs; gate time %.1f s, with writing and reading "
          "the files %.0f s. Self-audit violations or errors: %d. Check errors: %d." % (
              len(rows), delivered, len(rows) - delivered, sum(r["octets"] for r in rows), sum(r["pdus"] for r in rows),
              sum(r["seconds"] for r in rows), wall, sum(r["audit"] for r in rows), sum(r["errors"] for r in rows)), ""]
    if plan:
        kept = {r["name"] for r in rows if r["decision"] != "deliver"}
        L += ["## Attacked pieces", "",
              "The place is the first tier with a rule that fired, not counting the checks against the published MD5 and "
              "size (`mission-control/tiers.py`).", "",
              "| Piece | Attack | Meant for | Caught first | Decision |", "|---|---|---|---|---|"]
        for r in rows:
            if r["attack"]:
                L.append("| %s | %s | %s | %s | %s |" % (
                    r["name"], r["attack"], r["meant"] or "-",
                    "%s: %s" % (r["place"], ", ".join(r["first_rules"])) if r["place"] not in (None, tiers.NOT_CAUGHT)
                    else "not caught", r["decision"]))
        back = {n for n, (a, _) in plan.items() if not late(a)}
        lates = sorted(n for n, (a, _) in plan.items() if late(a))
        L += ["", ("Kept back: %d of %d transfers, exactly the attacked pieces%s." % (
                       len(kept), len(rows), " but the late ones" if lates else "") if kept == back else
                   "Kept back: %d of %d transfers; not the attacked pieces: %s." % (
                       len(kept), len(rows), ", ".join(sorted(kept ^ back)))),
              "Delivered with the MD5 of the original piece: %d of %d." % (
                  sum(r["md5_equal"] for r in rows if r["decision"] == "deliver"), delivered), ""]
        if lates:
            L += ["Attacked and delivered, as they must be: %s. Their forged PDUs came after the file was complete and "
                  "delivered; the gate reported them, and enforce mode cannot keep back what it has already delivered." %
                  ", ".join(lates), ""]
    if whole:
        L += ["## The delivered pieces joined, against the manifest", "",
              "The manifest gives one MD5 for a whole measurement file, so the gate cannot check a piece against it. "
              "This comparison is made after the gate, by this script, as the pieces pass.", ""]
    for w in whole:
        if w["kept_back"]:
            L.append("- %s: not compared: %d of %d pieces were kept back" % (w["file"], w["kept_back"], w["pieces"]))
            continue
        how = ("not compared: only the first pieces were sent" if w["limited"] else
               "no entry in the manifest" if w["manifest_md5"] is None else
               "MD5 equals the manifest's" if w["equal"] else "**MD5 differs from the manifest's**")
        L.append("- %s: %d pieces, %d of %s octets, %s" % (w["file"], w["pieces"], w["octets"], w["manifest_octets"], how))
    images = []
    if pic and pic["passed"] is None:
        L += ["", "## The picture of what passed", "",
              "Not made: `tools/s1image.py passed` failed (exit %d). Its messages are in the run's output." % pic["exit"]]
    elif pic:
        p = pic["passed"]
        big = next((f for f in ("passed-colour-1500.jpg", "passed-vv-1500.jpg") if os.path.exists(os.path.join(pic["dir"], f))), None)
        images = [f for f in (big, "passed-detail.jpg") if f and os.path.exists(os.path.join(pic["dir"], f))]
        L += ["", "## The picture of what passed", "", picture_note(big), ""]
        if big:
            L += ["![The picture of what passed, the refused bursts blank and marked](@@%s)" % big, ""]
        if "passed-detail.jpg" in images:
            L += ["A detail at full size:", "", "![A detail of the picture of what passed](@@passed-detail.jpg)", ""]
        if info.get("copernicus"):
            L += [info["copernicus"], ""]
        L += ["%s: %d bursts focused, %d refused." % (ch.upper(), c["focused"], c["refused"]) for ch, c in p["channels"].items()]
        L += ["Bursts identical to the picture of the original pieces: %d of %d." % tuple(p["identical"]), "",
              "## Packets not accepted", "",
              "Every packet of a piece the gate did not deliver: its packet counts and times, the bursts of the picture it "
              "touches, and the tier and rule that caught it first.", ""] + picture_table(rows, p)
    text = "\n".join(L) + "\n"
    open(os.path.join(run, "report.md"), "w").write(text.replace("@@", "picture/"))
    json.dump({"rows": rows, "whole": whole, "attacked": plan, "picture": pic and pic["passed"]},
              open(os.path.join(run, "report.json"), "w"), indent=1)
    if report_dir:                                      # the same report, with its pictures next to it
        os.makedirs(report_dir, exist_ok=True)
        open(os.path.join(report_dir, "passed.md"), "w").write(text.replace("@@", ""))
        for f in images:
            shutil.copy(os.path.join(pic["dir"], f), os.path.join(report_dir, f))
    print(text.replace("@@", "picture/"), end="")
    ok = product_ok(rows, whole, plan, tiers_) and (pic is None or (pic["exit"] == 0 and pic["passed"] is not None))
    return 0 if ok else 1


# ---------------- attacks: packet and CFDP attacks in one run, reported by tier ----------------

def settings_file(run, settings, name="gate-s1.json"):
    """RUN/NAME: the packet gate's settings (prepare/sets.packet_settings), for --content-config"""
    path = os.path.join(run, name)
    json.dump(settings, open(path, "w"), indent=1)
    return path


def check_capture(run, key, cap, pkgs, cfg_path, content, md5, name):
    """one capture (the file cap) through annexa-node cfdp in the three modes: {mode: result}. content is
    {"package", "config", "annot" or None}, or None for no packet check; "alone" leaves the annotation out. md5: the
    published MD5 of the file the capture carries, named name. The files the gate delivered or kept back are deleted
    once read."""
    out = {}
    for mode in MODES:
        d = os.path.join(run, mode, key)
        os.makedirs(d, exist_ok=True)
        cmd = [BIN, "cfdp", "--package", pkgs[mode], "--config", cfg_path, "--pdus", cap, "--out-dir", d]
        if content:                                     # None: a file without packet settings gets no packet check
            cmd += ["--content-package", content["package"], "--content-config", content["config"]]
            if mode != "alone" and content["annot"]:
                cmd += ["--content-annot", content["annot"]]
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode not in (0, 3):
            raise SystemExit("%s %s: exit %d\n%s%s" % (mode, key, p.returncode, p.stdout, p.stderr))
        r = tiers.read_run(d)
        s = r["summary"]
        got = os.path.join(d, "inbox", name)
        out[mode] = {"decision": s["files"][0]["decision"] if s["files"] else "none",
                     "decisions": [f["decision"] for f in s["files"]], "cfdp": s["rules"], "packets": r["packets"],
                     "named": r["named"], "quarantined": s["quarantined"], "errors": s["errors"],
                     "audit": s["audit_violation"] + s["audit_error"], "audit_violation": s["audit_violation"],
                     "audit_error": s["audit_error"],
                     "is_cargo": os.path.exists(got) and hashlib.md5(open(got, "rb").read()).hexdigest() == md5}
        for sub in ("inbox", "quarantine"):
            shutil.rmtree(os.path.join(d, sub), ignore_errors=True)
    return out


def row_of(key, where, what, expect, bad, span, modes):
    """one row of report.json; an attack also gets the tier that caught it first (mission-control/tiers.py)"""
    row = {"key": key, "where": where, "what": what, "expect": list(expect), "bad": bad, "span": span}
    row.update(modes)
    row["place"], row["first_rules"] = tiers.caught(modes["alone"], modes["enforce"], CT, PT) if bad else (None, [])
    print("  %-28s %s" % (key, modes["enforce"]["decision"]), flush=True)
    return row


# ---------------- datasets: what the bench reads, and the gate's files made from them ----------------

def load(ds_dir):
    """the dataset and, for an attack set, the ION set it names: one plain line, before the run folder is touched or
    annexa runs, for a folder that is not a whole dataset: a file missing or not valid JSON, a key of the pass plan
    missing, a capture the answers or the pass plan do not cover, a file of a pass that the pass plan's files or
    published.json do not list, an annotation file missing"""
    try:
        ds = dataset.read(ds_dir)
        ion = dataset.read(os.path.join(ds_dir, ds["info"]["ion"])) if ds["info"].get("ion") else None
    except ValueError as e:
        raise SystemExit(str(e))
    for d in [ds] + ([ion] if ion else []):
        check_dataset(d)
    return ds, ion


def check_dataset(d):
    """one dataset of load(): SystemExit with one plain line for the first gap"""
    dir_, pp = d["dir"], d["pass_plan"]
    if not isinstance(pp, dict) or not isinstance(d["published"], dict) or not isinstance(d["answers"], list):
        raise SystemExit("%s: pass-plan.json and published.json must hold an object, answers.json a list" % dir_)
    missing = [k for k in PASS_PLAN_KEYS if k not in pp]
    if missing:
        raise SystemExit("%s: pass-plan.json has no %s" % (dir_, ", ".join(missing)))
    if [a.get("key") if isinstance(a, dict) else None for a in d["answers"]] != [c["key"] for c in d["captures"]]:
        raise SystemExit("%s: answers.json does not answer the captures of dataset.json, in order" % dir_)
    published = {p.get("name") for p in d["published"].get("products") or [] if isinstance(p, dict)}
    annots = [pp["annot"]] if pp.get("annot") else []
    for c in d["captures"]:
        p = pp["passes"].get(c["file"])
        if not isinstance(p, dict) or not p.get("files"):
            raise SystemExit("%s: pass-plan.json does not say how to run %s" % (dir_, c["file"]))
        for f in p["files"]:
            if not isinstance(pp["files"].get(f), dict) or "packet_settings" not in pp["files"][f]:
                raise SystemExit("%s: pass-plan.json runs %s with %s, which its files do not list" % (dir_, c["file"], f))
            if f not in published:
                raise SystemExit("%s: published.json has no entry for %s" % (dir_, f))
        if p.get("annot"):
            annots.append(p["annot"])
    for a in sorted(set(annots)):
        if not os.path.isfile(os.path.join(dir_, a)):
            raise SystemExit("%s: missing %s" % (dir_, a))


def check_run_dir(run, ds_dir):
    """True when the dataset is RUN/dataset (the wrappers prepare there; it is kept). The bench clears only a folder
    that is new, empty, holds only the wrapper's RUN/dataset, or holds RUN/.bench-run (written when the bench made or
    cleared it, so a run that crashed is still its own). Stops with one plain line, before anything is written or
    deleted, for any other: the dataset or a folder inside it, a folder that holds the dataset anywhere but
    RUN/dataset, a file, or a folder of something else (an earlier run without the marker included)"""
    r, k = os.path.realpath(run), os.path.realpath(ds_dir)
    own = k == os.path.join(r, "dataset")
    if r == k or r.startswith(k + os.sep):
        raise SystemExit("the run folder %s is the dataset or inside it: give another --run-dir" % run)
    if k.startswith(r + os.sep) and not own:
        raise SystemExit("the dataset %s is inside the run folder %s, which the run clears: give another --run-dir" % (ds_dir, run))
    if os.path.exists(run) and not os.path.isdir(run):
        raise SystemExit("the run folder %s is a file" % run)
    held = [e for e in os.listdir(run) if not (own and e == "dataset")] if os.path.isdir(run) else []
    if held and MARKER not in held:
        raise SystemExit("%s is not a run folder of this bench (no %s) and not empty: the run clears its folder, "
                         "so give a new or empty --run-dir" % (run, MARKER))
    return own


def clear_run(run, ds_dir):
    """RUN made anew (check_run_dir first), keeping RUN/dataset when it is the dataset. The marker is written first
    and kept, so a folder the bench began to clear stays its own"""
    own = check_run_dir(run, ds_dir)
    os.makedirs(run, exist_ok=True)
    with open(os.path.join(run, MARKER), "w") as f:
        f.write("a run folder of mission-control/bench.py: bench.py run clears everything here but dataset/\n")
    for e in os.listdir(run):
        p = os.path.join(run, e)
        if e == MARKER or (own and e == "dataset"):
            continue
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.remove(p)


def gate_files(ds, run):
    """RUN/sender/catalogue.json (published.json) and RUN/gate-cfdp.json (annexa/config/gate-cfdp.json with the
    pass plan's entities, limits and link policy); returns the latter's path"""
    pp = ds["pass_plan"]
    os.makedirs(os.path.join(run, "sender"), exist_ok=True)
    json.dump(ds["published"], open(os.path.join(run, "sender", "catalogue.json"), "w"), indent=1)
    cfg = json.load(open(os.path.join(ROOT, "annexa", "config", "gate-cfdp.json")))
    cfg["limits"].update(max_file=pp["max_file"], max_transfers=pp["max_transfers"])
    cfg["policy"].update(expect_src=pp["src"], expect_dst=pp["dst"], **pp["policy"])
    path = os.path.join(run, "gate-cfdp.json")
    json.dump(cfg, open(path, "w"), indent=1)
    return path


def packet_configs(ds, run):
    """{file of the pass plan: RUN/gate-s1*.json}, one settings file for each distinct packet_settings; a file without
    packet settings gets no packet check"""
    out, made = {}, {}
    for f, v in sorted(ds["pass_plan"]["files"].items()):
        if v["packet_settings"] is None:                # a file of a product that holds no packets
            continue
        text = json.dumps(v["packet_settings"], sort_keys=True)
        if text not in made:
            made[text] = settings_file(run, v["packet_settings"], "gate-s1.json" if not made else "gate-s1-%d.json" % (len(made) + 1))
        out[f] = made[text]
    return out


def published_md5(ds):
    return {p["name"]: p["md5"] for p in ds["published"]["products"]}


def check_set(ds, run):
    """every capture of an attack set or an ION set in the three modes: the rows of report.json. How each capture is
    run (its files, its packet settings, its annotation) comes from the pass plan alone; the answers only label and
    judge the result"""
    cfg_path = gate_files(ds, run)
    configs = packet_configs(ds, run)
    md5 = published_md5(ds)
    pkgs = {m: uplink(run, mode, full) for m, (mode, full) in MODES.items()}
    rows = []
    for a, c in zip(ds["answers"], ds["captures"]):
        p = ds["pass_plan"]["passes"][c["file"]]
        name = p["files"][0]
        content = {"package": S1_PACKAGE, "config": configs[name],
                   "annot": os.path.join(ds["dir"], p["annot"]) if p["annot"] else None} if name in configs else None
        modes = check_capture(run, a["key"], c["path"], pkgs, cfg_path, content, md5[name], name)
        rows.append(row_of(a["key"], "packets" if a["section"] == "packets" else "CFDP", a["what"], a["expect"], a["bad"],
                           a["span"], modes))
    return rows


def run_attacks(ds, ion, run, label, expected=None, also=None):
    """an attack set (kind "attacks"), and the ION set it names in a section of its own. expected: {attack: place}
    to check the run against; also: a second path for the report"""
    info = ds["info"]
    rows = check_set(ds, run)
    rep = {"label": label, "source": info["source"], "real": info["real"], "name": info["name"], "packets": info["packets"],
           "octets": info["octets"], "segment": info["segment"], "rows": rows, "ion": None}
    json.dump(rep, open(os.path.join(run, "report.json"), "w"), indent=1)   # kept if the ION section fails
    if ion:
        ii = ion["info"]
        irows = check_set(ion, os.path.join(run, "ion"))
        rep["ion"] = {"source": "recorded transfer `%s`: %d PDUs from entity %d to entity %d, carrying %s (%d octets%s)" % (
                          ii["capture"], ii["records"], ii["src"], ii["dst"], ii["name"], ii["octets"],
                          ", the first %d packets of %s" % (ii["packets"], ii["cargo"]) if ii["packets"] else ""),
                      "name": ii["name"], "rows": irows, "policy": ion["pass_plan"]["policy"]}
        json.dump(rep, open(os.path.join(run, "report.json"), "w"), indent=1)
    return attacks_report(run, rep, expected, also)


def run_product(ds, run, label, picture=False, report_dir=None, detail=None):
    """a product dataset (kind "product"): each capture once, in enforce mode with the catalogue (published.json) and,
    for a file the pass plan gives packet settings, the packet check. How a capture is run comes from the pass plan
    alone; the answers give the original's MD5 to compare the delivered file with, and the attacks to judge by"""
    info, pp = ds["info"], ds["pass_plan"]
    cfg_path = gate_files(ds, run)
    pkg = uplink(run, "enforce", True)
    configs = packet_configs(ds, run)
    rows, running, paths, made, t0 = [], {}, {}, [], time.time()
    for a, c in zip(ds["answers"], ds["captures"]):
        name = pp["passes"][c["file"]]["files"][0]
        out = os.path.join(run, "checked", name)       # this transfer's records stay
        cmd = [BIN, "cfdp", "--package", pkg, "--config", cfg_path, "--pdus", c["path"], "--out-dir", out]
        if name in configs:
            cmd += ["--content-package", S1_PACKAGE, "--content-config", configs[name]]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode not in (0, 3):
            raise SystemExit("%s: exit %d\n%s%s" % (name, r.returncode, r.stdout, r.stderr))
        res = tiers.read_run(out)
        s = res["summary"]
        got = os.path.join(out, "inbox", name)
        md5 = kept = None
        if os.path.exists(got):                         # what the gate delivered: compared with what was sent
            b = open(got, "rb").read()
            md5 = hashlib.md5(b).hexdigest()
            if a["packets"]:
                acc = running.setdefault(a["source"], [hashlib.md5(), 0])
                acc[0].update(b)
                acc[1] += len(b)
            del b
            if md5 != a["md5"]:                         # kept for the picture and for a look
                kept = paths[name] = os.path.join(run, "kept", name)
            elif picture and a["channel"]:              # kept until the picture is made, then deleted
                paths[name] = os.path.join(run, "delivered", name)
                made.append(paths[name])
            if name in paths:
                os.makedirs(os.path.dirname(paths[name]), exist_ok=True)
                shutil.move(got, paths[name])
        for sub in ("inbox", "quarantine"):
            shutil.rmtree(os.path.join(out, sub), ignore_errors=True)
        dec = decision(s)
        attack = a["attack"]
        place, first = (tiers.without_published({"cfdp": s["rules"], "packets": res["packets"]}, CT, PT)
                        if dec != "deliver" or attack else (None, []))
        rows.append({"name": name, "source": a["source"], "channel": a["channel"], "offset": a["offset"], "octets": a["octets"],
                     "packets": a["packets"], "pdus": s["pdus"], "checked_against": a["checked_against"], "attack": attack,
                     "meant": a["meant"], "decision": dec, "cfdp": s["rules"], "packet_rules": res["packets"], "place": place,
                     "first_rules": first, "seconds": s["seconds"], "md5": md5, "md5_equal": md5 == a["md5"],
                     "same": md5 == a["md5"], "kept": kept, "span": a["span"], "audit": s["audit_violation"] + s["audit_error"],
                     "errors": s["errors"]})
        print("  %-60s %s%s" % (name, dec, " (%s)" % attack if attack else ""), flush=True)
    whole = []
    for m in info["measurement_files"]:
        rs = [r for r in rows if r["source"] == m["source"]]
        h, total = running.get(m["source"], (hashlib.md5(), 0))
        back = sum(r["decision"] != "deliver" for r in rs)
        whole.append({"file": m["file"], "pieces": len(rs), "octets": total, "manifest_octets": m["size"], "md5": h.hexdigest(),
                      "manifest_md5": m["md5"], "limited": bool(info["limit"]), "kept_back": back,
                      "equal": m["md5"] is not None and not back and total == m["size"] and h.hexdigest() == m["md5"]})
    pic = None
    if picture:                                         # the picture of what passed: tools/s1image.py passed
        pj = os.path.join(run, "pieces.json")
        json.dump(pieces_json(rows, paths, info["name"]), open(pj, "w"), indent=1)
        cmd = [sys.executable, os.path.join(ROOT, "tools", "s1image.py"), "passed", "--pieces", pj, "--reference",
               os.path.join(ds["dir"], "inputs", "reference"), "--out", os.path.join(run, "picture")] + (["--detail", detail] if detail else [])
        r = subprocess.run(cmd)
        for f in made:                                  # the delivered pieces equal to the original: only this run's
            os.remove(f)
        if made and not os.listdir(os.path.join(run, "delivered")):
            os.rmdir(os.path.join(run, "delivered"))
        done = os.path.join(run, "picture", "passed.json")      # when the picture fails, the report is still written
        pic = {"passed": json.load(open(done)) if os.path.exists(done) else None, "exit": r.returncode,
               "dir": os.path.join(run, "picture")}
    plan = {r["name"]: (r["attack"], r["meant"]) for r in rows if r["attack"]}
    tiers_ = any(meant for _, meant in plan.values())   # --attacks tiers: each attack has the place it is meant for
    return product_report(run, label, info, rows, whole, time.time() - t0, plan, tiers_, pic, report_dir)


def reference_ready(ds):
    """run --picture: the dataset must carry the reference picture (prepare/prepare.py product --picture)"""
    d = os.path.join(ds["dir"], "inputs", "reference")
    missing = [f for f in ("bursts.json", "picture.json") if not os.path.isfile(os.path.join(d, f))]
    if missing:
        raise SystemExit("%s: no reference picture (%s missing): prepare the dataset with --picture" % (
            ds["dir"], ", ".join(os.path.join("inputs", "reference", f) for f in missing)))


def run_dataset(ds_dir, run, label=None, also=None, expected=None, picture=False, report_dir=None, detail=None):
    """bench.py run: a dataset checked with annexa-node, and its report. The dataset is read whole first: a missing
    file stops the run with one plain line before annexa runs"""
    ds, ion = load(ds_dir)
    kind = ds["info"].get("kind")
    if kind not in ("attacks", "recorded", "product"):
        raise SystemExit("%s: a dataset of kind %s; this bench runs the kinds attacks, recorded and product" % (ds_dir, kind))
    if expected is not None and kind != "attacks":
        raise SystemExit("--expect-tiers is for an attack set, not a dataset of kind %s" % kind)
    if (picture or report_dir or detail) and kind != "product":
        raise SystemExit("--picture, --report-dir and --detail are for a product dataset, not one of kind %s" % kind)
    if picture:
        picture_modules()
        reference_ready(ds)
        picture_room(ds, run)
    clear_run(run, ds_dir)
    subprocess.run(["make", "-s", "-C", os.path.join(ROOT, "annexa")], check=True)
    label = label or kind
    if kind == "attacks":
        return run_attacks(ds, ion, run, label, expected, also)
    rc = run_recorded(ds, run, label) if kind == "recorded" else run_product(ds, run, label, picture, report_dir, detail)
    if also:
        shutil.copy(os.path.join(run, "report.md"), also)
    return rc


def attacks(label, run, isp, annot, first, packets, small, seed, seg, ion, expected=None, also=None):
    """bench.py attacks: the attack set (and the ION set, ion: None or (capture, cargo, packets, policy)) prepared
    into RUN/dataset by prepare/prepare.py, then run"""
    ds = os.path.join(run, "dataset")
    check_run_dir(run, ds)                              # before the dataset is written into it
    try:
        prep.attacks(ds, packets, small, seed, seg, isp, annot, first, ion)
    except ValueError as e:
        raise SystemExit(str(e))
    return run_dataset(ds, run, label, also, expected)


def recorded(label, cap_path, cargo_path, packets, run, policy):
    """bench.py recorded: the ION set prepared into RUN/dataset by prepare/prepare.py, then run"""
    ds = os.path.join(run, "dataset")
    check_run_dir(run, ds)
    try:
        prep.recorded(ds, cap_path, cargo_path, packets, policy)
    except ValueError as e:
        raise SystemExit(str(e))
    return run_dataset(ds, run, label)


def product(label, safe, piece, seg, run, limit=0, by_hand=(), tiers_=False, picture=False, report_dir=None, detail=None):
    """bench.py product: the product set prepared into RUN/dataset by prepare/prepare.py, then run. A wrong piece or
    attack stops it with a plain message before the run folder is touched"""
    ds = os.path.join(run, "dataset")
    try:
        plan = prep.product_plan(safe, piece, limit, tiers_, by_hand)
    except ValueError as e:
        raise SystemExit(str(e))
    if picture:
        picture_modules()
    check_run_dir(run, ds)
    try:
        prep.product(ds, safe, piece, seg, plan, limit, picture)
    except ValueError as e:
        raise SystemExit(str(e))
    return run_dataset(ds, run, label, picture=picture, report_dir=report_dir, detail=detail)


PLACE_TEXT = {"CFDP T0": "CFDP T0, each PDU", "CFDP T1": "CFDP T1, the transfer", "CFDP T2": "CFDP T2, the file",
              "packets T0": "packets T0, each packet", "packets T1": "packets T1, the window",
              "packets T2": "packets T2, the blocks and the file", tiers.PUBLISHED: "only the published checksum",
              tiers.NOT_CAUGHT: "not caught"}


def is_named(row):
    """every rule written for the attack fired in measure mode, in either gate"""
    m = row["measure"]
    return all(r in m["cfdp"] or r in m["packets"] for r in row["expect"])


def is_wrong(row):
    """an attack delivered in enforce mode (a late_... one: kept back, since its file was complete and
    delivered before the forged PDU came), or anything kept back in measure mode"""
    late = row["key"].startswith("late_")
    return (row["enforce"]["decision"] == "deliver") != late or row["measure"]["quarantined"] > 0


def is_false_alarm(row):
    """a legal transfer with any rule in any mode, a file not delivered, or a delivered file that is not the cargo"""
    ms = [row[m] for m in MODES]
    return any(m["cfdp"] or m["packets"] for m in ms) or any(not m["decisions"] for m in ms) or \
        any(d != "deliver" for m in ms for d in m["decisions"]) or not all(m["is_cargo"] for m in ms)


def caught_text(row):
    place, rules = row["place"], ", ".join(row["first_rules"])
    if place == tiers.NOT_CAUGHT:
        return "not caught: no rule of either gate fired in any of the three modes"
    if place == tiers.PUBLISHED:
        return "only the published checksum: " + rules
    if place.startswith("packets"):
        return "CFDP T2 → packets %s: %s" % (place.split()[1], rules)
    return "%s: %s" % (place, rules)


def specs_text(m):
    s = [("CFDP T%d" % CT[r][0], r, n) for r, n in m["cfdp"].items() if CT[r][1] == "S"]
    s += [("packets T%d" % PT[r][0], r, n) for r, n in m["packets"].items() if PT[r][1] == "S"]
    return ", ".join("%s (%s, %d)" % (r, p, n) for p, r, n in sorted(s, key=lambda x: (tiers.PLACES.index(x[0]), x[1]))) or "-"


def not_accepted(row):
    """the packets of a transfer the enforce mode did not deliver: all of them"""
    s = row["span"]
    if row["enforce"]["decision"] == "deliver":
        return "none (delivered)"
    return "%d (counts %s to %s)" % (s["count"], s["first"], s["last"]) if s["count"] else "0"


def measure_text(m):
    """the measure decision; for a delivered file, what a receiver that checks nothing would hand on"""
    if m["decision"] != "deliver":
        return m["decision"]
    return "deliver: the cargo" if m["is_cargo"] else "deliver: a changed file"


def attack_table(rows):
    L = ["| Attack | Added to | What was done | Rule written for it | Caught first | Rules that fired (where, hits) "
         "| Measure | Enforce | Alone | Packets not accepted |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        fired = ", ".join("%s (%s, %d)" % (rule, place, n) for place, rule, n in tiers.fired(r["measure"], CT, PT)) or "-"
        L.append("| %s | %s | %s | %s%s | %s | %s | %s | %s | %s | %s |" % (
            r["key"], r["where"], r["what"], ", ".join(r["expect"]) or "-", "" if is_named(r) else " (**not named**)",
            caught_text(r), fired, measure_text(r["measure"]), r["enforce"]["decision"], r["alone"]["decision"],
            not_accepted(r)))
    return L


def legal_table(rows):
    L = ["| Capture | What was done | Rules that fired | Measure | Enforce | Alone | Delivered file is the cargo |",
         "|---|---|---|---|---|---|---|"]
    for r in rows:
        rules = sorted(set().union(*(set(r[m]["cfdp"]) | set(r[m]["packets"]) for m in MODES)))
        L.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            r["key"], r["what"], ", ".join(rules) or "none", " / ".join(r["measure"]["decisions"]) or "none",
            " / ".join(r["enforce"]["decisions"]) or "none", " / ".join(r["alone"]["decisions"]) or "none",
            "yes" if all(r[m]["is_cargo"] for m in MODES) else "**no**"))
    return L


def named_packets(m):
    """ "rule: N packets, sequence counts ..." for every packet rule that named packets in the records;
    a T2 rule names ancillary blocks, each recorded at one packet's sequence count"""
    out = []
    for rule in sorted(m["named"], key=lambda x: (PT[x][0], x)):
        seqs = m["named"][rule]
        n = m["packets"].get(rule, len(seqs))
        unit, at = ("block", "recorded at sequence count") if PT[rule][0] == 2 else ("packet", "sequence count")
        t = "%s: %d %s%s, %s%s %s%s" % (rule, n, unit, "" if n == 1 else "s", at, "" if len(seqs) == 1 else "s",
                                         ", ".join(str(x) for x in seqs[:10]), ", …" if len(seqs) > 10 else "")
        if len(seqs) < n:
            t += " (the records keep the first %d)" % len(seqs)
        out.append(t)
    return out


def attacks_report(run, rep, expected=None, also=None):
    rows, ion = rep["rows"], rep["ion"]
    bad = [r for r in rows if r["bad"]]
    legal = [r for r in rows if not r["bad"]]
    every = rows + (ion["rows"] if ion else [])
    named, wrong, false = sum(map(is_named, bad)), sum(map(is_wrong, bad)), sum(map(is_false_alarm, legal))
    what = ("%s (real Sentinel-1 data; the attacks are injected into it)" % rep["source"] if rep["real"]
            else "%s, not downlinked data" % rep["source"])
    L = ["# Attacks through annexa-node: `%s`" % rep["label"], "",
         "Cargo: %s; %d octets in a file named `%s`." % (what, rep["octets"], rep["name"]), "",
         "15 attacks change the packets before they are converted (`prepare/s1packets.py`), and 32 change the "
         "transfer of the good cargo (`prepare/cfdp_pdus.py`). Every capture is one CFDP Class 1 transfer with PDUs "
         "of %d octets, checked by `annexa-node cfdp` (package `gate-cfdp-v2`) with the packet check inside T2 (package "
         "`gate-s1-v1`), one capture at a time, in three modes:" % rep["segment"], "",
         "- **measure:** every tier in measure mode, with the published size and MD5 (the catalogue), the packet gate's "
         "settings for this data take, mode and channel, and the cargo's annotation. Measure mode delivers every "
         "complete file, so its column also shows what a receiver that checks nothing would hand on: the cargo, or a "
         "changed file;",
         "- **enforce:** the same in enforce mode, which keeps flagged files back;",
         "- **alone:** enforce mode with the packet check and its settings, but without the published size and MD5 and "
         "without the annotation. This mode decides the tier each attack is credited to.", "",
         "**How the tier is decided** (`mission-control/tiers.py`). \"First\" is the lowest place where a pattern fired: CFDP "
         "T0, T1, T2, then the packet tiers T0, T1, T2. The CFDP gate's own file checks at T2 come before the packet "
         "tiers. When the packet check refused a file (`file_content_rejected`), the refusal is traced to the packet "
         "gate's records for that file (`content/<id>/gate/` in the run folder). The specifications (legal behaviour) "
         "count only when no pattern fired. An attack the alone mode lets through but the enforce mode catches is "
         "credited to the published checksum.", "",
         "Two choices of this run. The published size and MD5 sit at the CFDP gate, so a packet attack written for the "
         "packet gate's catalogue rule `file_checksum_bad` is named by the CFDP gate's `file_md5_bad`. An annotation "
         "file describes one file, so the capture of two transfers (`good_two_transfers`) is checked without it.", "",
         "## Summary by tier", "",
         "| Caught first | Attacks | Kept back alone | Kept back with the published MD5 and size |", "|---|---|---|---|"]
    for place in tiers.PLACES + (tiers.PUBLISHED, tiers.NOT_CAUGHT):
        g = [r for r in bad if r["place"] == place]
        if not g:
            L.append("| %s | none (0) | - | - |" % PLACE_TEXT[place])
            continue
        L.append("| %s | %s (%d) | %d of %d | %d of %d |" % (
            PLACE_TEXT[place], ", ".join(r["key"] for r in g), len(g), sum(r["alone"]["decision"] != "deliver" for r in g),
            len(g), sum(r["enforce"]["decision"] != "deliver" for r in g), len(g)))
    L += ["", "Attacks named by the rule written for them: %d of %d." % (named, len(bad))]
    if expected is not None:
        mis = tiers.mismatches(bad, expected)
        L.append("Caught at the expected tier: %d of %d." % (len(bad) - sum(1 for m in mis if m[2] is not None), len(bad)))
        if mis:
            L.append("**Not at the expected tier:** " + ", ".join("%s (expected %s, caught first: %s)" % (
                k, e or "no expectation", f or "not in this run") for k, e, f in mis) + ".")
    L += ["Wrong decisions (attack delivered in enforce mode, anything kept back in measure mode): %d." % wrong,
          "False alarms (legal transfers flagged, kept back or changed): %d." % false, "",
          "`late_segment` and `late_eof_replayed` come after the file was complete and delivered: they are reported, and "
          "enforce mode cannot keep back what it has already delivered.", "",
          "## Every attack", ""] + attack_table(bad)
    L += ["", "## Specifications (legal behaviour) that fired in measure mode", "",
          "| Attack | Specifications (where, hits) |", "|---|---|"]
    L += ["| %s | %s |" % (r["key"], specs_text(r["measure"])) for r in bad]
    L += ["", "## Packets not accepted", "",
          "Every packet of a transfer that enforce mode did not deliver; then the packets that packet rules named, by "
          "their sequence counts in the packet gate's records.", ""]
    for r in bad:
        if r["enforce"]["decision"] == "deliver":
            continue
        s = r["span"]
        if s["count"]:
            L.append("- **%s** (%s): %d packets, packet counts %s to %s, %s to %s UTC." % (
                r["key"], r["enforce"]["decision"], s["count"], s["first"], s["last"], s["first_utc"], s["last_utc"]))
        else:
            L.append("- **%s** (%s): no packet in the file." % (r["key"], r["enforce"]["decision"]))
        L += ["  - named by %s" % t for t in named_packets(r["enforce"])]
    L += ["", "## Legal transfers", ""] + legal_table(legal)
    ion_ok = True
    if ion:
        ibad = [r for r in ion["rows"] if r["bad"]]
        ilegal = [r for r in ion["rows"] if not r["bad"]]
        inamed, iwrong, ifalse = sum(map(is_named, ibad)), sum(map(is_wrong, ibad)), sum(map(is_false_alarm, ilegal))
        ion_ok = inamed == len(ibad) and iwrong == 0 and ifalse == 0
        L += ["", "## ION's recorded PDUs", "",
              "%s. Every PDU of an attacked capture is one of ION's, changed or not (`prepare/ion_attacks.py`). The "
              "same three modes, with the packet check and its settings; no annotation is recorded for ION's cargo. Link "
              "policy: %s." % (ion["source"][0].upper() + ion["source"][1:],
                               ", ".join("%s %s" % kv for kv in sorted(ion["policy"].items())) or "the default"), ""]
        L += attack_table(ibad) + ["", "Legal captures:", ""] + legal_table(ilegal)
        L += ["", "ION's PDUs: %d of %d attacks named by the rule written for them; wrong decisions %d; false alarms %d." % (
            inamed, len(ibad), iwrong, ifalse)]
    av = sum(r[m]["audit_violation"] for r in every for m in MODES)
    ae = sum(r[m]["audit_error"] for r in every for m in MODES)
    ce = sum(r[m]["errors"] for r in every for m in MODES)
    L += ["", "Self-audit violations: %d. Self-audit errors: %d. Check errors: %d." % (av, ae, ce)]
    text = "\n".join(L) + "\n"
    open(os.path.join(run, "report.md"), "w").write(text)
    if also:
        open(also, "w").write(text)
    print(text, end="")
    ok = named == len(bad) and wrong == 0 and false == 0 and ion_ok and av == ae == ce == 0
    if expected is not None:
        ok = ok and not tiers.mismatches(bad, expected)
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "attacks", "product", "recorded"])
    ap.add_argument("--dataset", help="run: the dataset folder (prepare/prepare.py writes it)")
    ap.add_argument("--isp", help="attacks: a measurement file of a downloaded product; its packets are the cargo")
    ap.add_argument("--annot", help="attacks: the annotation file that belongs to --isp")
    ap.add_argument("--first", type=int, default=0, help="attacks: the first packet to take from --isp")
    ap.add_argument("--small", action="store_true", help="attacks: short generated packets (the test suite)")
    ap.add_argument("--ion-capture", default=os.path.join(ROOT, "annexa", "tests", "fixtures", "ion", "ion-12-packets.cfdp"),
                    help="attacks: ION's recorded PDUs for the section of their own, or none")
    ap.add_argument("--ion-cargo", default=os.path.join(ROOT, "annexa", "tests", "fixtures", "s1real", "excerpt-vv.dat"),
                    help="attacks: the file ION's transfer carried")
    ap.add_argument("--ion-packets", type=int, default=12, help="attacks: ION's file is the first N packets of --ion-cargo")
    ap.add_argument("--expect-tiers", help="run, attacks: a file of \"ATTACK PLACE\" lines the run must match (mission-control/tests/fixtures/attack-tiers.txt)")
    ap.add_argument("--report", help="run, attacks: also write the report to this file (results/attacks.md)")
    ap.add_argument("--capture", help="recorded: the recorded transfer (records of a 4-octet length and a PDU)")
    ap.add_argument("--policy", default="allow_absolute_destination=1,class1_only=1",
                    help="recorded: the link's policy switches (ION names files by full path; the link is one-way Class 1)")
    ap.add_argument("--safe", help="product: the product folder (holds manifest.safe)")
    ap.add_argument("--piece", type=int, default=32 << 20, help="product: the largest piece of a measurement file, octets")
    ap.add_argument("--limit", type=int, default=0, help="product: send only the first N pieces of each measurement file")
    ap.add_argument("--attacks", choices=["tiers"], help="product: attack six pieces, one for each place a tier catches it")
    ap.add_argument("--attack", action="append", default=[], help="product: PIECE=ATTACK, a piece attacked by hand (repeatable)")
    ap.add_argument("--picture", action="store_true", help="product, run on a product dataset: the picture of what passed "
                    "(tools/s1image.py passed)")
    ap.add_argument("--report-dir", help="product, run on a product dataset: also write the report as DIR/passed.md, with its "
                    "pictures next to it")
    ap.add_argument("--detail", type=detail_box, help="--picture: X0,Y0,X1,Y1 of the detail view, in picture pixels")
    ap.add_argument("--run-dir", help="where the run is written (default runs/attacks/LABEL or runs/cfdp/LABEL; run needs it)")
    ap.add_argument("--cargo", default=os.path.join(ROOT, "annexa", "tests", "fixtures", "s1real", "excerpt-vv.dat"))
    ap.add_argument("--packets", type=int, default=None, help="the cargo is a space packet file: use its first N packets")
    ap.add_argument("--seg", type=int, default=1024)
    ap.add_argument("--label", default="cfdp-1")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    policy = dict((k, int(v)) for k, v in (kv.split("=") for kv in a.policy.split(",") if kv))
    if a.cmd == "run":
        if not (a.dataset and a.run_dir):
            ap.error("run needs --dataset DIR and --run-dir RUN")
        expected = tiers.read_expected(a.expect_tiers) if a.expect_tiers else None
        sys.exit(run_dataset(a.dataset, a.run_dir, a.label if a.label != "cfdp-1" else None,
                             os.path.abspath(a.report) if a.report else None, expected, a.picture, a.report_dir, a.detail))
    if a.cmd == "attacks":
        if bool(a.isp) != bool(a.annot):
            ap.error("--isp and --annot go together")
        if a.small and a.isp:
            ap.error("--small is for generated packets, not with --isp")
        label = a.label if a.label != "cfdp-1" else "attacks"
        ion = None if a.ion_capture == "none" else (a.ion_capture, a.ion_cargo, a.ion_packets, policy)
        expected = tiers.read_expected(a.expect_tiers) if a.expect_tiers else None
        sys.exit(attacks(label, a.run_dir or os.path.join(ROOT, "runs", "attacks", label), a.isp, a.annot, a.first,
                         a.packets if a.packets is not None else 3000, a.small, a.seed, a.seg, ion, expected,
                         os.path.abspath(a.report) if a.report else None))
    if a.cmd == "recorded":
        if not a.capture:
            ap.error("recorded needs --capture FILE")
        label = a.label if a.label != "cfdp-1" else "recorded"
        sys.exit(recorded(label, a.capture, a.cargo, a.packets if a.packets is not None else 0,
                          a.run_dir or os.path.join(ROOT, "runs", "cfdp", label), policy))
    if a.cmd == "product":
        if not a.safe:
            ap.error("product needs --safe PRODUCT.SAFE")
        label = a.label if a.label != "cfdp-1" else "product"
        sys.exit(product(label, a.safe, a.piece, a.seg, a.run_dir or os.path.join(ROOT, "runs", "cfdp", label), a.limit,
                         a.attack, a.attacks == "tiers", a.picture, a.report_dir, a.detail))
