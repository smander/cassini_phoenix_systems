#!/usr/bin/env python3
"""Scores each capture of a live pass against the dataset's answers (standard library only).

A pass sends the dataset's captures one after another to annexa-node cfdpd, which writes its
records to records/<id>/ (gate/summary.json, rewritten after every decision, and one
content/N/gate/summary.json for each file whose packets were checked). The records are
cumulative over the pass: `snapshot` takes them before and after a capture and `capture_delta`
gives what the capture added. `row` sets that and what the ground received against the answer
for the capture; `totals` and `report_md` make the pass result.

What a capture is expected to do (`expectation`):
- deliver: a legal capture, or a late attack (forged PDUs after the file was complete and
  delivered; the gate reports them and cannot take back what it delivered);
- either: an attack whose only rules are checks against the published catalogue (size, MD5):
  kept back is what the gate should do, but delivered is how an attack looks that only the
  published MD5 sees, and it is reported as missed, not as a failure;
- keep back: every other attack.
A delivery counts only when the ground received the file with the published MD5.

The neural check (`neural`, the scores passrun made of the files the ground received) is combined with annexa's
decision by the pass's mode (`MODES`, `fuse`): `report` shows its alarms only, `either` keeps a file back when annexa
or the neural check flags it, `both` lets the neural check keep a file back only when a rule also fired on it. The
combination is a decision and a record: the ground has the file already.
"""
import errno
import json
import os
import time

import tiers

CREDIT = "Contains modified Copernicus Sentinel data 2026."
AS_EXPECTED = "as expected"
MISSED = "missed: only the published MD5 sees it"
MISSED_BOTH = "missed by both: only the published MD5 sees it"
ALARM_ONLY = "missed: the neural alarm was only reported"
UNEXPECTED = "unexpected: "
DELIVER = "deliver"
KEEP = "keep back"
MODES = ("report", "either", "both")
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "cwe.json")) as _f:
    CWE = json.load(_f)                 # {"names": {"CWE-n": name}, "attacks": {attack: ["CWE-n", ...]}}


def cwe_of(attack):
    """the weaknesses an attack needs in a receiver: [{"id", "name", "url"}], [] for a legal capture"""
    return [{"id": c, "name": CWE["names"][c],
             "url": "https://cwe.mitre.org/data/definitions/%s.html" % c[len("CWE-"):]}
            for c in CWE["attacks"].get(attack, [])] if attack else []


_SEEN = set()   # the summary files read once: annexa only renames a new one over them, so they never go away


def _read_summary(path):
    """the JSON of a summary file, or None when there is none yet (annexa writes it after its first decision). A file
    caught while it is rewritten is read again, for at most 2 s: half written, or, once it has been read, missing or
    unreadable (a rename seen through a Docker Desktop bind mount from another container can look like no file, or
    give EIO, for a moment)"""
    for _ in range(40):
        try:
            with open(path) as f:
                doc = json.load(f)
            _SEEN.add(path)
            return doc
        except FileNotFoundError:
            if path not in _SEEN:
                return None
        except OSError as e:
            if e.errno not in (errno.EIO, errno.ESTALE):
                raise
        except ValueError:
            pass
        time.sleep(0.05)
    with open(path) as f:
        return json.load(f)


def _content_dirs(records_dir):
    base = os.path.join(records_dir, "content")
    if not os.path.isdir(base):
        return []
    return sorted((d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d))),
                  key=lambda d: (0, int(d), d) if d.isdigit() else (1, 0, d))


def snapshot(records_dir):
    """{"summary": records_dir/gate/summary.json or None, "content": the content/N folders present}"""
    return {"summary": _read_summary(os.path.join(records_dir, "gate", "summary.json")),
            "content": _content_dirs(records_dir)}


def capture_delta(before, after, records_dir):
    """what a capture added to the records: {"cfdp": {rule: hits added}, "packets": {rule: hits} of the content
    folders new in `after`, "files": the summary's files added (at most the first 32 of a pass are listed),
    "pdus", "forwarded" (forwarded_pdus), "delivered", "quarantined", "kept" (the counters' differences), "closed"
    (their sum: the transfers decided), "opened" (the transfers difference: transfers begun), "refused"
    (the transfers_refused difference: transfers not given a slot, and not in `opened`)}"""
    b = before["summary"] or {}
    a = after["summary"] or {}
    cfdp = {}
    for r, n in a.get("rules", {}).items():
        d = n - b.get("rules", {}).get(r, 0)
        if d:
            cfdp[r] = d
    packets = {}
    for folder in after["content"]:
        if folder in before["content"]:
            continue
        s = _read_summary(os.path.join(records_dir, "content", folder, "gate", "summary.json"))
        for r, n in (s or {}).get("rules", {}).items():
            packets[r] = packets.get(r, 0) + n
    files = a.get("files", [])[len(b.get("files", [])):]
    # the gate lists at most 32 files (cgate CG_FILES) but its counters go on: they decide what a capture closed
    counted = {k: a.get(k, 0) - b.get(k, 0) for k in ("delivered", "quarantined", "kept")}
    if not any(k in a for k in counted):                # a summary without the counters: the listed files
        counted = {"delivered": sum(f["decision"] == DELIVER for f in files),
                   "quarantined": sum(f["decision"] == "quarantine" for f in files),
                   "kept": sum(f["decision"] == "kept" for f in files)}
    out = {"cfdp": cfdp, "packets": packets, "files": files, "pdus": a.get("pdus", 0) - b.get("pdus", 0),
           "forwarded": a.get("forwarded_pdus", 0) - b.get("forwarded_pdus", 0), "closed": sum(counted.values())}
    out.update(counted)
    out["opened"] = a.get("transfers", 0) - b.get("transfers", 0) if "transfers" in a else out["closed"]
    out["refused"] = a.get("transfers_refused", 0) - b.get("transfers_refused", 0)
    return out


def answer_view(answer, published):
    """the answer of one capture, either shape: {"key", "what", "attack" (None for a legal capture), "expect",
    "file", "md5", "late", "md5s" ({name: published md5}), "transfers" (2 for a two-file capture, else 1)}. An attack set's answer has key, bad and expect, and
    its MD5 comes from the published product of that name; a product's has attack, md5 and expect (the attack's rules)."""
    md5s = {p["name"]: p["md5"] for p in (published or {}).get("products", [])}
    name = answer.get("file") or answer.get("name")
    if "bad" in answer:
        attack = answer["key"] if answer["bad"] else None
        expect = list(answer.get("expect", []))
        md5 = md5s.get(name)
    else:
        attack = answer.get("attack")
        expect = list(answer.get("expect", []))
        md5 = answer.get("md5")
        if name is not None and md5 is not None:
            md5s.setdefault(name, md5)
    return {"key": answer["key"], "what": answer.get("what") or answer.get("meant") or answer["key"],
            "attack": attack, "expect": expect, "file": name, "md5": md5,
            "late": bool(attack) and attack.startswith("late_"), "md5s": md5s,
            "transfers": 2 if answer.get("two_files") else 1}


def expectation(view):
    """"deliver" (a legal capture or a late attack), "either" (an attack with rules and all of them checks against the
    published catalogue: size, MD5, name) or "keep back" """
    if not view.get("attack") or view.get("late"):
        return "deliver"
    if view["expect"] and all(r in tiers.PUBLISHED_RULES for r in view["expect"]):
        return "either"
    return "keep back"


def _received(view, events):
    """{"files": names written, "equal": at least one written and every one's md5 is the published one, "late": n}"""
    md5s = view.get("md5s") or ({view["file"]: view["md5"]} if view.get("file") and view.get("md5") else {})
    written = [e for e in events if e.get("event") == "file" and e.get("path")]
    equal = bool(written) and all(md5s.get(e["name"]) is not None and e.get("md5") == md5s[e["name"]] for e in written)
    return {"files": [e["name"] for e in written], "equal": equal,
            "late": sum(1 for e in events if e.get("event") == "late")}


def _decisions(delta):
    """the decision of every transfer the capture closed: from the listed files when all are listed, else from the counters"""
    if len(delta["files"]) == delta["closed"]:
        return [f["decision"] for f in delta["files"]]
    return [DELIVER] * delta["delivered"] + ["quarantine"] * delta["quarantined"] + ["kept"] * delta["kept"]


def _verdict(view, exp, decisions, rules, received, delta):
    """(verdict, ok)"""
    delivered = bool(decisions) and all(d == DELIVER for d in decisions)
    any_delivered = DELIVER in decisions
    got = bool(received["files"])
    if exp == "deliver":
        if not view.get("attack") and rules:
            return UNEXPECTED + "a rule fired on a legal capture (%s)" % ", ".join(sorted(rules)), False
        if delta.get("refused", 0) > 0:
            return UNEXPECTED + "%d transfers refused" % delta["refused"], False
        if delta.get("opened", delta["closed"]) > delta["closed"]:
            return UNEXPECTED + "%d transfers begun, %d decided" % (delta["opened"], delta["closed"]), False
        if len(decisions) < view.get("transfers", 1):
            return UNEXPECTED + "%d of %d transfers decided" % (len(decisions), view.get("transfers", 1)), False
        if not delivered:
            return UNEXPECTED + "not delivered (%s)" % (", ".join(decisions) or "no decision"), False
        if not received["equal"]:
            return UNEXPECTED + ("delivered, but the ground did not receive the file with the published MD5" if got
                                 else "delivered, but the ground received nothing"), False
        if view.get("file") and view["file"] not in received["files"]:
            return UNEXPECTED + "the ground did not receive %s" % view["file"], False
        if len(set(received["files"])) < len(decisions):
            return UNEXPECTED + "%d files delivered, the ground received %d" % (len(decisions), len(set(received["files"]))), False
        if view.get("late") and not rules:
            return UNEXPECTED + "a late attack, and no rule reported it", False
        return AS_EXPECTED, True
    if not decisions:
        return UNEXPECTED + "the gate decided nothing for this capture", False
    if any_delivered:
        if exp == "either":
            return MISSED, True
        return UNEXPECTED + "an attack was delivered", False
    if got:
        return UNEXPECTED + "kept back, but the ground received %s" % ", ".join(received["files"]), False
    return AS_EXPECTED, True


def fuse(rules_kept, rules_fired, alarm, mode):
    """(combined decision, kept_by): rules_kept when annexa kept a transfer back, rules_fired when a rule fired, alarm
    when the neural check flagged a file; kept_by None, "rules", "neural" or "both" """
    if mode not in MODES:
        raise ValueError("unknown neural decision %r" % (mode,))
    neural = bool(alarm) and (mode == "either" or (mode == "both" and bool(rules_fired)))
    if rules_kept:
        return KEEP, "both" if neural else "rules"
    return (KEEP, "neural") if neural else (DELIVER, None)


def _neural_view(neural):
    return [{k: n.get(k) for k in ("name", "scored", "reason", "score", "threshold", "anomalous", "top_packets",
                                   "packets")} for n in neural or []]


def row(view, delta, ground_events, ct, pt, neural=None, mode="report", notes=None):
    """the score of one capture: key, what, attack, cwe (cwe_of), decision (annexa's: "deliver" when every closed transfer was delivered, else the first other decision, or "none"), n_delivered, n_kept_back, decisions (all), place and
    first_rules (tiers.first_tier), rules [[place, rule, hits]], received, expected, verdict, ok; and the neural
    check: neural (one result per file the ground received), neural_alarm, fused (the combined decision), kept_by, mode;
    reasons: every rule that fired, in tier order, with its plain-language note (tiers.rule_notes; None without one)"""
    decisions = _decisions(delta)
    place, first = tiers.first_tier(delta["cfdp"], delta["packets"], ct, pt)
    fired = [("CFDP T%d" % ct[r][0], r, n) for r, n in delta["cfdp"].items()]
    fired += [("packets T%d" % pt[r][0], r, n) for r, n in delta["packets"].items()]
    fired.sort(key=lambda x: (tiers.PLACES.index(x[0]), x[1]))
    received = _received(view, ground_events)
    exp = expectation(view)
    rules = list(delta["cfdp"]) + list(delta["packets"])
    verdict, ok = _verdict(view, exp, decisions, rules, received, delta)
    nv = _neural_view(neural)
    alarm = any(n["scored"] and n["anomalous"] for n in nv)
    n_kept = len(decisions) - decisions.count(DELIVER)
    fused, kept_by = fuse(n_kept > 0, bool(rules), alarm, mode) if decisions else ("none", None)
    if kept_by == "neural":
        if exp == "deliver" and ok:
            verdict, ok = UNEXPECTED + "a legal file kept back by the neural check", False
        elif exp != "deliver" and (ok or verdict == UNEXPECTED + "an attack was delivered"):
            verdict, ok = AS_EXPECTED, True                     # the combined decision kept the attack back
    elif verdict == MISSED and alarm:
        verdict = ALARM_ONLY                                    # flagged, but the mode did not let the flag act
    elif verdict == MISSED and any(n["scored"] for n in nv):
        verdict = MISSED_BOTH
    return {"key": view["key"], "what": view["what"], "attack": view["attack"], "cwe": cwe_of(view["attack"]),
            "decision": next((d for d in decisions if d != DELIVER), decisions[0]) if decisions else "none",
            "decisions": decisions, "n_delivered": decisions.count(DELIVER), "n_kept_back": n_kept,
            "place": place, "first_rules": first, "rules": [list(x) for x in fired],
            "received": received, "expected": exp, "verdict": verdict, "ok": ok,
            "neural": nv, "neural_alarm": alarm, "fused": fused, "kept_by": kept_by, "mode": mode,
            "reasons": [{"place": p, "rule": r, "hits": n, "kind": (ct if p.startswith("CFDP") else pt)[r][1],
                         "note": (notes or {}).get(r)} for p, r, n in fired]}


def totals(rows, sent, counted, forwarded, received, mode="report"):
    """the pass: sent datagrams, delivered and kept back transfers (from the gate's counters), the attacks and how
    many were as expected or only the published MD5 saw, legal captures with a rule fired or kept back by the neural
    check, rows unexpected, datagrams lost to annexa (sent - counted) and to the ground (forwarded - received); the
    neural check's mode, files scored, alarms on legal captures, captures kept back by the rules and by the neural
    check; ok is no unexpected row and no loss"""
    attacks = [r for r in rows if r["attack"]]
    unexpected = sum(1 for r in rows if r["verdict"].startswith("unexpected"))
    lost_a, lost_g = sent - counted, forwarded - received
    kb = [r.get("kept_by") for r in rows]
    return {"sent": sent, "delivered": sum(r["n_delivered"] for r in rows),
            "kept_back": sum(r["n_kept_back"] for r in rows),
            "attacks": len(attacks),
            "attacks_caught": sum(1 for r in attacks if r["verdict"] == AS_EXPECTED),
            "md5_only_missed": sum(1 for r in attacks if r["verdict"] in (MISSED, MISSED_BOTH, ALARM_ONLY)),
            "missed_by_both": sum(1 for r in attacks if r["verdict"] == MISSED_BOTH),
            "false_alarms": sum(1 for r in rows if (not r["attack"] and r["rules"])
                                or (r.get("expected") == "deliver" and r.get("kept_by") == "neural")),
            "unexpected": unexpected, "lost_to_annexa": lost_a, "lost_to_ground": lost_g,
            "mode": mode,
            "neural_scored": sum(1 for r in rows for n in r.get("neural") or [] if n.get("scored")),
            "neural_alarms": sum(1 for r in rows if r.get("expected") == "deliver" and r.get("neural_alarm")),
            "kept_by_rules": sum(1 for k in kb if k in ("rules", "both")),
            "kept_by_neural": sum(1 for k in kb if k in ("neural", "both")),
            "ok": all(r["ok"] for r in rows) and lost_a == 0 and lost_g == 0}


MODE_TEXT = {"report": "report: alarms shown, annexa decides",
             "either": "either: kept back when annexa or the neural check flags it",
             "both": "both: the neural check keeps a file back only when a rule also fired"}


def neural_text(neural):
    """the neural cell: "score / threshold" (and "alarm") per scored file, else why it was not scored"""
    out = []
    for n in neural or []:
        if n.get("scored"):
            out.append("%.4g / %.4g%s" % (n["score"], n["threshold"], " alarm" if n.get("anomalous") else ""))
        else:
            out.append("not scored: %s" % n.get("reason"))
    return "; ".join(out) or "-"


def _cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report_md(info, rows, totals, picture=None):
    """the pass report in Markdown; the credit line ends it when info["copernicus"] is set. picture: a path or URL"""
    t = totals
    out = ["# Pass %s" % info.get("id", ""), "", "Dataset: %s" % info.get("dataset", ""), "",
           "| | |", "|---|---|",
           "| result | %s |" % ("all as expected" if t["ok"] else "NOT as expected"),
           "| datagrams sent | %d |" % t["sent"],
           "| transfers delivered | %d |" % t["delivered"],
           "| transfers kept back | %d |" % t["kept_back"],
           "| attacks | %d |" % t["attacks"],
           "| attacks caught | %d |" % t["attacks_caught"],
           "| missed (only the published MD5 sees it) | %d |" % t["md5_only_missed"],
           "| false alarms | %d |" % t["false_alarms"],
           "| unexpected | %d |" % t["unexpected"],
           "| lost to annexa | %d |" % t["lost_to_annexa"],
           "| lost to the ground | %d |" % t["lost_to_ground"],
           "| neural decision | %s |" % MODE_TEXT.get(t.get("mode", "report"), t.get("mode")),
           "| files scored by the neural check | %d |" % t.get("neural_scored", 0),
           "| kept back by the rules | %d |" % t.get("kept_by_rules", 0),
           "| kept back by the neural check | %d |" % t.get("kept_by_neural", 0),
           "| neural alarms on legal captures | %d |" % t.get("neural_alarms", 0), "",
           "| capture | weakness (attack) | caught first | annexa | neural | combined | received | expected |",
           "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        first = "%s: %s" % (r["place"], ", ".join(r["first_rules"])) if r["place"] else "-"
        got = ", ".join(r["received"]["files"]) or "nothing"
        weak = "%s (%s)" % (", ".join("%s %s" % (c["id"], c["name"]) for c in r.get("cwe") or []), r["attack"]) \
            if r.get("cwe") else (r["attack"] or "-")
        comb = r.get("fused", "-") + (" (%s)" % r["kept_by"] if r.get("kept_by") else "")
        out.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % tuple(_cell(x) for x in (
            r["key"], weak, first, r["decision"], neural_text(r.get("neural")), comb, got,
            "%s: %s" % (r["expected"], r["verdict"]))))
    if picture:
        out += ["", "![picture](%s)" % picture]
    if info.get("copernicus"):
        out += ["", CREDIT]
    return "\n".join(out) + "\n"
