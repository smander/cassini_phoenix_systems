#!/usr/bin/env python3
"""Runs one live pass, satellite -> annexa's cfdpd -> ground, capture by capture, and scores it (standard library only).

  passrun.py --dataset DIR --root DIR --satellite URL [--captures N] [--idle-close-s S] [--id ID]

The folders under --root: control/ (written here: `current`, and <id>/ with the pass plan and the annotation
files it names, never the answers), records/ (annexa writes), ground/ (the ground writes), reports/ (written here:
<id>/pass.json and report.md). `run_pass` is what the web page calls in-process. Pass ids must be fresh.

The satellite is not annexa: a send that fails with nothing sent ends the pass ("the satellite cannot be reached",
or "the satellite sent nothing" when it answered),
a partial send makes the row unexpected with the satellite's counts, a send waits at most send_timeout (three times
the capture's time at the satellite's rate, at least 30 s), and the whole pass at most its captures' time at that
rate and at annexa's forward rate, idle_close_s + 3 s for each, and 60 s more ("the pass took too long"). A capture
is scored once annexa has decided all its transfers and the ground has counted every PDU annexa forwarded, or at
most idle_close_s + 3 s + its time at annexa's forward rate after its send. Any other failure ends the pass as an
"internal:" error. Every error writes pass.json and asks annexa to stop.

After each capture the neural check (neuro.py, the model in mission-control/model/) scores the measurement files the
ground received that are of the data take it learned; `neural` (score.MODES, "report" by default) says how its flag is
combined with annexa's decision (score.fuse). Without numpy or the model every file is "not scored", with why.

Exit status: 0 when the pass is as expected, 3 when it is not, 1 on a PassError.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "prepare"))
import dataset  # noqa: E402
import score  # noqa: E402
import tiers  # noqa: E402
try:
    import neuro  # noqa: E402 - needs numpy
except ImportError:  # pragma: no cover
    neuro = None

SETTLE_S = 0.2
POLL_S = 0.05
END_WAIT_S = 30.0
EXTRA_S = 3.0
PICTURE_S = 600
SAT_RATE = 8000000      # octets/s, the satellite's --rate (DEMO_SAT_RATE in deploy/docker-compose.yml)
FWD_RATE = 4000000      # octets/s, annexa's --rate (RATE in deploy/annexa-entry.sh): a delivered transfer leaves at it
SEND_MIN_S = 30.0
PASS_MARGIN_S = 60.0
GROUND_WAIT_S = 2.0     # after annexa's exit, for the ground's count to reach what annexa forwarded
NEURO_S = 10.0          # the neural check's time for a capture, at most (the budget of a 32 MB piece)
S1IMAGE = os.path.join(ROOT, "tools", "s1image.py")


class PassError(Exception):
    pass


def _check_name(name):
    if not isinstance(name, str) or not name:
        raise ValueError("bad file name in the pass plan: %r" % (name,))
    norm = name.replace("\\", "/")
    if os.path.isabs(name) or norm.startswith("/") or ".." in norm.split("/") or "\0" in name:
        raise ValueError("%s: not inside the dataset folder" % name)
    if os.path.basename(norm) == "answers.json":
        raise ValueError("%s: annexa never sees the answers" % name)
    return norm


def prepare_control(ds, control_dir):
    """copy pass-plan.json and every annotation it names (the top-level and each pass's), keeping relative paths;
    ValueError for answers.json, an absolute name or one that leaves the dataset folder"""
    plan = ds["pass_plan"]
    names = []
    if plan.get("annot") is not None:
        names.append(plan["annot"])
    for p in (plan.get("passes") or {}).values():
        if isinstance(p, dict) and p.get("annot") is not None:
            names.append(p["annot"])
    rels = []
    for n in names:
        rel = _check_name(n)
        if rel not in rels:
            rels.append(rel)
    base = os.path.realpath(ds["dir"])
    for rel in rels:                                            # check everything before writing anything
        src = os.path.realpath(os.path.join(ds["dir"], rel))
        if not src.startswith(base + os.sep):
            raise ValueError("%s: not inside the dataset folder" % rel)
        if not os.path.isfile(src):
            raise ValueError("%s: no such annotation file" % rel)
    os.makedirs(control_dir, exist_ok=True)
    shutil.copyfile(os.path.join(ds["dir"], "pass-plan.json"), os.path.join(control_dir, "pass-plan.json"))
    for rel in rels:
        dst = os.path.join(control_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(ds["dir"], rel), dst)


def _json(path):
    for _ in range(5):
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, ValueError):
            time.sleep(0.02)
    return None


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(path + ".tmp", path)


def _answers(ds):
    a = ds["answers"]
    if isinstance(a, dict):
        a = a.get("answers", list(a.values()))
    return {x["key"]: x for x in a}


def _read_events(path, offset):
    """the events appended to events.jsonl after byte `offset`"""
    out = []
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
    except OSError:
        return out
    for line in data.split(b"\n"):
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass                                            # a line caught half written
    return out


def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def send_timeout(size, rate=SAT_RATE):
    """how long a send of `size` octets may take: three times its time at `rate`, at least SEND_MIN_S"""
    return max(SEND_MIN_S, 3.0 * size / float(rate))


def _count_pdus(path):
    """the records (datagrams) of a capture file: each a 4-octet length and its octets"""
    n = 0
    try:
        with open(path, "rb") as f:
            while True:
                h = f.read(4)
                if len(h) < 4:
                    return n
                f.seek(int.from_bytes(h, "big"), 1)
                n += 1
    except OSError:
        return n


def load_model(model_dir=None):
    """(the neural check's model or None, why there is none)"""
    if neuro is None:
        return None, "numpy is not installed"
    try:
        return neuro.load(model_dir or neuro.DEFAULT_DIR), None
    except ValueError as e:
        return None, "no model: %s" % e


def score_neural(events, plan_files, capture_files, n_kept, model, why, ground):
    """one neural result per file the ground wrote (score.row's `neural`), and one per file of the capture's plan the
    ground did not get: "kept back by the rules" when annexa kept a transfer back, else "not received". A file that
    cannot be scored is "scoring failed: ..." (the pass goes on)"""
    out, got = [], set()
    thr = model.threshold if model is not None else None
    for e in events:
        if e.get("event") != "file" or not e.get("path"):
            continue
        name = e.get("name")
        got.add(name)
        res = {"name": name, "scored": False, "reason": None, "score": None, "threshold": thr, "anomalous": False,
               "top_packets": [], "packets": 0}
        ps = (plan_files.get(name) or {}).get("packet_settings")
        take = ((ps or {}).get("policy") or {}).get("expect_dtid")
        if model is None:
            res["reason"] = why
        elif not ps:
            res["reason"] = "not measurement data"
        elif model.data_take is not None and take != model.data_take:
            res["reason"] = "another data take"
        else:
            try:
                res.update(neuro.score_file(os.path.join(ground, "files", os.path.basename(e["path"])), model))
            except Exception as x:                              # noqa: BLE001 - the pass goes on
                res["reason"] = "scoring failed: %s: %s" % (type(x).__name__, x)
        res["name"] = name
        out.append(res)
    for name in capture_files:
        if name not in got:
            out.append({"name": name, "scored": False, "threshold": thr, "anomalous": False, "score": None,
                        "top_packets": [], "packets": 0,
                        "reason": "kept back by the rules" if n_kept else "not received"})
    return out


def run_pass(ds_dir, pass_id, root, send, emit, idle_close_s, captures=None, clock=time, start_timeout=30.0,
             rate=SAT_RATE, fwd_rate=FWD_RATE, neural="report", model_dir=None):
    """send(dataset, capture, timeout=s) is the satellite's /send; `rate` its rate and `fwd_rate` annexa's, in octets/s;
    `neural` the neural decision (score.MODES), `model_dir` the model's folder (neuro.DEFAULT_DIR)"""
    if neural not in score.MODES:
        raise ValueError("unknown neural decision %r (one of %s)" % (neural, ", ".join(score.MODES)))
    ds = dataset.read(ds_dir)
    name = os.path.basename(os.path.normpath(ds_dir))
    control = os.path.join(root, "control")
    records = os.path.join(root, "records", pass_id)
    ground = os.path.join(root, "ground", pass_id)
    reports = os.path.join(root, "reports", pass_id)
    info = dict(ds["info"], id=pass_id, dataset=name)
    rows = []
    try:
        return _run(ds, name, info, pass_id, control, records, ground, reports, rows, send, emit, idle_close_s,
                    captures, clock, start_timeout, rate, fwd_rate, neural, model_dir)
    except Exception as e:                                      # noqa: BLE001 - every failure ends the pass
        err = PassError(str(e)) if isinstance(e, PassError) else PassError("internal: %s: %s" % (type(e).__name__, e))
        if not isinstance(e, PassError):                        # an unforeseen failure: where it was, in the log
            traceback.print_exc(file=sys.stderr)
        pj = {"id": pass_id, "dataset": name, "info": info, "rows": rows, "totals": None, "picture": None,
              "error": str(err)}
        try:
            _write_json(os.path.join(reports, "pass.json"), pj)
        except OSError:
            pass                                                # a full disk: the error event still goes out
        emit("error", {"error": str(err)})
        if err is e:
            raise
        raise err from e
    finally:
        _stop(control, pass_id)


def _stop(control, pass_id):
    """ask annexa to end the pass (best effort)"""
    try:
        open(os.path.join(control, pass_id, "end"), "w").close()
    except OSError:
        pass


def _wait(cond, timeout, clock):
    end = clock.time() + timeout
    while True:
        if cond():
            return True
        if clock.time() >= end:
            return False
        clock.sleep(POLL_S)


def _run(ds, name, info, pass_id, control, records, ground, reports, rows, send, emit, idle_close_s, captures,
         clock, start_timeout, rate, fwd_rate, mode, model_dir):
    ct = tiers.rule_tiers(os.path.join(ROOT, "annexa/constraints/cfdp/gate-cfdp-v2.json"))
    pt = tiers.rule_tiers(os.path.join(ROOT, "annexa/constraints/s1/gate-s1-v1.json"))
    notes = dict(tiers.rule_notes(os.path.join(ROOT, "annexa/constraints/s1/gate-s1-v1.json")),
                 **tiers.rule_notes(os.path.join(ROOT, "annexa/constraints/cfdp/gate-cfdp-v2.json")))
    answers = _answers(ds)
    caps = ds["captures"][:captures] if captures else ds["captures"]
    plan = ds["pass_plan"].get("passes", {})
    exit_file = os.path.join(records, "exit")
    plan_files = ds["pass_plan"].get("files") or {}
    model, why = load_model(model_dir)
    neural = {"mode": mode, "threshold": model.threshold if model else None,
              "data_take": model.data_take if model else None, "error": why}

    shutil.rmtree(os.path.join(control, pass_id), ignore_errors=True)
    prepare_control(ds, os.path.join(control, pass_id))
    os.makedirs(control, exist_ok=True)
    cur = os.path.join(control, ".current.tmp")
    with open(cur, "w") as f:
        f.write(pass_id + "\n")
    os.replace(cur, os.path.join(control, "current"))

    log = os.path.join(records, "cfdpd.log")

    def listening():
        try:
            return "listening on" in open(log).read()
        except OSError:
            return False

    if not _wait(listening, start_timeout, clock):
        raise PassError("annexa did not start")
    if not _wait(lambda: os.path.exists(os.path.join(ground, "ready")), start_timeout, clock):
        raise PassError("ground did not start")

    def stopped():
        if os.path.exists(exit_file):
            try:
                n = open(exit_file).read().strip()
            except OSError:
                n = "?"
            raise PassError("annexa stopped (exit %s)" % n)

    def ground_pdus():
        c = _json(os.path.join(ground, "count.json"))
        return c.get("pdus", 0) if isinstance(c, dict) else 0

    events_path = os.path.join(ground, "events.jsonl")
    sizes = [_size(os.path.join(ds["dir"], c["file"])) for c in caps]
    deadline = (clock.time() + sum(sizes) / float(rate) + sum(sizes) / float(fwd_rate)
                + len(caps) * (idle_close_s + EXTRA_S + NEURO_S) + PASS_MARGIN_S)

    def in_time():
        if clock.time() > deadline:
            raise PassError("the pass took too long")

    sent = 0
    for cap, size in zip(caps, sizes):
        in_time()
        stopped()
        key = cap["key"]
        emit("phase", {"capture": cap["file"], "key": key, "step": "sending"})
        before = score.snapshot(records)
        offset = _size(events_path)
        want = len((plan.get(cap["file"]) or {}).get("files", []))
        try:
            res = send(name, cap["file"], timeout=send_timeout(size, rate))
        except Exception as e:                                  # noqa: BLE001 - reported as the satellite's error
            res = {"error": "%s: %s" % (type(e).__name__, e)}
        if not isinstance(res, dict):
            res = {"error": "the satellite's answer is not an object"}
        n = res.get("pdus", 0)
        n = n if isinstance(n, int) and n >= 0 else 0
        if "error" in res:
            if n == 0:                                          # no answer at all, or an answer with nothing sent
                raise PassError(("the satellite cannot be reached: %s" if "pdus" not in res else
                                 "the satellite sent nothing: %s") % res["error"])
            emit("send_error", {"capture": cap["file"], "key": key, "error": res["error"], "pdus": n})
        sent += n
        in_time()
        emit("phase", {"capture": cap["file"], "key": key, "step": "waiting"})
        stop_at = clock.time() + idle_close_s + EXTRA_S + size / float(fwd_rate)   # a delivered transfer leaves at fwd_rate

        def decided():
            stopped()
            after = score.snapshot(records)
            d = score.capture_delta(before, after, records)
            s = after["summary"] or {}
            return d["closed"] + d["refused"] >= want and ground_pdus() >= s.get("forwarded_pdus", 0)

        if _wait(decided, max(0.0, stop_at - clock.time()), clock):
            clock.sleep(SETTLE_S)
        stopped()
        after = score.snapshot(records)
        delta = score.capture_delta(before, after, records)
        evs = _read_events(events_path, offset)
        emit("phase", {"capture": cap["file"], "key": key, "step": "scoring"})
        n_kept = delta["quarantined"] + delta["kept"]
        nr = score_neural(evs, plan_files, (plan.get(cap["file"]) or {}).get("files", []), n_kept, model, why, ground)
        try:
            row = score.row(score.answer_view(answers[key], ds["published"]), delta, evs, ct, pt, neural=nr, mode=mode,
                            notes=notes)
        except Exception as e:                                  # noqa: BLE001 - one bad row must not lose the pass
            row = {"key": key, "what": key, "attack": None, "cwe": [], "decision": "none", "decisions": [], "n_delivered": 0,
                   "n_kept_back": 0, "place": None, "first_rules": [], "rules": [],
                   "received": {"files": [], "equal": False, "late": 0}, "expected": "?",
                   "verdict": score.UNEXPECTED + "cannot score (%s: %s)" % (type(e).__name__, e), "ok": False,
                   "neural": nr, "neural_alarm": False, "fused": "none", "kept_by": None, "mode": mode, "reasons": []}
        if "error" in res:                                      # the satellite failed, not the gate
            row = dict(row, ok=False, verdict=score.UNEXPECTED + "the satellite sent only %d of %d PDUs (%s)" %
                       (n, _count_pdus(os.path.join(ds["dir"], cap["file"])), res["error"]))
        row["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())      # when it was scored, for the log
        rows.append(row)
        emit("capture", row)
        emit("phase", {"capture": cap["file"], "key": key, "step": "scored"})

    _stop(control, pass_id)
    if not _wait(lambda: os.path.exists(exit_file), END_WAIT_S, clock):
        raise PassError("annexa did not stop")
    final = (score.snapshot(records)["summary"]) or {}
    _wait(lambda: ground_pdus() >= final.get("forwarded_pdus", 0), GROUND_WAIT_S, clock)   # its last datagrams
    tot = score.totals(rows, sent, final.get("pdus", 0), final.get("forwarded_pdus", 0), ground_pdus(), mode=mode)
    pic = None
    if picture_wanted(ds):
        emit("phase", {"step": "picture"})
        pic = make_picture(ds, answers, rows, ground, reports)
    pj = {"id": pass_id, "dataset": name, "info": info, "rows": rows, "totals": tot, "picture": pic, "neural": neural}
    _write_json(os.path.join(reports, "pass.json"), pj)
    with open(os.path.join(reports, "report.md"), "w") as f:
        f.write(score.report_md(info, rows, tot, picture=_picture_link(reports, pic)))
    emit("end", pj)
    return pj


def picture_wanted(ds):
    """a product dataset that carries the reference picture"""
    return ds["info"].get("kind") == "product" and os.path.isdir(os.path.join(ds["dir"], "inputs", "reference"))


def _picture_link(reports, pic):
    """the picture the report shows, relative to the report: the colour one, else the first channel's (or None)"""
    if not pic or (pic.get("exit") != 0 and not pic.get("passed")):
        return None
    for n in ("colour", "vv", "vh"):
        f = "passed-%s-1500.jpg" % n
        if os.path.isfile(os.path.join(reports, "picture", f)):
            return "picture/" + f
    return None


def make_picture(ds, answers, rows, ground, reports):
    """the radar picture of what the ground received (tools/s1image.py passed), into reports/picture/: {"passed":
    passed.json, "exit": n}, with "identical" [n, total] and "changed" [{"channel", "burst"}] added when passed.json is
    there (s1image exits 1 when a burst is not identical: that is a result, not an error), {"skipped": why} without numpy, scipy and Pillow, or {"error": why}; never raises"""
    out = os.path.join(reports, "picture")
    try:
        import importlib.util
        if any(importlib.util.find_spec(m) is None for m in ("numpy", "scipy", "PIL")):
            return {"skipped": "numpy, scipy and Pillow are needed"}
        import bench                                            # only now: it reads the annexa binary's path
        bench.picture_modules()
        bench.reference_ready(ds)
        paths, prows = {}, []
        for r in rows:
            a = answers.get(r["key"]) or {}
            got = os.path.join(ground, "files", a.get("name") or r["key"])
            row = dict(r, name=a.get("name") or r["key"], channel=a.get("channel"), octets=a.get("octets"))
            if r["decision"] == "deliver":
                if os.path.isfile(got):
                    paths[row["name"]] = got
                else:
                    row["decision"] = "not received"            # the gate delivered it, the ground has no file
            prows.append(row)
        shutil.rmtree(out, ignore_errors=True)
        os.makedirs(out)
        pj = os.path.join(reports, "pieces.json")
        _write_json(pj, bench.pieces_json(prows, paths, ds["info"]["name"]))
        cmd = [sys.executable, S1IMAGE, "passed", "--pieces", pj, "--reference",
               os.path.join(ds["dir"], "inputs", "reference"), "--out", out]
        log = os.path.join(out, "s1image.log")                  # stdout and stderr, kept (not served by the page)
        with open(log, "w") as lf:
            try:
                code = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=PICTURE_S).returncode
            except subprocess.TimeoutExpired:
                lf.write("\ntimed out after %d s\n" % PICTURE_S)
                code = None
        done = _json(os.path.join(out, "passed.json")) if os.path.exists(os.path.join(out, "passed.json")) else None
        if code is None or (code != 0 and not isinstance(done, dict)):
            with open(log, errors="replace") as lf:
                tail = lf.read().strip().splitlines()[-5:]
            err = "the picture took more than %d s" % PICTURE_S if code is None else "s1image.py exit %d" % code
            err = ("%s: %s" % (err, " | ".join(tail)))[-500:] if tail else err
            return {"passed": done, "exit": code, "error": err}
        res = {"passed": done, "exit": code}
        if code != 0:                                           # the picture was made; some burst is not the original's
            res["identical"] = done.get("identical")
            res["changed"] = [{"channel": ch, "burst": b.get("no")}
                              for ch, c in sorted((done.get("channels") or {}).items())
                              for b in c.get("bursts", ()) if b.get("state") in ("focused", "changed") and b.get("identical") is False]
        return res
    except SystemExit as e:                                     # the bench helpers stop with a plain message
        return {"error": str(e)}
    except Exception as e:                                      # noqa: BLE001 - the pass is still reported
        return {"error": "%s: %s" % (type(e).__name__, e)}


def http_send(base):
    """a send(dataset_name, capture_file, timeout=s) for the satellite at `base`: its /send answer, or {"error"}
    (never raises)"""
    def send(dataset_name, capture_file, timeout=SEND_MIN_S):
        req = urllib.request.Request(base.rstrip("/") + "/send",
                                     json.dumps({"dataset": dataset_name, "capture": capture_file}).encode(),
                                     {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read())
            except ValueError:
                body = {}
            body.setdefault("error", "satellite answered %d" % e.code)
            return body
        except (OSError, ValueError) as e:
            return {"error": "satellite: %s" % e}
    return send


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--satellite", required=True)
    ap.add_argument("--captures", type=int)
    ap.add_argument("--idle-close-s", type=float, default=3.0)
    ap.add_argument("--id")
    ap.add_argument("--neural", default="report", choices=score.MODES, help="the neural decision")
    ap.add_argument("--model", help="the neural check's model folder (mission-control/model)")
    a = ap.parse_args()
    pid = a.id or time.strftime("%Y%m%dT%H%M%S")

    def emit(kind, data):
        if kind == "capture":
            sys.stderr.write("%s %s\n" % (data["key"], data["verdict"]))
        elif kind in ("send_error", "error"):
            sys.stderr.write("%s: %s\n" % (kind, data.get("error")))

    try:
        p = run_pass(a.dataset, pid, a.root, http_send(a.satellite), emit, a.idle_close_s, captures=a.captures,
                     neural=a.neural, model_dir=a.model)
    except PassError as e:
        print("passrun: %s" % e, file=sys.stderr)
        return 1
    print(json.dumps(p["totals"], sort_keys=True))
    return 0 if p["totals"]["ok"] else 3


if __name__ == "__main__":
    sys.exit(main())
