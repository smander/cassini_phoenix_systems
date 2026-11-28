// Mission Control's live page: one pass at a time, followed by every viewer through /events.
// The DOM is built with createElement and textContent only, never from markup strings.
"use strict";

var CREDIT = "Contains modified Copernicus Sentinel data 2026.";
var MISSED = "missed: only the published MD5 sees it";
var MISSED_BOTH = "missed by both: only the published MD5 sees it";
var ALARM_ONLY = "missed: the neural alarm was only reported";
function isMissed(v) { return v === MISSED || v === MISSED_BOTH || v === ALARM_ONLY; }
var STEP_TEXT = {sending: "the satellite is sending it", waiting: "annexa is checking it; the ground is receiving",
                 scoring: "the neural check is scoring what the ground received",
                 scored: "scored", picture: "making the picture of what passed", done: "the pass has ended"};
var MODE_TEXT = {report: "report: alarms shown, annexa decides",
                 either: "either: annexa or the neural check keeps back",
                 both: "both: the neural check keeps back only with a rule"};
var PLAIN = /^[A-Za-z0-9._-]+$/;

var S = null;            // the state: the same object as GET /api/state, kept up to date by the events
var datasets = [];
var neural = null;       // GET /api/neural: {"modes", "default"}
var connected = false;
var busy = false;
var notice = "";         // the last answer to Start pass, or a satellite error
var es = null;

function $(id) { return document.getElementById(id); }

function el(tag, text, cls) {
  var e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

function isUnexpected(r) { return typeof r.verdict === "string" && r.verdict.indexOf("unexpected") === 0; }

// --- the dataset menu and the button ---

function datasetByName(name) {
  for (var i = 0; i < datasets.length; i++) if (datasets[i].name === name) return datasets[i];
  return null;
}

function loadDatasets() {
  fetch("api/datasets", {cache: "no-store"}).then(function (r) { return r.json(); }).then(function (list) {
    datasets = Array.isArray(list) ? list : [];
    var sel = $("dataset");
    var keep = sel.value;
    clear(sel);
    datasets.forEach(function (d) {
      var o = el("option", d.name + " (" + d.kind + ", " + d.captures + " captures)");
      o.value = d.name;
      sel.appendChild(o);
    });
    if (keep && datasetByName(keep)) sel.value = keep;
    renderControls();
    renderCredit();
    renderStage();
  }).catch(function () {
    setTimeout(loadDatasets, 5000);
  });
}

function loadNeural() {
  fetch("api/neural", {cache: "no-store"}).then(function (r) { return r.json(); }).then(function (n) {
    if (!n || !Array.isArray(n.modes)) return;
    neural = n;
    var sel = $("neural");
    clear(sel);
    n.modes.forEach(function (m) {
      var o = el("option", MODE_TEXT[m] || m);
      o.value = m;
      sel.appendChild(o);
    });
    sel.value = n["default"];
    renderControls();
  }).catch(function () {
    setTimeout(loadNeural, 5000);
  });
}

function modeText(m) { return MODE_TEXT[m] || m || "report"; }

function renderControls() {
  var running = !!(S && S.running);
  var sel = $("dataset");
  if (running && S.dataset && datasetByName(S.dataset)) sel.value = S.dataset;
  sel.disabled = running || datasets.length === 0;
  var ns = $("neural");
  if (running && S.neural && neural && neural.modes.indexOf(S.neural) >= 0) ns.value = S.neural;
  ns.disabled = running || !neural;
  $("start").disabled = running || busy || datasets.length === 0;
  var st;
  if (!S) st = connected ? "" : "Connecting…";
  else if (running) st = "Pass " + S.id + " is running (neural decision: " + modeText(S.neural) +
    "). Everyone on this page watches it; one pass runs at a time.";
  else if (S.error) st = "Pass " + S.id + " stopped.";
  else if (S.totals) st = "Pass " + S.id + " has ended. Pick a dataset and press Start pass for another.";
  else st = "No pass has run yet. Pick a dataset and press Start pass.";
  if (S && !connected) st += " (Connection lost; reconnecting…)";
  if (notice) st += " " + notice;
  $("status").textContent = st;
}

function startPass() {
  var name = $("dataset").value;
  if (!name) return;
  var body = {dataset: name};
  if (neural && $("neural").value) body.neural = $("neural").value;
  busy = true;
  notice = "";
  renderControls();
  fetch("api/pass", {method: "POST", headers: {"Content-Type": "application/json"},
                     body: JSON.stringify(body)})
    .then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (b) {
        if (r.status !== 202) notice = "Not started: " + (b.error || ("the server answered " + r.status)) + ".";
      });
    })
    .catch(function () { notice = "Not started: the server cannot be reached."; })
    .then(function () { busy = false; renderControls(); });
}

// --- the chain ---

function tierOf(place) {
  if (!place) return null;
  if (place === "CFDP T0") return "t0";
  if (place === "CFDP T1") return "t1";
  return "t2";                                  // CFDP T2, and the packet tiers that run inside it
}

var ORDER = ["satellite", "t0", "t1", "t2", "neural", "ground"];

function lastRow(key) {
  if (!S) return null;
  for (var i = S.rows.length - 1; i >= 0; i--) if (S.rows[i].key === key) return S.rows[i];
  return null;
}

function renderChain() {
  var marks = {};
  var ph = S && S.phase;
  if (ph) {
    if (ph.step === "sending") marks.satellite = "on";
    else if (ph.step === "waiting") { marks.satellite = "pass"; marks.t0 = marks.t1 = marks.t2 = "on"; }
    else if (ph.step === "scoring") {
      marks.satellite = marks.t0 = marks.t1 = marks.t2 = "pass";
      marks.neural = marks.ground = "on";
    }
    else if (ph.step === "scored") {
      var r = lastRow(ph.key);
      if (r) {
        var stop = tierOf(r.place);
        var kept = r.n_kept_back > 0 || (r.decision !== "deliver" && r.n_delivered === 0);
        var got = r.received && r.received.files && r.received.files.length;
        if (kept) {
          stop = stop || "t2";
          for (var i = 0; i < ORDER.length && ORDER[i] !== stop; i++) marks[ORDER[i]] = "pass";
          marks[stop] = "stop";
        } else if (r.kept_by === "neural") {   // annexa passed it; the neural check keeps it back (after reception)
          for (var j = 0; j < ORDER.length && ORDER[j] !== "neural"; j++) marks[ORDER[j]] = "pass";
          if (stop) marks[stop] = "flag";
          marks.neural = "stop";
          if (got) marks.ground = "on";
        } else {
          ORDER.forEach(function (n) { marks[n] = "pass"; });
          if (stop) marks[stop] = "flag";
          if (r.neural_alarm) marks.neural = "flag";
          if (got) marks.ground = "on";
        }
      }
    }
  }
  var nodes = document.querySelectorAll("#chain .node");
  for (var k = 0; k < nodes.length; k++) {
    var n = nodes[k];
    var m = marks[n.getAttribute("data-node")] || "";
    n.className = "node" + (m ? " " + m : "");
  }
  var cur = $("current");
  if (!S || !S.id) { cur.textContent = "No pass yet."; return; }
  if (!ph) { cur.textContent = S.running ? "Starting the pass…" : ""; return; }
  var total = S.info && S.info.n_captures;
  if (!ph.key) {                                // a step of the whole pass (the picture, its end), not of a capture
    var what = STEP_TEXT[ph.step] || ph.step;
    if (ph.step === "done") {
      cur.textContent = "The pass has ended: " + S.rows.length + (total ? " of " + total : "") + " captures scored.";
    } else if (S.running) {
      cur.textContent = what.charAt(0).toUpperCase() + what.slice(1) + ".";
    } else {
      cur.textContent = (S.error ? "Stopped while " : "Last: ") + what + ".";
    }
    return;
  }
  var no = S.rows.length + (ph.step === "scored" ? 0 : 1);
  var text = "Capture " + no + (total ? " of " + total : "") + ": " + ph.key + ", ";
  if (ph.step === "scored") {
    var rr = lastRow(ph.key);
    text += "scored: " + (rr ? rr.verdict : "") + ".";
  } else {
    text += (STEP_TEXT[ph.step] || ph.step) + ".";
  }
  if (!S.running) text = (S.error ? "Stopped at " : "Last: ") + text.charAt(0).toLowerCase() + text.slice(1);
  cur.textContent = text;
}

// --- the counts ---

function liveTotals() {
  var t = {sent: S.sent || 0, delivered: 0, kept_back: 0, attacks: 0, attacks_caught: 0, md5_only_missed: 0,
           false_alarms: 0, lost: null, kept_by_neural: 0, neural_alarms: 0};
  S.rows.forEach(function (r) {
    t.delivered += r.n_delivered || 0;
    t.kept_back += r.n_kept_back || 0;
    if (r.kept_by === "neural" || r.kept_by === "both") t.kept_by_neural += 1;
    if (r.attack) {
      t.attacks += 1;
      if (r.verdict === "as expected") t.attacks_caught += 1;
      if (isMissed(r.verdict)) t.md5_only_missed += 1;
    } else if (r.rules && r.rules.length) {
      t.false_alarms += 1;
    }
    if (r.expected === "deliver") {             // a legal file: a legal capture, or a late attack's
      if (r.kept_by === "neural" && !(!r.attack && r.rules && r.rules.length)) t.false_alarms += 1;
      if (r.neural_alarm) t.neural_alarms += 1;
    }
  });
  return t;
}

function renderCounts() {
  var t = null;
  if (S && S.totals && typeof S.totals.sent === "number") {
    t = {};
    for (var k in S.totals) t[k] = S.totals[k];
    // a negative loss (more counted than sent) must not hide the other: the sum of their sizes
    t.lost = Math.abs(S.totals.lost_to_annexa || 0) + Math.abs(S.totals.lost_to_ground || 0);
  } else if (S && S.id) {
    t = liveTotals();
  }
  var dds = document.querySelectorAll("#counts [data-count]");
  for (var i = 0; i < dds.length; i++) {
    var key = dds[i].getAttribute("data-count");
    var v = t ? t[key] : null;
    dds[i].textContent = (v === null || v === undefined) ? "–" : String(v);
    dds[i].parentNode.className = (key === "lost" || key === "false_alarms") && v ? "bad" :
      (key === "neural_alarms" && v ? "warn" : "");
  }
  var unit = document.querySelector("#counts [data-unit=attacks]");
  unit.textContent = t && typeof t.attacks === "number" ? "of " + t.attacks + " attacks" : " ";
  var res = $("result");
  if (S && S.totals && typeof S.totals.ok === "boolean" && typeof S.totals.sent === "number") {
    var tt = S.totals;
    res.hidden = false;
    res.className = "result " + (tt.ok ? "good" : "bad");
    res.textContent = (tt.ok ? "All as expected: every capture did what its answer says, and nothing was lost."
      : "Not as expected: " + tt.unexpected + " unexpected captures, " + tt.lost_to_annexa +
        " datagrams lost to annexa, " + tt.lost_to_ground + " lost to the ground.") +
      " Neural decision: " + modeText(tt.mode || S.neural) + "; " + (tt.neural_scored || 0) +
      (tt.neural_scored === 1 ? " file" : " files") + " scored, " + (tt.neural_alarms || 0) +
      (tt.neural_alarms === 1 ? " alarm" : " alarms") + " on legal captures.";
  } else {
    res.hidden = true;
  }
}

// --- the logs: one entry per capture, newest first, with why it was logged ---

var CWE_URL = /^https:\/\/cwe\.mitre\.org\/data\/definitions\/[0-9]+\.html$/;
var logFilter = "all";     // "all" or "alerts"

function num(x) { return typeof x === "number" ? (Math.abs(x) >= 100 ? x.toFixed(1) : x.toPrecision(3)) : "?"; }

// a capture's name as a person reads it: "VV piece 20", "VH annotation", "manifest.safe"
function subject(key) {
  var k = String(key || "");
  var ch = /-vv-/.test(k) ? "VV" : (/-vh-/.test(k) ? "VH" : "");
  var m = /\.part0*(\d+)$/.exec(k);
  if (m) return (ch ? ch + " " : "") + "piece " + m[1];
  if (/-annot\.dat$/.test(k)) return ch + " annotation";
  if (/-index\.dat$/.test(k)) return ch + " index";
  if (/\.pdf$/.test(k)) return "product report (PDF)";
  return k.length > 48 ? "…" + k.slice(-46) : k;
}

// the level of an entry: critical (not as the answers say), alert (kept back), caution (missed, or a neural alarm),
// normal (delivered as expected); each has a shape, a colour and a word
function level(r) {
  if (isUnexpected(r)) return ["critical", "Unexpected"];
  var kept = r.fused ? r.fused === "keep back" : (r.n_kept_back > 0);
  if (kept) return ["alert", "Kept back"];
  if (isMissed(r.verdict)) return ["caution", "Missed"];
  if (r.neural_alarm) return ["caution", "Neural alarm"];
  return ["normal", "Delivered"];
}

function scoredOf(r) {
  var best = null;
  (Array.isArray(r.neural) ? r.neural : []).forEach(function (n) {
    if (n && n.scored && (best === null || n.score > best.score)) best = n;
  });
  return best;
}

// why it was logged, as sentences, from the rules' own notes (tiers.rule_notes) and the neural result
function reasons(r) {
  var out = [];
  var rs = Array.isArray(r.reasons) ? r.reasons : [];
  var kept = r.fused ? r.fused === "keep back" : (r.n_kept_back > 0);
  if (isUnexpected(r)) out.push({lead: "Not as the dataset's answers say:", text: r.verdict.replace(/^unexpected: /, "") + "."});
  if (kept && r.kept_by !== "neural") {
    // the attack patterns (P rules) that caught it first; the specifications (S rules, legal behaviour) only when
    // no pattern fired
    var pats = rs.filter(function (x) { return x.kind !== "S"; });
    var pool = pats.length ? pats : rs;
    var first = pool.filter(function (x) { return x.place === r.place; });
    first = first.length ? first : pool.slice(0, 1);
    if (first.some(function (x) { return x.rule === "file_content_rejected"; })) {   // and what the packet check found
      first = first.concat(pats.filter(function (x) { return x.place.indexOf("packets") === 0; }));
    }
    first.forEach(function (x) {
      out.push({lead: "Kept back at " + x.place + " by " + x.rule + ":", text: sentence(x.note) || "a rule of that tier fired."});
    });
  }
  var n = scoredOf(r);
  if (r.kept_by === "neural" || r.kept_by === "both") {
    out.push({lead: "Kept back by the neural check:", text: "its score " + num(n && n.score) + " is above the threshold " + num(n && n.threshold) + "."});
  }
  if (!kept) {
    if (isMissed(r.verdict)) {
      out.push({lead: "Delivered, and an attack:", text: "it breaks no rule annexa can check; only the published MD5 of the file would show the change."});
    } else if (rs.length) {
      out.push({lead: "Delivered and reported:", text: rs.filter(function (x) { return x.kind !== "S"; }).map(function (x) {
        return x.rule + (x.note ? " (" + x.note.replace(/\.$/, "") + ")" : "");
      }).join("; ") + "."});
    } else {
      out.push({lead: "Delivered:", text: "no rule fired; the ground received it" + (r.received && r.received.equal ? " with the published MD5." : ".")});
    }
    if (r.neural_alarm) {
      out.push({lead: "Neural alarm" + (r.mode === "report" || !r.mode ? " (reported only):" : ":"),
                text: "score " + num(n && n.score) + " above the threshold " + num(n && n.threshold) + "; annexa's decision stands."});
    }
  }
  return out;
}

function sentence(t) { return t ? String(t).replace(/\.+$/, "") + "." : ""; }

function fact(dl, term, node) {
  var d = el("div");
  d.appendChild(el("dt", term));
  var dd = el("dd");
  if (typeof node === "string") dd.textContent = node; else dd.appendChild(node);
  d.appendChild(dd);
  dl.appendChild(d);
}

function weakness(r) {
  var span = el("span");
  (Array.isArray(r.cwe) ? r.cwe : []).forEach(function (c, i) {
    if (!c || typeof c.id !== "string" || typeof c.name !== "string") return;
    if (i) span.appendChild(document.createTextNode("; "));
    if (typeof c.url === "string" && CWE_URL.test(c.url)) {
      var a = el("a", c.id);
      a.href = c.url; a.target = "_blank"; a.rel = "noopener noreferrer";
      span.appendChild(a);
    } else {
      span.appendChild(el("span", c.id));
    }
    span.appendChild(document.createTextNode(" " + c.name));
  });
  span.appendChild(el("span", " · attack " + r.attack, "mono"));
  return span;
}

function neuralText(r) {
  var list = Array.isArray(r.neural) ? r.neural : [];
  if (!list.length) return "–";
  return list.map(function (n) {
    if (!n) return "";
    if (!n.scored) return "not scored: " + n.reason;
    var top = (Array.isArray(n.top_packets) ? n.top_packets : []).slice(0, 3).map(function (p) {
      return "packet " + p[0] + " (" + num(p[1]) + ")";
    });
    return num(n.score) + " / " + num(n.threshold) + (n.anomalous ? ", alarm" : "") +
      (top.length ? " · weighed most: " + top.join(", ") : "");
  }).join("; ");
}

function timeOf(r) { var m = /T(\d\d:\d\d:\d\d)/.exec(r.at || ""); return m ? m[1] : "--:--:--"; }

function entryNode(r, no) {
  var lv = level(r);
  var li = el("li", null, "entry lv-" + lv[0]);
  li.setAttribute("data-level", lv[0]);
  var head = el("div", null, "entry-head");
  var sev = el("span", null, "sev");
  sev.appendChild(el("span", null, "sym"));
  sev.appendChild(document.createTextNode(lv[1]));
  head.appendChild(sev);
  head.appendChild(el("span", timeOf(r) + " UTC", "time"));
  head.appendChild(el("span", "#" + no, "seq"));
  head.appendChild(el("span", subject(r.key), "subject"));
  if (r.attack) head.appendChild(el("span", r.attack, "attack"));
  li.appendChild(head);
  reasons(r).forEach(function (x) {
    var p = el("p", null, "why");
    p.appendChild(el("strong", x.lead));
    p.appendChild(document.createTextNode(" " + x.text));
    li.appendChild(p);
  });
  var dl = el("dl", null, "facts");
  fact(dl, "file", r.key);
  if (r.attack) fact(dl, "weakness", weakness(r));
  var all = (Array.isArray(r.rules) ? r.rules : []).map(function (x) { return x[0] + ": " + x[1] + " ×" + x[2]; });
  fact(dl, "rules fired", all.length ? all.join(", ") : "none");
  fact(dl, "neural", neuralText(r));
  var dec = r.decisions && r.decisions.length > 1 ? r.decisions.join(", ") : (r.decision || "none");
  fact(dl, "decision", (r.fused || dec) + (r.kept_by ? " (" + r.kept_by + ")" : "") + " · annexa: " + dec);
  var rec = r.received || {};
  var got = rec.files && rec.files.length ? rec.files.map(subject).join(", ") +
    (rec.equal ? ", published MD5" : ", not the published file") : "nothing";
  if (rec.late) got += " (+" + rec.late + " late PDUs)";
  fact(dl, "ground received", got);
  fact(dl, "verdict", r.expected + ": " + r.verdict);
  li.appendChild(dl);
  if (rec.files && rec.files.length && S && S.id) {
    var bar = el("div", null, "entry-actions");
    var b = el("button", "Inspect packets", "inspect-btn");
    b.type = "button";
    b.setAttribute("aria-expanded", "false");
    var box = el("div", null, "inspector");
    box.hidden = true;
    var pid = S.id, file = rec.files[0];
    var asked = [];
    (Array.isArray(r.neural) ? r.neural : []).forEach(function (n) {
      (n && Array.isArray(n.top_packets) ? n.top_packets : []).slice(0, 3).forEach(function (q) { asked.push(q[0]); });
    });
    b.addEventListener("click", function () {
      var open = box.hidden;
      box.hidden = !open;
      b.setAttribute("aria-expanded", String(open));
      b.textContent = open ? "Hide packets" : "Inspect packets";
      if (open && !box.firstChild) loadPackets(box, pid, file, asked, r);
    });
    bar.appendChild(b);
    li.appendChild(bar);
    li.appendChild(box);
  }
  return li;
}

// --- the packet inspector: GET /api/packets/<pass>/<file> (web.py, packets.py) ---

function hex2(v) { return (v < 16 ? "0" : "") + v.toString(16); }

function loadPackets(box, pid, file, asked, r) {
  box.appendChild(el("p", "Reading the packets the ground received…", "insp-sum"));
  var url = "api/packets/" + encodeURIComponent(pid) + "/" + encodeURIComponent(file) +
    (asked.length ? "?at=" + asked.join(",") : "");
  fetch(url, {cache: "no-store"}).then(function (res) {
    return res.json().then(function (b) { return [res.status, b]; });
  }).then(function (x) {
    clear(box);
    if (x[0] !== 200) { box.appendChild(el("p", "No packets: " + (x[1].error || "the server answered " + x[0]) + ".", "insp-sum")); return; }
    renderPackets(box, x[1], r);
  }).catch(function () {
    clear(box);
    box.appendChild(el("p", "No packets: the server cannot be reached.", "insp-sum"));
  });
}

function renderPackets(box, v, r) {
  var sum = v.total + " packets in the file" + (v.whole ? "" : " (it stops parsing after them)") + ". ";
  if (v.compared) {
    sum += v.changed.length ? v.changed.length + (v.changed.length === 1 ? " packet differs" : " packets differ") +
      " from the original piece of the product: packet " + v.changed.join(", ") + "." : "Every packet is identical to the original piece.";
  } else {
    sum += "There is no original piece to compare with.";
  }
  box.appendChild(el("p", sum, "insp-sum"));
  if (!v.packets.length) return;
  var t = el("table", null, "pk");
  var hr = el("tr");
  ["packet", "shown because", "time (UTC)", "sequence", "data take", "swath", "signal", "BAQ", "PRI count", "octets"]
    .forEach(function (h) { var th = el("th", h); th.scope = "col"; hr.appendChild(th); });
  var th = el("thead"); th.appendChild(hr); t.appendChild(th);
  var tb = el("tbody");
  var hexBox = el("div", null, "hex");
  var errs = {};
  (Array.isArray(r.neural) ? r.neural : []).forEach(function (n) {
    (n && Array.isArray(n.top_packets) ? n.top_packets : []).forEach(function (q) { errs[q[0]] = q[1]; });
  });
  function select(p, tr) {
    var rows = tb.querySelectorAll("tr");
    for (var i = 0; i < rows.length; i++) rows[i].className = rows[i] === tr ? "sel" : "";
    renderHex(hexBox, p);
  }
  v.packets.forEach(function (p, i) {
    var f = p.fields, tr = el("tr");
    var why = p.why.map(function (w) {
      return w === "changed" ? "differs from the original" : ("weighed most by the network" + (errs[p.index] !== undefined ? ", error " + num(errs[p.index]) : ""));
    }).join("; ");
    [p.index, why, String(f.time).slice(11), f.seq_count, f.data_take, f.swath, f.signal_type, f.baq_mode, f.pri_count, f.length]
      .forEach(function (c, j) { tr.appendChild(el("td", c, j === 1 ? "why-cell" : null)); });
    tr.tabIndex = 0;
    tr.addEventListener("click", function () { select(p, tr); });
    tr.addEventListener("keydown", function (ev) { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); select(p, tr); } });
    tb.appendChild(tr);
    if (i === 0) setTimeout(function () { select(p, tr); }, 0);
  });
  t.appendChild(tb);
  var wrap = el("div", null, "pk-box");
  wrap.appendChild(t);
  box.appendChild(wrap);
  box.appendChild(hexBox);
}

function hexRows(octets, start, other, cls) {
  var pre = el("div", null, "hexrows " + (cls || ""));
  for (var i = 0; i < octets.length; i += 16) {
    var line = el("div", null, "hexline");
    line.appendChild(el("span", (start + i).toString(10).padStart(5, " "), "hexoff"));
    for (var j = i; j < Math.min(i + 16, octets.length); j++) {
      var o = el("span", hex2(octets[j]), "oct");
      if (other && other[j] !== octets[j]) o.className = "oct diff";
      line.appendChild(o);
    }
    pre.appendChild(line);
  }
  return pre;
}

function renderHex(box, p) {
  clear(box);
  box.appendChild(el("p", "Packet " + p.index + ": the header (primary and secondary, " + p.header.length + " octets), as received", "hex-title"));
  box.appendChild(hexRows(p.header, 0, null));
  if (p.window) {
    var n = (p.changes || []).length;
    box.appendChild(el("p", "Octets " + p.window.start + "–" + (p.window.start + p.window.received.length - 1) +
      " of the packet (its user data starts at octet " + p.header.length + "), where it differs from the original (" + n + (n === 1 ? " octet" : " octets") + " changed, marked):", "hex-title"));
    var pair = el("div", null, "hexpair");
    var a = el("div"); a.appendChild(el("p", "received by the ground", "hex-label"));
    a.appendChild(hexRows(p.window.received, p.window.start, p.window.original, "rx"));
    var b = el("div"); b.appendChild(el("p", "original piece of the product", "hex-label"));
    b.appendChild(hexRows(p.window.original, p.window.start, p.window.received, "orig"));
    pair.appendChild(a); pair.appendChild(b);
    box.appendChild(pair);
  } else if (p.changes && !p.changes.length) {
    box.appendChild(el("p", "Identical to the same packet of the original piece.", "hex-title"));
  }
}

function applyFilter() {
  var box = $("log");
  box.className = "log" + (logFilter === "alerts" ? " alerts-only" : "");
  var bs = document.querySelectorAll("#log-filter [data-filter]");
  for (var i = 0; i < bs.length; i++) bs[i].setAttribute("aria-pressed", String(bs[i].getAttribute("data-filter") === logFilter));
  var alerts = S ? S.rows.filter(function (r) { return level(r)[0] !== "normal"; }).length : 0;
  $("log-meta").textContent = S && S.rows.length ? S.rows.length + " entries · " + alerts + " alerts" : "";
  $("no-rows").hidden = !!(S && S.rows.length) && !(logFilter === "alerts" && !alerts);
  $("no-rows").textContent = S && S.rows.length ? "No alerts in this pass." : "No capture logged yet.";
}

function renderRows() {
  var list = $("log");
  clear(list);
  if (S) for (var i = S.rows.length - 1; i >= 0; i--) list.appendChild(entryNode(S.rows[i], i + 1));
  applyFilter();
}

function appendRow(r) {
  var list = $("log");
  list.insertBefore(entryNode(r, S.rows.length), list.firstChild);
  applyFilter();
}

// --- the picture and the credit line ---

function pickPicture(list, prefix) {
  var names = (Array.isArray(list) ? list : []).filter(function (n) {
    return typeof n === "string" && PLAIN.test(n) && n.charAt(0) !== "." && n.indexOf(prefix) === 0;
  });
  var tests = [/colour-1500\.jpg$/, /-1500\.jpg$/, /\.jpg$/, /\.png$/];
  for (var i = 0; i < tests.length; i++) {
    for (var j = 0; j < names.length; j++) if (tests[i].test(names[j])) return names[j];
  }
  return null;
}

function pictureUrl(name) {
  return "reports/" + encodeURIComponent(S.id) + "/picture/" + encodeURIComponent(name);
}

// a picture listed as X.png also has its 1500-pixel X-1500.jpg beside it (tools/s1image.py writes both): the page
// asks for the small one first, and falls back to the listed file if it is not there
function withJpegs(list) {
  var out = [];
  (Array.isArray(list) ? list : []).forEach(function (n) {
    if (typeof n === "string" && /\.png$/.test(n)) out.push(n.replace(/\.png$/, "-1500.jpg"));
    out.push(n);
  });
  return out;
}

var view = "passed";      // which picture the stage shows once a pass has made one: "passed" or "original"

function datasetPictureUrl(name) { return "datasets/" + encodeURIComponent(name) + "/picture.jpg"; }

// the stage: the radar picture of the take (the dataset's, before and during a pass; after it, what reached the
// ground or the original), the chain over it, and how far the pass has got
function renderStage() {
  var scene = $("scene");
  var chosen = $("dataset").value;
  var mine = S && S.id && (S.running || !chosen || S.dataset === chosen);   // the pass is about the chosen dataset
  var p = mine ? S.picture : null;
  var passed = p && p.passed && typeof p.passed === "object" ? p.passed : null;
  var pn = passed ? pickPicture(withJpegs(passed.pictures), "passed-") : null;
  var on = null;
  if (pn) {
    var twin = "original-" + pn.slice("passed-".length);
    on = (passed.original || []).indexOf(twin) >= 0 ? twin : pickPicture(passed.original, "original-");
  }
  var name = mine && S.dataset ? S.dataset : chosen;
  var d = datasetByName(name);
  var src = null, caption = "", alt = "";
  if (pn && (view === "passed" || !on)) {
    src = pictureUrl(pn);
    caption = "What reached the ground, focused from the pieces it received; refused bursts marked.";
    alt = "The radar picture of what reached the ground";
  } else if (on) {
    src = pictureUrl(on);
    caption = "The original pieces, focused the same way.";
    alt = "The radar picture of the original pieces";
  } else if (d && d.picture) {
    src = datasetPictureUrl(name);
    caption = "Sentinel-1 radar, focused from the original pieces.";
    alt = "The Sentinel-1 radar picture of the take";
  }
  var img = $("scene-img");
  if (src) {
    if (!img) {
      img = el("img");
      img.id = "scene-img";
      img.decoding = "async";
      scene.insertBefore(img, scene.firstChild);
    }
    if (img.getAttribute("src") !== src) {
      var fallback = /-1500\.jpg$/.test(src) ? src.replace(/-1500\.jpg$/, ".png") : null;
      img.onerror = fallback ? function () { img.onerror = null; img.src = fallback; } : null;
      img.src = src;
    }
    img.alt = alt;
  } else if (img) {
    img.parentNode.removeChild(img);
  }
  scene.className = "take" + (src ? " has-picture" : "");
  $("scene-caption").textContent = caption;
  var views = $("views");
  views.hidden = !(pn && on);
  var bs = views.querySelectorAll("[data-view]");
  for (var i = 0; i < bs.length; i++) {
    bs[i].setAttribute("aria-pressed", String(bs[i].getAttribute("data-view") === view));
  }
  var note = $("picture-note");
  var msg = "";
  if (p && p.skipped) msg = "No picture: " + p.skipped + ".";
  else if (p && p.error) {
    msg = typeof p.exit === "number" ? "The picture was not made cleanly (exit " + p.exit + ")." :
      "The picture could not be made: " + p.error;
  } else if (p && Array.isArray(p.identical) && p.identical.length === 2 && p.identical[0] !== p.identical[1]) {
    var ch = (Array.isArray(p.changed) ? p.changed : []).map(function (c) {
      return String(c.channel).toUpperCase() + " burst " + c.burst;
    });
    msg = p.identical[0] + " of " + p.identical[1] + " bursts identical to the original" +
      (ch.length ? "; changed: " + ch.join(", ") : "") + ".";
  } else if (p && Array.isArray(p.identical) && p.identical.length === 2) {
    msg = "All " + p.identical[1] + " bursts identical to the original.";
  }
  note.hidden = !msg;
  note.textContent = msg;
  var total = S && S.info && S.info.n_captures;
  var done = S && S.rows ? S.rows.length : 0;
  $("progress-bar").style.width = total ? Math.min(100, 100 * done / total) + "%" : "0%";
  renderMap(d);
  renderChart();
}

// --- the map of the take: drawn from what the product's manifest says (web.py take_info), no coastline data ---

var SVGNS = null;        // the SVG namespace, read from the page's own <svg> (the page names no URL)
var CITIES = [["Lyon", 45.764, 4.835], ["Toulouse", 43.605, 1.444], ["Montpellier", 43.611, 3.877],
              ["Marseille", 43.296, 5.370], ["Barcelona", 41.385, 2.173], ["Clermont-Ferrand", 45.778, 3.087],
              ["Nice", 43.710, 7.262], ["Bordeaux", 44.838, -0.579], ["Perpignan", 42.699, 2.895]];
var mapKey = null;

function sv(tag, attrs, text) {
  SVGNS = SVGNS || $("map").namespaceURI;
  var e = document.createElementNS(SVGNS, tag);
  for (var k in attrs) e.setAttribute(k, attrs[k]);
  if (text !== undefined) e.textContent = text;
  return e;
}

function hhmmss(iso) { var m = /T(\d\d:\d\d:\d\d)/.exec(iso || ""); return m ? m[1] : "?"; }

function renderMap(d) {
  var take = d && d.take;
  var svg = $("map");
  var src = $("scene-img") ? $("scene-img").getAttribute("src") : null;
  var W = 1000, H = Math.max(420, Math.min(900, Math.round(W * (svg.clientHeight || 600) / (svg.clientWidth || 1000))));
  var key = (take ? d.name + "|" + src : "none") + "|" + H;
  if (key === mapKey) return;
  mapKey = key;
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  $("map-empty").hidden = !!take;
  $("take-meta").textContent = take ? [take.platform ? take.platform.replace("SENTINEL-", "S") : null, take.mode,
    take.pass ? take.pass.toLowerCase() : null, take.orbit ? "orbit " + take.orbit : null,
    hhmmss(take.start) + "–" + hhmmss(take.stop) + " UTC"].filter(Boolean).join(" · ") : "";
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  var fp = take ? take.footprint.slice(0, 4) : [[43.6, 2], [43.6, 3], [44, 3], [44, 2]];
  var clat = 0, clon = 0;
  fp.forEach(function (p) { clat += p[0] / fp.length; clon += p[1] / fp.length; });
  var kx = Math.cos(clat * Math.PI / 180), s = 600 / 7.2;             // 83 px a degree of latitude
  var lon0 = clon - 2 - (W / s / kx) / 2, lat1 = clat + 0.42 * H / s;   // the view leans west, where the track is
  function X(lon) { return (lon - lon0) * kx * s; }
  function Y(lat) { return (lat1 - lat) * s; }
  function P(p) { return [X(p[1]), Y(p[0])]; }
  var grid = sv("g", {"class": "grid"});
  for (var lo = Math.ceil(lon0); X(lo) < W; lo++) {
    grid.appendChild(sv("line", {x1: X(lo), y1: 0, x2: X(lo), y2: H}));
    if (lo % 2 === 0) grid.appendChild(sv("text", {x: X(lo) + 4, y: 14}, Math.abs(lo) + "°" + (lo < 0 ? "W" : "E")));
  }
  for (var la = Math.floor(lat1); Y(la) < H; la--) {
    grid.appendChild(sv("line", {x1: 0, y1: Y(la), x2: W, y2: Y(la)}));
    if (la % 2 === 0) grid.appendChild(sv("text", {x: 6, y: Y(la) - 4}, la + "°N"));
  }
  svg.appendChild(grid);
  var cities = sv("g", {"class": "city"});
  CITIES.forEach(function (c) {
    var x = X(c[2]), y = Y(c[1]);
    if (x < 0 || x > W || y < 0 || y > H) return;
    cities.appendChild(sv("circle", {cx: x, cy: y, r: 2.2}));
    cities.appendChild(sv("text", {x: x + 6, y: y + 4}, c[0]));
  });
  if (!take) { svg.appendChild(cities); return; }
  // corners: north-west, north-east, south-east, south-west (the picture is north up, west left)
  var byLat = fp.slice().sort(function (a, b) { return b[0] - a[0]; });
  var n = byLat.slice(0, 2).sort(function (a, b) { return a[1] - b[1]; });
  var so = byLat.slice(2).sort(function (a, b) { return a[1] - b[1]; });
  var NW = n[0], NE = n[1], SW = so[0], SE = so[1];
  // the ground track: Sentinel-1 looks right, so the track runs on the near side of the swath, ground_range_km[0]
  // away from it (west of an ascending swath, east of a descending one); the take is the stretch abeam the swath
  var asc = (take.pass || "").toUpperCase() !== "DESCENDING";
  var nearN = asc ? NW : NE, nearS = asc ? SW : SE;
  var hn = (nearN[0] - nearS[0]) * 111.2, he = (nearN[1] - nearS[1]) * 111.2 * kx, hl = Math.sqrt(hn * hn + he * he);
  hn /= hl; he /= hl;
  var near = (take.ground_range_km || [0])[0];
  // the unit vector across the track, pointing away from the swath (to the left of the direction of flight)
  var dn = asc ? he : -he, de = asc ? -hn : hn;
  function shift(p) { return [p[0] + dn * near / 111.2, p[1] + de * near / (111.2 * kx)]; }
  var tS = shift(nearS), tN = shift(nearN);
  var ext = 10;                                          // degrees of track drawn past the take, both ways
  var dLat = tN[0] - tS[0], dLon = tN[1] - tS[1], len = Math.sqrt(dLat * dLat + dLon * dLon);
  var a = [tS[0] - dLat / len * ext, tS[1] - dLon / len * ext], b = [tN[0] + dLat / len * ext, tN[1] + dLon / len * ext];
  if (!asc) { var tmp = tS; tS = tN; tN = tmp; }
  svg.appendChild(sv("line", {"class": "track", x1: P(a)[0], y1: P(a)[1], x2: P(b)[0], y2: P(b)[1]}));
  [[tS, asc ? SW : NE], [tS, asc ? SE : NW], [tN, asc ? NW : SE], [tN, asc ? NE : SW]].forEach(function (q) {
    svg.appendChild(sv("line", {"class": "beam", x1: P(q[0])[0], y1: P(q[0])[1], x2: P(q[1])[0], y2: P(q[1])[1]}));
  });
  svg.appendChild(sv("line", {"class": "track-take", x1: P(tS)[0], y1: P(tS)[1], x2: P(tN)[0], y2: P(tN)[1]}));
  var poly = [NW, NE, SE, SW].map(function (p) { return P(p).join(","); }).join(" ");
  var defs = sv("defs", {});
  var clip = sv("clipPath", {id: "fp-clip"});
  clip.appendChild(sv("polygon", {points: poly}));
  defs.appendChild(clip);
  svg.appendChild(defs);
  if (src) {
    var g = sv("g", {"clip-path": "url(#fp-clip)"});
    var pNW = P(NW), pNE = P(NE), pSW = P(SW);
    var im = sv("image", {width: 1, height: 1, preserveAspectRatio: "none",
      transform: "matrix(" + [pNE[0] - pNW[0], pNE[1] - pNW[1], pSW[0] - pNW[0], pSW[1] - pNW[1], pNW[0], pNW[1]].join(" ") + ")"});
    im.setAttribute("href", src);
    g.appendChild(im);
    svg.appendChild(g);
  }
  svg.appendChild(sv("polygon", {"class": "footprint", points: poly, "fill-opacity": src ? 0 : 1}));
  svg.appendChild(cities);                               // over the picture, so the reference stays readable
  var sat = sv("g", {"class": "sat"});
  var ps = P(tN);
  sat.appendChild(sv("circle", {"class": "ring", cx: ps[0], cy: ps[1], r: 12}));
  sat.appendChild(sv("circle", {cx: ps[0], cy: ps[1], r: 5}));
  svg.appendChild(sat);
  var lx = ps[0] + 18, ly = ps[1] - 26;
  svg.appendChild(sv("text", {"class": "label", x: lx, y: ly},
    (take.platform || "Sentinel-1").replace("SENTINEL-", "Sentinel-")));
  svg.appendChild(sv("text", {"class": "label-sub", x: lx, y: ly + 14},
    "track during the take, " + hhmmss(take.start) + "–" + hhmmss(take.stop)));
  var pf = P(NE);
  svg.appendChild(sv("text", {"class": "label", x: pf[0] + 10, y: pf[1] + 4}, "The take"));
  svg.appendChild(sv("text", {"class": "label-sub", x: pf[0] + 10, y: pf[1] + 18},
    "footprint from manifest.safe"));
}

// --- the neural score of each capture against the threshold (log scale) ---

function renderChart() {
  var svg = $("chart");
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  var W = 360, H = 120, top = 8, base = H - 4;
  var total = (S && S.info && S.info.n_captures) || (S && S.rows ? S.rows.length : 0) || 48;
  var rows = S && S.rows ? S.rows : [];
  var thr = null, hi = 400;
  rows.forEach(function (r) {
    (r.neural || []).forEach(function (n) {
      if (n && typeof n.threshold === "number") thr = n.threshold;
      if (n && n.scored && n.score > hi) hi = n.score;
    });
  });
  function y(v) { return base - (base - top) * Math.log(1 + Math.max(0, v)) / Math.log(1 + hi); }
  var bw = W / total;
  svg.appendChild(sv("line", {"class": "axis", x1: 0, y1: base + 0.5, x2: W, y2: base + 0.5}));
  for (var i = 0; i < total; i++) {
    var r = rows[i], cls = "bar wait", h = base - top, yy = top;
    if (r) {
      var sc = null;
      (r.neural || []).forEach(function (n) { if (n && n.scored && (sc === null || n.score > sc)) sc = n.score; });
      if (r.n_kept_back > 0) { cls = "bar kept"; yy = base - 10; h = 10; }
      else if (sc === null) { cls = "bar none"; yy = base - 4; h = 4; }
      else { cls = "bar" + (r.neural_alarm ? " alarm" : ""); yy = y(sc); h = Math.max(1.5, base - yy); }
      if (i === rows.length - 1 && S.running) cls += " now";
    }
    var bar = sv("rect", {"class": cls, x: i * bw + bw * 0.15, y: yy, width: Math.max(1, bw * 0.7), height: h});
    if (r) bar.appendChild(sv("title", {}, (i + 1) + ". " + r.key));
    svg.appendChild(bar);
  }
  if (thr !== null) {
    svg.appendChild(sv("line", {"class": "thr", x1: 0, y1: y(thr), x2: W, y2: y(thr)}));
    svg.appendChild(sv("text", {"class": "thr-label", x: W - 2, y: y(thr) - 3, "text-anchor": "end"},
      "threshold " + num(thr)));
  }
  $("chart-meta").textContent = rows.length ? rows.length + " of " + total + " · log scale" : "log scale";
}

function tickClock() {
  var d = new Date();
  function two(n) { return (n < 10 ? "0" : "") + n; }
  $("clock").textContent = two(d.getUTCHours()) + ":" + two(d.getUTCMinutes()) + ":" + two(d.getUTCSeconds());
}

function renderCredit() {
  var cop;
  if (S && S.id && S.info) cop = !!S.info.copernicus;
  else {
    var d = datasetByName($("dataset").value);
    cop = !!(d && d.copernicus);
  }
  var nodes = document.querySelectorAll("[data-credit]");
  for (var i = 0; i < nodes.length; i++) {
    nodes[i].textContent = CREDIT;
    nodes[i].hidden = !cop;
  }
}

function renderError() {
  var e = $("error");
  e.hidden = !(S && S.error);
  e.textContent = S && S.error ? "The pass stopped: " + S.error : "";
}

function renderAll() {
  renderControls();
  renderError();
  renderChain();
  renderCounts();
  renderRows();
  renderStage();
  renderCredit();
}

// --- the event stream ---

function on(kind, fn) {
  es.addEventListener(kind, function (ev) {
    var data;
    try { data = JSON.parse(ev.data); } catch (e) { return; }
    fn(data);
  });
}

function connect() {
  if (es) es.close();
  es = new EventSource("events");
  es.onopen = function () { connected = true; renderControls(); };
  es.onerror = function (ev) {
    if (ev && typeof ev.data === "string") return;   // the pass's own "error" event, handled below
    connected = false;
    renderControls();
    if (es.readyState === EventSource.CLOSED) setTimeout(connect, 5000);   // else the browser reconnects itself
  };
  on("state", function (d) {                    // the whole state: it replaces what the page holds, never adds to it
    connected = true;
    if (!S || S.id !== d.id) notice = "";
    S = d;
    S.rows = Array.isArray(S.rows) ? S.rows : [];
    renderAll();
  });
  on("phase", function (d) {
    if (!S) return;
    S.phase = d;
    if (typeof d.sent === "number") S.sent = d.sent;
    renderChain();
    renderCounts();
  });
  on("send_error", function (d) {
    notice = "The satellite reported, for " + d.key + ": " + d.error + ".";
    renderControls();
  });
  on("capture", function (d) {
    if (!S) return;
    S.rows.push(d);
    appendRow(d);
    renderChain();
    renderCounts();
    renderStage();
  });
  on("end", function (d) {
    if (!S) return;
    if (Array.isArray(d.rows)) S.rows = d.rows;
    S.totals = d.totals || null;
    S.picture = d.picture || null;
    if (d.info) S.info = d.info;
    S.phase = {step: "done", sent: S.sent};       // as the server's state has it after the end
    S.running = false;
    view = "passed";
    renderAll();
  });
  on("error", function (d) {
    if (!S) return;
    S.error = d.error || "unknown error";
    S.running = false;
    renderAll();
  });
}

document.addEventListener("DOMContentLoaded", function () {
  $("start").addEventListener("click", startPass);
  $("dataset").addEventListener("change", function () { renderCredit(); if (!(S && S.running)) renderStage(); });
  $("log-filter").addEventListener("click", function (ev) {
    var b = ev.target.closest ? ev.target.closest("[data-filter]") : null;
    if (!b) return;
    logFilter = b.getAttribute("data-filter");
    applyFilter();
  });
  $("views").addEventListener("click", function (ev) {
    var b = ev.target.closest ? ev.target.closest("[data-view]") : null;
    if (!b) return;
    view = b.getAttribute("data-view");
    renderStage();
  });
  loadDatasets();
  loadNeural();
  tickClock();
  setInterval(tickClock, 1000);
  var resizeT = null;
  window.addEventListener("resize", function () {
    clearTimeout(resizeT);
    resizeT = setTimeout(function () { renderMap(datasetByName((S && S.running && S.dataset) || $("dataset").value)); }, 150);
  });
  connect();
});
