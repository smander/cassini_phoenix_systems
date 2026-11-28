# mission-control

Mission Control is the package that sets up the test bench and the human's view of a run. It has two parts: the bench, which checks a dataset offline, and the live pass, which sends a dataset through annexa as UDP and scores what happens.

## The bench

`bench.py run --dataset DIR` drives the CFDP gate over a dataset that `prepare/prepare.py` wrote (generated, recorded or product transfers; the old `attacks`, `recorded` and `product` commands prepare and run in one step), applies the packet and CFDP attacks made by `prepare/`, and writes each run's report. `tiers.py` decides which tier caught an attack first. Tests: `tests/test_bench.py`.

## The neural check

`neuro_features.py` turns the packets of a measurement file into numpy features (standard library and numpy only); `model/` holds the weights and threshold that `tools/train_neuro.py` wrote from the `train` and `validate` role datasets, and `tools/eval_neuro.py` scores datasets with it (`results/neuro/`). `tools/neuro_data.py` reads the files a dataset's captures deliver. PyTorch is needed on the host to train and evaluate, nowhere else: the torch tests (`tests/test_neuro_train.py`, `tests/test_neuro_eval.py`) skip without it and say so.

In a live pass, `neuro.py` runs the model in numpy (the same scores as PyTorch, `tests/test_neuro.py`): after each capture, `passrun.py` scores the measurement files the ground received that are of the data take the model learned, and `score.py` combines the neural flag with annexa's decision by the pass's **neural decision**:

- `report` (the default): the alarm is shown, annexa's decision stands;
- `either`: a file is kept back when annexa or the neural check flags it; a legal file kept back by the neural check is a false alarm and fails the pass;
- `both`: the neural check keeps a file back only when a rule also fired on it.

Each row has `neural` (per file: score, threshold, anomalous, the five packets that weighed most, or why it was not scored), `fused`, `kept_by` (`rules`, `neural`, `both`) and `mode`; the totals add `kept_by_rules`, `kept_by_neural`, `neural_alarms`, `neural_scored` and `missed_by_both`. The neural decision is taken after the ground received the file: it is a decision and a record, the file is not stopped (that would take a hop between annexa and the ground). Files annexa keeps back never reach the ground and are not scored. The page's Logs list one entry per capture, newest first: its level (delivered, neural alarm, missed, kept back, unexpected: each a shape, a colour and a word), its time, and why it was logged in the words of the rule that fired (`tiers.rule_notes` reads the comment above each rule in the package's tier files; `score.row` puts them in `reasons`). "Inspect packets" opens the packets of a file the ground received (`GET /api/packets/<id>/<file>?at=N,M`, `packets.py`): their decoded headers and, compared with the original piece of the product in `datasets/raw/`, the packets and octets that differ. The ground keeps only the last pass's files, so only the last pass can be inspected. The page picks the neural decision per pass (`POST /api/pass {"dataset", "neural"}`, `GET /api/neural`); `web.py --neural` sets the default.

## The live pass

| Program | What it does |
|---|---|
| `satellite.py` | replays a capture of a dataset as UDP datagrams, one record each, at 8,000,000 octets/s by default (`--rate`), to annexa. It sends only a capture the dataset's `dataset.json` lists. Control: `POST /send`, `GET /health` on 4300/tcp |
| `cfdp_rx.py` | the ground's Class 1 CFDP receiver: collects each transaction's PDUs, checks the file checksum, writes the finished file |
| `ground.py` | the ground station: receives what annexa forwards, with `cfdp_rx.py`, and appends one event per file to `ground/<pass>/events.jsonl` |
| `score.py` | sets what annexa and the ground did with each capture against the dataset's answers (rules below) |
| `passrun.py` | runs one pass: writes the pass plan, sends the captures one at a time, scores each, writes the report. Command line: `passrun.py --dataset DIR --root DIR --satellite URL` |
| `web.py` and `page/` | the page: a dataset menu and "Start pass"; it runs `passrun` in a thread and shows the pass live |

annexa itself is `annexa-node cfdpd`, started by `deploy/annexa-entry.sh`. The pass plan, the content check and the daemon: [docs/architecture.md](../docs/architecture.md) sections 3 and 6.

Run a real sample pass on loopback with `sh tests/pass_local.sh`, or the demo in Docker ([deploy/README.md](../deploy/README.md)).

### The folder protocol

The programs share four folders under one root (`runs/demo/` in the demo) and never call each other. `<id>` is the pass id, `YYYYMMDDTHHMMSSZ-<dataset>` (UTC) as the page makes it; `passrun.py --id` takes any plain name, and its default is the local `YYYYMMDDTHHMMSS`.

| Folder | Written by | Read by | Holds |
|---|---|---|---|
| `control/` | `passrun` | annexa, ground | `current` (the pass id), then `<id>/` with `pass-plan.json` and the annotation files the plan names, and `<id>/end` when the pass is over. Never `answers.json` |
| `records/<id>/` | annexa | `passrun`, web | annexa's output: `gate/summary.json`, the verdicts, `content/N/` for each file whose packets were checked, `cfdpd.log`, and `exit` (the daemon's exit code) |
| `ground/<id>/` | ground | `passrun`, web | `ready`, `events.jsonl`, `count.json`, and `files/` (the received files) |
| `reports/<id>/` | `passrun` | web | `pass.json`, `report.md`, and `picture/` for a product dataset |

### How a pass runs

1. `passrun` copies the pass plan and its annotation files to `control/<id>/` and writes `control/current`.
2. `annexa-entry.sh` sees a new id and starts a fresh `cfdpd`; ground sees it and starts a fresh receiver and writes `ground/<id>/ready`.
3. For each capture, one at a time, `passrun` asks the satellite to send it, waits until annexa has decided it and the ground has what annexa forwarded (settle 0.2 s; at most `idle_close_s` + 3 s, plus the capture's time at annexa's forward rate (`--fwd-rate`, 4 MB/s by default), after the last datagram: a 32 MB piece leaves annexa about 8 s after it is decided). The satellite sends at `--rate` (8 MB/s by default); both are set once for the demo in `deploy/docker-compose.yml` ([deploy/README.md](../deploy/README.md), Speed), then scores it.
4. `passrun` writes `control/<id>/end`; annexa stops the daemon and writes `records/<id>/exit`. `passrun` waits up to 2 s for the ground's count to reach what annexa forwarded, then writes `reports/<id>/` (and the picture for a product dataset).

A failing satellite is not blamed on annexa: a send with nothing sent ends the pass ("the satellite cannot be reached"), and a partial send makes that capture's row unexpected, with the satellite's counts. A send waits at most three times its time at the satellite's rate (at least 30 s), and the whole pass at most its captures' time at that rate, `idle_close_s` + 3 s for each, and 60 s ("the pass took too long"). Every error, an unforeseen one too ("internal: ..."), writes `reports/<id>/pass.json` with the error and `control/<id>/end`.

### Scoring

What a capture is expected to do:

- **deliver**: a legal capture, or a late attack (forged PDUs after the file was complete and delivered; the gate reports them but cannot take back what it delivered). The ground must have the file with the published MD5.
- **keep back**: every other attack.
- **either**: an attack whose written rules are all checks against the published catalogue (`file_md5_bad`, `file_size_bad`, `file_unknown`). Kept back is what the gate should do. Delivered is shown as "missed: only the published MD5 sees it", not as a failure, because the pass has no catalogue.

Each capture gets one verdict: "as expected", "missed: only the published MD5 sees it", or "unexpected: ..." with the reason. The counts come from annexa's own counters, which are not capped (its summary lists only the first 32 files). A capture of two files needs both transfers decided. A datagram lost on the way to annexa or to the ground fails the pass; so does any unexpected row. A false alarm is a legal capture on which a rule fired.

A sample pass on loopback: 51 captures, 47 attacks: 44 kept back and 2 late attacks delivered and reported (46 as expected), and 1 that only the published MD5 sees; no false alarms, nothing lost, about 32 s. The pass checks that each attack is kept back (a late attack: delivered and reported), not the tier that caught it first, which the page and the report only show. That tier can differ from the one the bench's alone mode names (`mission-control/tests/fixtures/attack-tiers.txt`): the live pass plan lists each file's size and the live pass has the annotation, so most attacks that change a file's size are refused at CFDP T2 (`file_content_rejected`), and a wrong length can show first in the annotation check (packets T0); on the sample, 10 of the 46 differ.

### Weaknesses (CWE)

Each attack is shown as the weakness a receiver must have for it to work, a MITRE CWE, linked to its page on cwe.mitre.org, with the attack's own name under it; the report shows the same. The mapping is `cwe.json` (every attack of `prepare/` and of the sample, ION set included; `tests/test_score.py` fails when one has none):

| CWE | Attacks |
|---|---|
| CWE-22 Improper Limitation of a Pathname to a Restricted Directory | `name_escapes` (CVE-2026-67972, F' issue 5583) |
| CWE-36 Absolute Path Traversal | `name_absolute` |
| CWE-150 Improper Neutralization of Escape, Meta, or Control Sequences | `name_control` |
| CWE-73 External Control of File Name or Path | `filestore_delete` |
| CWE-15 External Control of System or Configuration Setting | `faults_ignored_and_forged`, `meta_null_first`, `meta_null_and_forged` |
| CWE-441 Unintended Proxy or Intermediary | `proxy_put` |
| CWE-923 Improper Restriction of Communication Channel to Intended Endpoints | `wrong_destination` |
| CWE-1287 Improper Validation of Specified Type of Input | `late_ack_on_class1_link` |
| CWE-436 Interpretation Conflict | `forged_first`, `rewrite_after`, `overlap_shifted`, `meta_renamed` |
| CWE-354 Improper Validation of Integrity Check Value | `eof_checksum_wrong`, `bad_crc`, `checksum_unverifiable` |
| CWE-328 Use of Weak Hash | `sum_preserving_swap` |
| CWE-345 Insufficient Verification of Data Authenticity | `orbit_shift`, `tail_orbit`, `word_rewritten`, `payload_changed`, `spliced`, `channel_swapped`, `late_segment`, `cargo_missing_packet`, `duplicate`, `swapped`, `dropped_run`, `missing_segment` |
| CWE-294 Authentication Bypass by Capture-replay | `replayed_old`, `late_eof_replayed` (CVE-2026-67973) |
| CWE-130 Improper Handling of Length Parameter Inconsistency | `wrong_length`, `truncated_pdu`, `trailing`, `option_overrun` (CF issue 537), `name_length_overrun` (CF issue 491, with CWE-125 Out-of-bounds Read) |
| CWE-228 Improper Handling of Syntactically Invalid Structure | `broken_sync`, `junk_gap`, `truncated_file` |
| CWE-240 Improper Handling of Inconsistent Structural Elements | `eof_size_wrong`, `index_jump`, `mode_changed` (CF issue 343) |
| CWE-1285 Improper Validation of Specified Index, Position, or Offset in Input | `beyond_size` (CF issue 520), `nak_backwards` |
| CWE-190 Integer Overflow or Wraparound | `offset_near_4g` (F' issue 5583) |
| CWE-1284 Improper Validation of Specified Quantity in Input | `eof_five_options` (CF issue 537) |
| CWE-770 Allocation of Resources Without Limits or Throttling | `data_before_metadata` (F' pull request 6363) |
| CWE-372 Incomplete Internal State Distinction | `cancel_then_continue` (CF issue 389) |

Names as headed on cwe.mitre.org (CWE 5.0) on 2026-11-27. MITRE marks CWE-345 (a class) and CWE-372 (a candidate for deprecation) Discouraged for mapping; CWE-345 holds the attacks on the stream's integrity because no narrower CWE names a missing sequence check. The reports in brackets are those of [docs/cfdp-front-end.md](../docs/cfdp-front-end.md) section 12.

### The page's limits

One pass at a time; everyone else watches it. Each address gets at most 4 live viewers and 32 connections, the server 256 connections in all, and a request must arrive within 10 s. The page offers a dataset menu and "Start pass" and nothing else.

Each writer prunes its own folder, so only the newest 20 passes stay (pass ids begin with their UTC time, so the order of their names is the order of time; the running pass is never pruned). annexa's entry script (`KEEP=20`) deletes old `records/<id>` folders and, when a pass starts or ends, the `inbox/` and `quarantine/` of every pass but the running one (the scoring reads only `gate/` and `content/*/gate/`). The ground (`--keep 20`) deletes old `ground/<id>` folders, and the previous pass's received files when a new pass starts. `web.py` (`--keep 20`) deletes old `reports/<id>` and `control/<id>` folders when a pass ends. `web.py` also refuses a start while `--root` has less than `--min-free-gb` (2) GB free (503), and within `--gap-s` (30) s of the end of the last pass (429).

Tests: `tests/test_cfdp_rx.py`, `test_satellite_ground.py`, `test_score.py`, `test_passrun.py`, `test_web.py`, and `tests/pass_local.sh`. `tests/demo-e2e.sh` runs the Docker demo and is not part of `make test`.
