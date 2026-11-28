# Neural check, Phase 1: what the numbers mean

Measured on 2026-11-28 on the model in `mission-control/model/`. `evaluation.md` and `evaluation.json` next to this
file are the evaluation's own output (`tools/eval_neuro.py`). This page reads them, and adds one check the evaluation
does not make: the attacked piece compared with its clean original.

## The model

- **What it is:** an LSTM with attention, window 64, hidden 64, one layer.
- **Trained on:** `datasets/product-train` (VV pieces 21–25, VH pieces 20–23, clean), with early stopping on
  `datasets/product-validate` (VV pieces 26–27, VH piece 24).
- **Training:** best epoch 24 of 28, 113 s on a Mac CPU.
- **Threshold:** 64.40, which is the highest validation score (53.67) × 1.2.

## Results on the demo (`datasets/product`, 48 transfers)

| What | Measured |
|---|---|
| Clean measurement pieces scored | 32 |
| Clean pieces above the threshold (false alarms) | **18 of 32** |
| Highest clean score | 335.9 |
| Slowest piece (features and score) | 0.22 s, PyTorch on the Mac; the spec's 10 s budget is for Phase 2's numpy scorer in the container |

| Attack | Rules catch it at | Neural score | Same piece, clean | Above threshold |
|---|---|---|---|---|
| `duplicate` | packets T1 | 333.6 | 333.6 | yes, as its clean original is |
| `rewrite_after` | CFDP T1 | 300.7 | 300.7 | yes, as its clean original is |
| `payload_changed` | published MD5 only | 331.1 | 331.1 | yes, as its clean original is (below) |
| `wrong_destination` | CFDP T0 | 36.8 | 36.8 | no |
| `orbit_shift` | packets T2 | 23.4 | 23.4 | no |
| `broken_sync` | packets T0 | 0.53 | — | no: the stream stops parsing after 862 packets |
| `eof_checksum_wrong` | CFDP T2 | not scored | — | the receiver refuses the file (`checksum_bad`) |

**No attack changes its piece's score.** Each attacked piece scores exactly what its clean original scores. The
"Same piece, clean" column, and this headline, come from a one-off check, not from `eval_neuro.py`: each attacked
piece's clean original was read from `datasets/raw/` at the piece's offset and scored with the same model. Every flag above the threshold, on attacked and
clean pieces alike, is the same stream-gap event described below.

- `rewrite_after`: the receiver keeps the first copy of each part, which is the clean one.
- `broken_sync`: the features stop at the broken packet, a rule's job.

## Why the clean pieces are flagged

- Each false alarm peaks on one or two packets out of about 2,000, all of the same kind: the PRI count jumps by 13
  and the time step is 6.8 to 7.6 ms. That is a gap in the packet stream, which is legal.
- It is rare in the nine training pieces (`pri_count_step` has a standard deviation of 0.22 there), so the model
  predicts it badly.
- On VV piece 1, for example, the error at that packet is 3,034 on `pri_count_step` and 2,861 on `time_step_us`.
  The packets around it score near 0.

## Why `payload_changed` is not really caught

- The attack changes ten octets of one packet, packet 1008 of VV piece 20.
  - The model's error on that packet is **0.002**, attacked or clean.
  - Its user-data entropy moves from 7.95235 to 7.95233.
- The clean original of VV piece 20 scores the same **331.1** as the attacked one. The score comes from the same
  stream gap as the false alarms, not from the attack.
- The network therefore does not see `payload_changed`. Its "flagged (score above the threshold)" in `evaluation.md`
  is a false alarm that happens to fall on the attacked piece: `evaluation.md` itself notes that 18 of 32 clean
  pieces are flagged too. The rules see this attack only through the published MD5.

## The live pass on the same dataset

`DATASET=product sh tests/demo-e2e.sh`, pass `20261128T083341Z-product`:
- **Totals:** 42 legal files delivered, 6 attacks kept back at the tier each targets, 0 false alarms, 0 datagrams
  lost.
- **`payload_changed`:** delivered, and counted as "missed: only the published MD5 sees it". The live gate is not
  given a published MD5 for the pieces, and the neural check (above) does not see it either: missed by both.
- **The picture of what reached the ground** shows the change. 43 of 44 focused bursts are identical to the bit to
  the picture of the original pieces. The one that is not is VV burst 26, which lies inside VV piece 20, the attacked
  piece.
  - The image comparison on the ground is the only check here that sees `payload_changed`.
  - `tools/s1image.py` exits 1 in that case. The page now reports it as a result, "43 of 44 bursts identical to the
    original; changed: VV burst 26", not as a picture error (the pass above was run before that fix).

## Phase 2: the neural decision in the live pass

The live pass now scores, in numpy (`mission-control/neuro.py`, the same scores as PyTorch), each measurement file the
ground received, and combines the flag with annexa's decision by the pass's neural decision (`report`, `either`,
`both`). Measured on `datasets/product` in the containers, `DATASET=product NEURO=report sh tests/demo-e2e.sh`:

**`report`** (pass `20261128T120352Z-product`):
- **Totals:** ok. 42 delivered, 6 kept back by the rules, 0 false alarms, 0 lost.
- **Neural:** 33 files scored (the 39 measurement pieces less the 6 the rules kept back), 18 alarms on legal pieces.
  These are the same 18 as offline.
- **The six tier attacks:** kept back by the rules; their files never reach the ground, so they are not scored.
- **`payload_changed`:** scores 331.1 against the threshold of 64.4, an alarm. Its verdict is "missed: the neural
  alarm was only reported". The alarm is the stream-gap false alarm described above, not a sight of the attack.
- **The picture:** 43 of 44 bursts identical; VV burst 26, in the attacked piece, changed.

**`either`** (pass `20261128T121555Z-product`, started from the page's API with `"neural": "either"`):
- **Attacks:** all 7 kept back. The six tier attacks by the rules, `payload_changed` by the neural check.
- **False alarms:** 18. The same 18 legal pieces are kept back by the neural check, so the pass is "not as
  expected": 18 unexpected rows.
- **Losses:** 0 lost.
- `payload_changed` is "kept back by the neural check" only because its piece carries the same stream-gap event as
  the 18 false alarms. Its clean original scores the same (above), so this is not a detection.

**`both`** keeps a file back on a neural alarm only when a rule also fired on it. No legal piece of `product` has a rule
fired, and the rules keep their attacks back already, so on this dataset `both` gives the same decisions as `report`.

So the demo runs in `report` (the default): the alarms are on the page, the decisions are annexa's.

## What follows (from the design's anti-goals)

- With 18 false alarms on clean demo data, the neural check must not quarantine. Phase 2 starts in `report` mode.
- The threshold is not raised to fit the demo: that would make the demo a tuning set.
- Where the next step lies, measured here, not yet built:
  - teach the model the stream gaps, by training on more of the take or by giving it the gap as an input it does not
    have to predict;
  - give it a feature that sees inside the samples, since entropy over a whole packet cannot.

Contains modified Copernicus Sentinel data 2026.
