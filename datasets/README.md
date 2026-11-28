# datasets

A dataset is a folder that `prepare/prepare.py` writes and `mission-control/bench.py run --dataset DIR` checks.

## The folders

| Folder | Role | What it is |
|---|---|---|
| `raw/` | reference | the Sentinel-1 products as downloaded from the Copernicus Data Space Ecosystem, unchanged (`raw/S1D_IW_RAW__0SDV_20261118T173833_20261118T173905_005525_00A91D_EE9B.SAFE`, 1.6 GB). Not a dataset: the page does not list it, and every product dataset is made from it |
| `product/` | attack | the demo: VV pieces 1–20 and VH pieces 1–19 (32 MB each) of that product and its small files, with the six tier attacks and `payload_changed` on VV piece 20 (made in the mission-control image, deploy/README.md) |
| `product-train/` | train | VV pieces 21–25 and VH pieces 20–23, clean, measurement files only: what the neural check learns from (`python3 prepare/prepare.py product --safe datasets/raw/… --pieces vv=21-25,vh=20-23 --role train --out datasets/product-train`). Not offered for a pass |
| `product-validate/` | validate | VV pieces 26–27 and VH piece 24, clean: the neural check's early stopping and threshold (`python3 prepare/prepare.py product --safe datasets/raw/… --pieces vv=26-27,vh=24 --role validate --out datasets/product-validate`). Not offered for a pass |
| `sample/` | tests | the attack set of generated packets with its ION section; the only folder in git |

The roles are in each `dataset.json` (`role`, and `pieces`, the ranges sent per channel). `prepare.py` refuses attacks or `--picture` on `train` and `validate`, and refuses a `train` or `validate` dataset whose pieces overlap another dataset of the same product in the same folder (or an `attack` dataset that overlaps a `train` or `validate` one), so the network is never tested on what it learned. Two `attack` datasets of one product may share pieces. Datasets of one product cut with a different `--piece` are refused where their pieces would be compared, since their piece numbers do not match.

`raw/` is local, like every folder but `sample/`; the download is your own, under the Copernicus terms (`tools/cdse_catalogue.py`). Credit wherever its data is shown: "Contains modified Copernicus Sentinel data 2026."

## What a dataset folder holds

- `dataset.json`: the info, the `format` number and `captures`, a list of `{"key", "file"}`. A set made from real Sentinel-1 data (a product, an attack set made with `--isp`, a recorded set whose cargo is the excerpt or a product file) carries the credit line in `copernicus`; it is null for generated packets.
- `passes/NNN.cfdp`: one capture per pass, NNN from 001 in the order of the list.
- `answers.json`: what is expected of each capture, with `expect_decision`: `deliver` for a legal capture, `quarantine` for an attack, and `deliver` for a late one (`late_...`), whose forged PDUs come after the file was complete and delivered.
- `pass-plan.json`: how each capture is run.
- `published.json`: what the sender published (for example checksums).
- `inputs/<name>`: annotation files and the reference, when the set has them.
- A nested dataset (the attack set holds the ION set in `ion/`, named in `dataset.json`) is a folder of the same kind.

The same input gives the same bytes: JSON is written sorted with indent 1 and a final newline.

## Making one

    python3 prepare/prepare.py attacks --packets 700 --small --out datasets/NAME
    python3 mission-control/bench.py run --dataset datasets/NAME --run-dir build/tmp/NAME-run

`prepare.py --help` lists the other sets (`recorded`, `product`).

A dataset takes about the size of what it carries (a whole product about 1.7 GB, the attack set on 3,000 real packets about 2.3 GB, the ION set of one 32 MiB piece about 1.2 GB) and stays here until you remove it. `prepare.py` measures it before writing and refuses when less than 6 GB would stay free.

`--run-dir RUN` picks the run folder, and `bench.py run` clears it first: it deletes everything in RUN except `RUN/dataset` (where the old `attacks`, `recorded` and `product` commands write their dataset) and the marker `RUN/.bench-run`, which it writes when it creates or clears a folder. It clears only a new or empty folder, one that holds only `RUN/dataset`, or one that holds the marker. Any other folder, an earlier run made before the marker included, is refused with one line before anything is deleted: give a new one.

`bench.py run` reads the whole dataset before it touches the run folder: a missing file, a file that is not valid JSON, a key the pass plan lacks, a pass whose files the pass plan or `published.json` do not list, or a missing annotation file stops it with one line.

## What is in git

Only `sample/` is committed (`.gitignore` ignores everything else under `datasets/`). It is the attack set of 700 generated short packets with its ION section, about 12 MB, exactly what the first command above writes; `prepare/tests/test_sets.py` checks that byte for byte. Every other dataset is made on demand and stays local.
