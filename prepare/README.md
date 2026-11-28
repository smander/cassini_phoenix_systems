# prepare

The Python package that turns Sentinel-1 data into CFDP transfers, legal and attacked, for the detector to check. It reads or generates Sentinel-1 packets, cuts them into CFDP PDUs, and applies the attacks. It needs only the standard library, except `prepare.py product --picture`: the reference picture runs `tools/s1image.py`, which needs numpy, scipy and Pillow.

- `prepare.py`: the command line; writes a dataset (`attacks`, `recorded` or `product`) into a folder that `bench.py run --dataset` checks; see `datasets/README.md`.
- `sets.py`: builds the three sets (the attack set, the ION set on a recorded transfer, the product set), each measured against the free disk before it is written.
- `dataset.py`: writes and reads the dataset folder, and renumbers a capture's transfer.
- `s1packets.py`: reads Sentinel-1 packets (or generates a stream of them), and makes the 15 packet attacks.
- `cfdp_pdus.py`: cuts a file into CFDP Class 1 PDUs, writes captures, and makes the 32 CFDP attacks on the transfer.
- `ion_attacks.py`: the attacks on PDUs recorded from ION, changed in place.
- `tests/`: `test_dataset.py` and `test_sets.py` (in `make test`).
