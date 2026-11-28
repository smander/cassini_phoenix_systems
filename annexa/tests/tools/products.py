"""Synthetic Copernicus products for the bundle gate's tests (standard library only).

Synthetic product files named like Copernicus products, their catalogue (name, id, size,
MD5: what the Copernicus Data Space Ecosystem publishes per product), and the envelope
annexa-node expects in front of a product:  "CPR1" | u8 name_len | name | u64 len | bytes.
The same seed gives the same bytes, so the catalogue in constraints/bp/ is reproducible.

  python3 tests/tools/products.py catalogue --out constraints/bp/copernicus-catalogue-v1.json
  python3 tests/tools/products.py files --dir DIR [--small]
"""
import argparse
import hashlib
import json
import os
import random
import struct

PRODUCTS = [   # name, size in bytes (campaign); the C tests use 1/20 of the size (--small)
    ("S2B_MSIL2A_20261101T091019_N0511_R050_T35UQR_20261101T120000.SAFE.zip", 1_000_000),
    ("S1A_IW_GRDH_1SDV_20261102T043512_20261102T043537_061234_07A1B2_C3D4.SAFE.zip", 2_000_000),
    ("S3B_OL_2_WFR____20261103T084512_20261103T084812_20261103T110000_0180_078_221_2160_MAR_O_NR_003.SEN3.zip", 3_000_000),
]


def product_bytes(name, size, seed=1):
    rng = random.Random("%d/%s" % (seed, name))
    return rng.randbytes(size)


def envelope(name, content, declared=None):
    n = name.encode()
    return b"CPR1" + bytes([len(n)]) + n + struct.pack(">Q", len(content) if declared is None else declared) + content


def catalogue(seed=1, scale=1):
    out = []
    for name, size in PRODUCTS:
        b = product_bytes(name, size // scale, seed)
        out.append({"name": name, "id": hashlib.sha256(name.encode()).hexdigest()[:36], "size": len(b),
                    "md5": hashlib.md5(b).hexdigest()})
    return {"source": "test bed: synthetic products standing in for Copernicus Data Space Ecosystem entries "
                      "(seed %d)" % seed, "products": out}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["catalogue", "files"])
    ap.add_argument("--out")
    ap.add_argument("--dir")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--small", action="store_true", help="1/20 of the size (C test fixtures)")
    a = ap.parse_args()
    scale = 20 if a.small else 1
    if a.cmd == "catalogue":
        json.dump(catalogue(a.seed, scale), open(a.out, "w"), indent=1)
    else:
        os.makedirs(a.dir, exist_ok=True)
        json.dump(catalogue(a.seed, scale), open(os.path.join(a.dir, "catalogue.json"), "w"), indent=1)
        for name, size in PRODUCTS:
            b = product_bytes(name, size // scale, a.seed)
            open(os.path.join(a.dir, name + ".cpr"), "wb").write(envelope(name, b))
