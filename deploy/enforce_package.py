#!/usr/bin/env python3
"""Build the live package: the CFDP gate package with every tier in enforce mode and no catalogue.

  python3 deploy/enforce_package.py SRC_PACKAGE OUT_DIR

Copies the files SRC_PACKAGE (a gate.json) names into OUT_DIR and writes OUT_DIR/gate.json with every
tier's "mode" and "spec_mode" set to "enforce". The caller then runs `annexa-node rehash OUT_DIR/gate.json`.
"""
import json
import os
import shutil
import sys


def build(src_package, out):
    src = os.path.dirname(os.path.abspath(src_package))
    with open(src_package) as f:
        pkg = json.load(f)
    pkg.pop("catalogue", None)
    names = [pkg["semantics"]] + [pkg["gate"][k] for k in ("semantics", "process", "audit")]
    for t in pkg["tiers"].values():
        names += [t["rules"], t["specs"]]
        t["mode"] = t["spec_mode"] = "enforce"
    os.makedirs(out, exist_ok=True)
    for n in names:
        shutil.copy(os.path.join(src, n), os.path.join(out, n))
    path = os.path.join(out, "gate.json")
    with open(path, "w") as f:
        json.dump(pkg, f, indent=1)
    return path


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: enforce_package.py SRC_PACKAGE OUT_DIR")
    build(sys.argv[1], sys.argv[2])
