# CFDP gate rules

The CFDP gate (`annexa-node cfdp`) checks CFDP Class 1 transfers in three tiers: T0 each PDU,
T1 the transfer so far (with its own copy of the file), T2 the reassembled file. At T2 it can
also run the packet gate on the file's content (`--content-package
constraints/s1/gate-s1-v1.json`). Design: [docs/cfdp-front-end.md](../../../docs/cfdp-front-end.md).

A package names its files without a folder and pins each one's sha256, so every file it uses
sits next to it in this folder.

| File | What it is |
|---|---|
| `gate-cfdp-v2.json` | the package (version 2: version 1 plus the rules for publicly reported weaknesses of CFDP receivers) |
| `cfdp.sem` | the CFDP actions and fields the rules use (CCSDS 727.0-B-5) |
| `cgate.sem`, `cgate.ba` | the CFDP gate's checking process: its actions and its Behavior Algebra equations |
| `cgate-audit.pat` | the patterns the gate checks its own decision log against |
| `t0-cfdp-v2.pat`, `t1-cfdp-v2.pat`, `t2-cfdp-v2.pat` | the rules of each tier: patterns of known attacks and weaknesses |
| `t0-spec-cfdp-v2.pat`, `t1-spec-cfdp-v2.pat`, `t2-spec-cfdp-v2.pat` | the specifications of legal behaviour of each tier |

Comments inside the rule files still name the old flat `constraints/` paths. They are not
edited, because the package pins each file's sha256.
