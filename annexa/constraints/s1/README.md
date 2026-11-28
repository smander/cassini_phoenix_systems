# Packet gate rules

The packet gate checks a file of Sentinel-1 space packets in three tiers: T0 each packet, T1
the window of recent packets, T2 each ancillary block and the whole file. It runs on its own
(`annexa-node s1`), and inside the CFDP gate's T2 on every reassembled file (`annexa-node cfdp
--content-package constraints/s1/gate-s1-v1.json`). Design:
[docs/sentinel1-packet-front-end.md](../../../docs/sentinel1-packet-front-end.md).

A package names its files without a folder and pins each one's sha256, so every file it uses
sits next to it in this folder.

| File | What it is |
|---|---|
| `gate-s1-v1.json` | the package (version 1) |
| `s1.sem` | the packet actions and fields the rules use, with the specification they come from |
| `sgate.sem`, `sgate.ba` | the packet gate's checking process: its actions and its Behavior Algebra equations |
| `sgate-audit.pat` | the patterns the gate checks its own decision log against |
| `t0-s1-v1.pat`, `t1-s1-v1.pat`, `t2-s1-v1.pat` | the rules of each tier: patterns of known attacks and faults |
| `t0-spec-s1-v1.pat`, `t1-spec-s1-v1.pat`, `t2-spec-s1-v1.pat` | the specifications of legal behaviour of each tier |

Comments inside the rule files still name the old flat `constraints/` paths. They are not
edited, because the package pins each file's sha256.
