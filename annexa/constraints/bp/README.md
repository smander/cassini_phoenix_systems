# Bundle gate rules

The bundle gate (`annexa-node run`) sits on nodes n2 and n3 of the Docker test bed. It passes
ION's bundles on, and on n3 it records them, which is how the CFDP gate gets ION's CFDP PDUs
([docs/testbed.md](../../../docs/testbed.md)). These are its rules and packages.

A package names its files without a folder and pins each one's sha256, so every file it uses
sits next to it in this folder.

| File | What it is | Used by |
|---|---|---|
| `gate-v4.json` | package version 4: the v3 tiers, plus the product checks at T2 | ION's CFDP runs (`testbed/cfdp_ion.py`) |
| `gate-v3.json` | package version 3: the bundle rules of attack waves 1 and 2 | the test bed's default (`testbed/node_entry.sh`); tests |
| `gate-v1.json`, `gate-v2.json` | packages versions 1 and 2. They carry the T1 rules the two recorded ION runs were checked with (`ba-v1.pat`, `ba-v2.pat`) | the golden replay tests (`annexa/tests/fixtures/ion-run-v1`, `ion-run-v2`) |
| `bp.sem` | Bundle Protocol actions and fields the rules use (`receiveFrag`, `storeFrag`, `holdFrag`, `nodeState`, `unit`) | all four packages |
| `gate.sem`, `gate.ba` | the gate's checking process: its actions and its Behavior Algebra equations | all four packages |
| `gate-audit.pat` | the patterns the gate checks its own decision log against | all four packages |
| `t0-v3.pat`, `t1-v3.pat`, `t2-v3.pat`, `t0-spec-v3.pat`, `t1-spec-v3.pat`, `t2-spec-v3.pat` | rules (`t*-v3`) and specifications of legal behaviour (`t*-spec-v3`) per tier | `gate-v3`; T0 and T1 also `gate-v4` |
| `t2-v4.pat`, `t2-spec-v4.pat`, `copernicus-catalogue-v1.json` | T2 product rules and specifications, and the product catalogue | `gate-v4` |
| `t0-v1.pat`, `t2-v1.pat`, `t0-spec-v1.pat`, `t1-spec-v1.pat`, `t2-spec-v1.pat`, `ba-v1.pat`, `ba-v2.pat` | rules and specifications of versions 1 and 2. T1 is `ba-v1.pat` in v1 and `ba-v2.pat` in v2 | `gate-v1`, `gate-v2` |

Comments inside most of these files still name the old flat `constraints/` paths. Some also
mention the earlier Python experiment, for example `ba-v1.pat`, `ba-v2.pat`, `gate-v2.json`,
`t1-v3.pat`, `t2-v1.pat`, `t2-v3.pat` and `t2-v4.pat`. They are not edited, because the
packages pin each file's sha256. The files themselves now live here.
