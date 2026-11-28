# Cassini Phoenix Systems

A project for the CASSINI Hackathons **Space for Peace & Resilience**, Challenge 1: **Cybersecurity for space-based strategic enablers**.

Project page: <https://taikai.network/cassinihackathons/hackathons/space-for-peace-resilience/projects/cmuyebkis02go12x1zr70l0es/idea>

## Annexa

Annexa (`annexa-node`) is a security gate for satellite downlinks, written in C11. It sits on the receiving side of a space link and checks what arrives before passing it on: CFDP file transfers, Sentinel-1 space packets and Bundle Protocol v7 bundles. Each check results in a decision: the gate delivers the file or holds it back.

### How it checks

- **Three tiers.** Every gate checks at three levels. T0 is one unit at a time (a PDU or a packet), T1 is the context so far (a transfer or a window of packets), and T2 is the reassembled file.
- **Rules in Behavior Algebra.** Each tier has two kinds of rule file: patterns of known attacks and faults (`t*-*.pat`), and specifications of legal behaviour (`t*-spec-*.pat`). Both are written over a semantics file (`.sem`) that names the protocol's actions and fields.
- **The checking process is Behavior Algebra too.** The gate's own decision process is a set of BA equations (`.ba`), run by the same interpreter as the rules. The gate also checks its own decision log against audit patterns (`*-audit.pat`).
- **Pinned rule packages.** Rules ship as a JSON package that pins the sha256 of every file it uses and has a validity period. A package that fails any check is refused whole.
- **Its own copy of the file.** The gate reassembles each file itself as the fragments arrive, using the same overlap rule as the receiver, so it checks the file the receiver will actually get.

### The gates

| Gate | What it checks | Command | Rules |
|---|---|---|---|
| CFDP gate | CFDP Class 1 transfers. T0: each PDU. T1: the transfer so far. T2: the reassembled file. It can also run the packet gate on the file's content (`--content-package`). | `cfdp` on a recorded capture; `cfdpd` live over UDP, holding each transfer's PDUs until T2 decides, then passing all of them on or none | [`annexa/constraints/cfdp`](annexa/constraints/cfdp/README.md) |
| Packet gate | A file of Sentinel-1 space packets. T0: each packet. T1: the window of recent packets. T2: each ancillary block and the whole file. | `s1` | [`annexa/constraints/s1`](annexa/constraints/s1/README.md) |
| Bundle gate | Bundle Protocol v7 bundles passed on between ION nodes. From package version 4 it also checks delivered Copernicus products against a catalogue (name, size, MD5). | `run` as a daemon; `replay` on a recorded capture | [`annexa/constraints/bp`](annexa/constraints/bp/README.md) |

The other subcommands are `match` (BA rules on one behaviour), `rehash` (recompute the sha256 of a package's files) and `s1echo` (decode radar samples from Sentinel-1 echo packets, including FDBAQ decompression).

### Build and run

Annexa needs only a C11 compiler and the C maths library.

    cd annexa
    make

The binary lands in `build/<OS>-<arch>/annexa-node`, for example `build/Darwin-arm64/annexa-node`. Running it with no arguments lists the subcommands.

To put one capture from the sample dataset through the CFDP gate:

    ./build/Darwin-arm64/annexa-node cfdp \
        --package constraints/cfdp/gate-cfdp-v2.json \
        --pdus ../datasets/sample/passes/001.cfdp \
        --out-dir /tmp/annexa-run

It prints a line per transfer with its decision. It writes delivered files to `inbox/`, and the gate's verdicts, summary and decision trace to `gate/`.

## What is here

- `annexa/`: the Annexa gate.
  - `src/ba`: the Behavior Algebra lexer, parser, interpreter and matcher.
  - `src/cfdp`: CFDP PDUs and transfers, the CFDP gate and its live UDP form.
  - `src/stream`: the Sentinel-1 packet gate.
  - `src/ccsds`: Sentinel-1 space packets and FDBAQ decompression.
  - `src/bp`: the BPv7 and CBOR decoders.
  - `src/gate`: the bundle gate daemon, its tiers, verdicts, paced egress and replay.
  - `src/node`: packages, configuration, shadow reassembly, the product catalogue, storage and traces.
  - `src/util`, `src/plat`: JSON, hashing and memory pools, and the POSIX layer.
  - `constraints/`: the rule packages, each folder with its own README.
  - `config/`: node configurations.
  - `tests/`: unit tests and shell tests.
- `prepare/`: the Python package that turns Sentinel-1 data into CFDP transfers, both legal and attacked, for the gates to check. See [prepare/README.md](prepare/README.md).
- `datasets/`: the dataset folders. Only `datasets/sample/` is in git; every other dataset is made locally from a Sentinel-1 product. See [datasets/README.md](datasets/README.md).
- `requirements.txt`: Python dependencies.

## Making a dataset

    python3 prepare/prepare.py attacks --packets 700 --small --out datasets/NAME

`python3 prepare/prepare.py --help` lists the other sets (`recorded`, `product`).
