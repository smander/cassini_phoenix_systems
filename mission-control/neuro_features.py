"""Packet features for the neural anomaly check. Needs numpy only (it also runs in the Docker image).

extract(data) turns the bytes of a Sentinel-1 packet file into one row of FEATURES per packet.
Field offsets follow annexa/src/ccsds/s1pkt.c (s1pkt_decode), which is the authority.
The "FDBAQ payload decodes to its end" feature is left out of Phase 1.

Speed: 0.07 s on a 32 MiB piece of the real VV measurement file (2,144 packets), Apple silicon Mac,
numpy 2.0.2. The budget was 0.2 s.
"""
import numpy as np

SYNC = 0x352EF853
HDR = 68  # primary + secondary header, S1_HDR

FEATURES = (
    "seq_step", "time_step_us", "length", "ecc", "swath", "signal_type", "baq_mode", "rank", "pri", "swst",
    "swl", "nq", "word_index", "word", "space_packet_step", "pri_count_step", "data_take_changed", "user_entropy",
)


def _be(b, o, n):
    """Big-endian unsigned integers of n octets at offset o of each packet start; b has shape (k, >=o+n)."""
    v = np.zeros(b.shape[0], dtype=np.int64)
    for i in range(n):
        v = (v << 8) | b[:, o + i]
    return v


def _step(v, mod):
    d = np.zeros(len(v), dtype=np.float64)
    if len(v) > 1:
        d[1:] = np.diff(v) if mod is None else np.mod(np.diff(v), mod)
    return d


def extract(data):
    buf = np.frombuffer(data, dtype=np.uint8)
    n = len(buf)
    starts, ends = [], []
    pos = 0
    whole = True
    while pos < n:
        if pos + HDR > n:
            whole = False
            break
        sync = int.from_bytes(data[pos + 12:pos + 16], "big")
        pdl = int.from_bytes(data[pos + 4:pos + 6], "big")
        if sync != SYNC or pdl < 61 or pos + pdl + 7 > n:
            whole = False
            break
        starts.append(pos)
        pos += pdl + 7
        ends.append(pos)
    k = len(starts)
    if k == 0:
        return np.zeros((0, len(FEATURES))), {"packets": 0, "whole": whole, "data_take": None}
    st = np.array(starts, dtype=np.int64)
    en = np.array(ends, dtype=np.int64)
    head = buf[st[:, None] + np.arange(HDR)].astype(np.int64)
    f = np.zeros((k, len(FEATURES)))
    seq = _be(head, 2, 2) & 0x3FFF
    time_us = _be(head, 6, 4) * 1000000 + (_be(head, 10, 2) * 1000000) // 65536
    dtid = _be(head, 16, 4)
    col = {
        "seq_step": _step(seq, 16384),
        "time_step_us": _step(time_us, None),
        "length": (en - st - 7).astype(np.float64),
        "ecc": head[:, 20],
        "swath": head[:, 64],
        "signal_type": head[:, 63] >> 4,
        "baq_mode": head[:, 37] & 0x1F,
        "rank": head[:, 49] & 0x1F,
        "pri": _be(head, 50, 3),
        "swst": _be(head, 53, 3),
        "swl": _be(head, 56, 3),
        "nq": _be(head, 65, 2),
        "word_index": head[:, 26],
        "word": _be(head, 27, 2),
        "space_packet_step": _step(_be(head, 29, 4), 1 << 32),
        "pri_count_step": _step(_be(head, 33, 4), 1 << 32),
        "data_take_changed": (dtid != dtid[0]),
    }
    for name, v in col.items():
        f[:, FEATURES.index(name)] = v
    # Shannon entropy of the user data octets, bits per octet
    ent = np.zeros(k)
    for i in range(k):
        u = buf[st[i] + HDR:en[i]]
        m = len(u)
        if m:
            c = np.bincount(u, minlength=256).astype(np.float64)
            p = c[c > 0] / m
            ent[i] = float(-(p * np.log2(p)).sum())
    f[:, FEATURES.index("user_entropy")] = np.clip(ent, 0.0, 8.0)
    return f, {"packets": k, "whole": whole, "data_take": int(dtid[0])}
