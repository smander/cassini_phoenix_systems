"""Minimal BPv7 (RFC 9171) encoder/decoder for hand-built bundles and fragments.

Only what the bundle gate's test fixtures need: ipn EIDs, primary block with CRC-32C, payload block,
fragment fields. No BPSec, no extension blocks on send; extension blocks are
tolerated on receive (ION may add none for UDPCL, but be lenient).
"""
import struct
import time

import cbor2

DTN_EPOCH_UNIX = 946684800  # 2000-01-01T00:00:00Z
FLAG_IS_FRAGMENT = 0x000001
FLAG_IS_ADMIN = 0x000002
CRC_NONE, CRC16, CRC32C = 0, 1, 2


def _crc32c_table():
    poly = 0x82F63B78
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        table.append(c)
    return table


_T = _crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c = _T[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def ipn(node: int, service: int):
    return [2, [node, service]]


def dtn_now_ms() -> int:
    return int((time.time() - DTN_EPOCH_UNIX) * 1000)


def _primary(dest, src, report_to, ts_ms, seq, lifetime_ms, frag=None, flags_or=0, crc_type=CRC32C,
             corrupt_crc=False):
    flags = (FLAG_IS_FRAGMENT if frag is not None else 0) | flags_or
    blk = [7, flags, crc_type, dest, src, report_to, [ts_ms, seq], lifetime_ms]
    if frag is not None:
        blk += [frag[0], frag[1]]
    if crc_type == CRC_NONE:
        return cbor2.dumps(blk)
    if crc_type == CRC16:
        crc = struct.pack(">H", crc16_x25(cbor2.dumps(blk + [b"\x00\x00"])))
    else:
        crc = struct.pack(">I", crc32c(cbor2.dumps(blk + [b"\x00\x00\x00\x00"])))
    if corrupt_crc:
        crc = crc[:-1] + bytes([crc[-1] ^ 0xFF])
    return cbor2.dumps(blk + [crc])


def crc16_x25(data: bytes) -> int:
    c = 0xFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x8408 if c & 1 else c >> 1
    return c ^ 0xFFFF


def _payload_block(data: bytes):
    # [type=1, block number=1, flags=0, crc type=0, data]
    return cbor2.dumps([1, 1, 0, CRC_NONE, data])


def _ext_block(spec, number):
    """spec: (type, value, block flags[, options]) with options a dict:
    number (block number), crc (0/1/2), corrupt_crc, raw (bytes used as the block data as is)."""
    t, v, bf = spec[0], spec[1], spec[2]
    o = spec[3] if len(spec) > 3 else {}
    num = o.get("number", number)
    data = o["raw"] if "raw" in o else cbor2.dumps(v)
    ct = o.get("crc", CRC_NONE)
    if ct == CRC_NONE:
        return cbor2.dumps([t, num, bf, ct, data])
    zero = b"\x00\x00" if ct == CRC16 else b"\x00\x00\x00\x00"
    blank = cbor2.dumps([t, num, bf, ct, data, zero])
    crc = struct.pack(">H", crc16_x25(blank)) if ct == CRC16 else struct.pack(">I", crc32c(blank))
    if o.get("corrupt_crc"):
        crc = crc[:-1] + bytes([crc[-1] ^ 0xFF])
    return cbor2.dumps([t, num, bf, ct, data, crc])


def encode_bundle(dest, src, ts_ms, seq, lifetime_ms, payload: bytes, frag=None, *, ext=(), flags_or=0,
                  crc_type=CRC32C, corrupt_crc=False, report_to=None, after_payload=(), trailing=b""):
    """frag = (offset, total_adu_length) for a fragment, else None.
    ext: extension blocks before the payload, as (block type, CBOR value, block flags[, options]);
    they get block numbers 2, 3, ... (6 previous node, 7 bundle age, 10 hop count,
    11 BIB, 12 BCB). after_payload: blocks after the payload block (malformed on purpose).
    flags_or adds bundle processing flags; report_to defaults to src; trailing is appended
    after the bundle's closing break."""
    blocks = b"".join(_ext_block(e, 2 + i) for i, e in enumerate(ext))
    tail = b"".join(_ext_block(e, 2 + len(ext) + i) for i, e in enumerate(after_payload))
    return (b"\x9f" + _primary(dest, src, report_to if report_to is not None else src, ts_ms, seq, lifetime_ms, frag,
                               flags_or, crc_type, corrupt_crc)
            + blocks + _payload_block(payload) + tail + b"\xff" + trailing)


def noncanonical(raw: bytes) -> bytes:
    """Re-encode the payload block's byte-string length with a needlessly long head
    (0x59 len16 -> 0x5a len32): same values, not the shortest CBOR encoding."""
    i = raw.rfind(b"\x85\x01\x01\x00\x00\x59")
    if i < 0:
        return raw
    j = i + 5
    n = raw[j + 1:j + 3]
    return raw[:j] + b"\x5a\x00\x00" + n + raw[j + 3:]


def _eid_str(eid):
    if isinstance(eid, list) and eid and eid[0] == 2:
        return "ipn:%d.%d" % (eid[1][0], eid[1][1])
    if isinstance(eid, list) and eid and eid[0] == 1:
        return "dtn:none" if eid[1] == 0 else "dtn:%s" % eid[1]
    return repr(eid)


def decode_bundle(raw: bytes) -> dict:
    """Decode a serialized bundle into a flat dict of the fields Tier 1 reads."""
    blocks = cbor2.loads(raw)
    prim = blocks[0]
    flags = prim[1]
    is_frag = bool(flags & FLAG_IS_FRAGMENT)
    out = {
        "version": prim[0],
        "flags": flags,
        "is_fragment": is_frag,
        "is_admin": bool(flags & FLAG_IS_ADMIN),
        "crc_type": prim[2],
        "dest": _eid_str(prim[3]),
        "source": _eid_str(prim[4]),
        "report_to": _eid_str(prim[5]),
        "ts_ms": prim[6][0],
        "seq": prim[6][1],
        "lifetime_ms": prim[7],
        "frag_offset": prim[8] if is_frag else None,
        "total_adu_len": prim[9] if is_frag else None,
        "ext_blocks": [],
        "payload": b"",
        "hop_count": None,
        "hop_limit": None,
        "bundle_age_ms": None,
        "previous_node": None,
    }
    if out["crc_type"] == CRC32C:
        tail = prim[-1]
        blk = cbor2.dumps(prim[:-1] + [b"\x00\x00\x00\x00"])
        out["primary_crc_ok"] = struct.pack(">I", crc32c(blk)) == tail
    else:
        out["primary_crc_ok"] = None
    for b in blocks[1:]:
        btype, data = b[0], b[4]  # [type, number, flags, crc type, data, (crc)]
        if btype == 1:
            out["payload"] = data
            continue
        out["ext_blocks"].append(btype)
        try:
            inner = cbor2.loads(data)
        except Exception:
            continue
        if btype == 6:
            out["previous_node"] = _eid_str(inner)
        elif btype == 7:
            out["bundle_age_ms"] = inner
        elif btype == 10:
            out["hop_limit"], out["hop_count"] = inner[0], inner[1]
    out["payload_len"] = len(out["payload"])
    return out
