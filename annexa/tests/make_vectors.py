"""Test vectors for the C BPv7 decoder (tests/test_bp7.c), made with tests/tools/bp7.py.
Run in a node container (it needs cbor2):  python3 tests/make_vectors.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools"))
import bp7  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "vectors")
DST, SRC = bp7.ipn(3, 1), bp7.ipn(1, 1)
TS, LIFE = 848178596399, 3600000
PAY = bytes(range(256)) * 2   # 512 bytes
ASB = [[1], 1, 0, bp7.ipn(1, 0), [[1, b"\x00" * 32]]]   # skeleton security block, dummy result


def frag(**kw):
    return bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY, frag=(512, 4016), **kw)


VECTORS = {
    "prev1_age1234_hop5of7": frag(ext=[(6, bp7.ipn(1, 0), 0), (7, 1234, 0), (10, [5, 7], 0)]),
    "bib_on_frag": frag(ext=[(11, ASB, 0)]),
    "bcb": frag(ext=[(12, ASB, 0)]),
    "badcrc": frag(corrupt_crc=True),
    "nocrc": frag(crc_type=bp7.CRC_NONE),
    "crc16": frag(crc_type=bp7.CRC16),
    "nofrag": bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY),
    "admin_frag": frag(flags_or=bp7.FLAG_IS_ADMIN),
    "resv_flag": frag(flags_or=0x800000),
    "report_flags": frag(flags_or=0x4000 | 0x20000, report_to=bp7.ipn(3, 0)),
    "created0_noage": bp7.encode_bundle(DST, SRC, 0, 7, LIFE, PAY, frag=(0, 4016)),
    # wave 2: block layout, block CRCs, security block structure, encoding
    "dup_blknum": frag(ext=[(7, 5, 0), (10, [9, 1], 0, {"number": 2})]),
    "two_payloads": frag(ext=[(1, b"extra", 0)]),
    "payload_not_last": frag(after_payload=[(7, 5, 0)]),
    "payload_blknum_3": bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY, frag=(512, 4016)).replace(b"\x85\x01\x01\x00\x00", b"\x85\x01\x03\x00\x00"),
    "unknown_delete": frag(ext=[(200, 1, 0x04)]),
    "unknown_keep": frag(ext=[(201, 1, 0x00)]),
    "blk_crc_bad": frag(ext=[(7, 5, 0, {"crc": 2, "corrupt_crc": True})]),
    "blk_crc_ok": frag(ext=[(7, 5, 0, {"crc": 2}), (10, [9, 1], 0, {"crc": 1})]),
    "nonrepl_late": frag(ext=[(193, 1, 0x00), (6, bp7.ipn(1, 0), 0)]),
    "repl_late": frag(ext=[(193, 1, 0x01)]),
    "bib_bad_target": bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY, ext=[(11, [[9], 1, 0, bp7.ipn(1, 0), [[1, b"\x00"]]], 0)]),
    "bcb_on_primary": bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY, ext=[(12, [[0], 2, 0, bp7.ipn(1, 0), [[1, b"\x00"]]], 0)]),
    "bib_on_bcb": bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY, ext=[(12, [[1], 2, 0, bp7.ipn(1, 0), [[1, b"\x00"]]], 0),
                                                                     (11, [[2], 1, 0, bp7.ipn(1, 0), [[1, b"\x00"]]], 0)]),
    "bib_on_payload": bp7.encode_bundle(DST, SRC, TS, 7, LIFE, PAY, ext=[(11, [[1], 1, 0, bp7.ipn(1, 0), [[1, b"\x00"]]], 0)]),
    "trailing3": frag(trailing=b"\xaa\xbb\xcc"),
    "noncanon": bp7.noncanonical(frag()),
    "version6": frag().replace(b"\x9f\x8b\x07", b"\x9f\x8b\x06", 1),
}

os.makedirs(OUT, exist_ok=True)
for name, raw in VECTORS.items():
    with open(os.path.join(OUT, name + ".bin"), "wb") as f:
        f.write(raw)
print("wrote %d vectors to %s" % (len(VECTORS), OUT))
