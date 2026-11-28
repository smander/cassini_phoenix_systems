"""The packet inspector of the log: the Sentinel-1 instrument packets of a file the ground received, decoded, and
compared octet by octet with the original piece of the product (standard library only).

Field offsets follow annexa/src/ccsds/s1pkt.c (s1pkt_decode), as neuro_features.py does.

  spans, whole = index(data)                 # [(start, end)] of each packet, and whether the file parsed to its end
  fields(packet)                             # the header, decoded
  inspect(received, original, at=[...])      # the packets asked for, plus those that differ from the original
"""
import s1packets

SYNC = 0x352EF853
HDR = 68                    # primary + secondary header
WINDOW = 64                 # octets of a changed packet shown around its first change
MAX_CHANGED = 20            # packets that differ, listed at most
MAX_CHANGES = 64            # changed octets of one packet listed at most


def _be(b, o, n):
    return int.from_bytes(b[o:o + n], "big")


def index(data):
    """([(start, end)] of every packet, True when the data parses to its end): a packet needs its sync marker and a
    data length that fits"""
    spans, pos, n = [], 0, len(data)
    while pos < n:
        if pos + HDR > n:
            return spans, False
        pdl = _be(data, pos + 4, 2)
        if _be(data, pos + 12, 4) != SYNC or pdl < 61 or pos + pdl + 7 > n:
            return spans, False
        spans.append((pos, pos + pdl + 7))
        pos += pdl + 7
    return spans, True


def fields(p):
    """the header of one packet, decoded"""
    return {"seq_count": _be(p, 2, 2) & 0x3FFF, "length": len(p), "time": s1packets.utc(p),
            "data_take": _be(p, 16, 4), "ecc": p[20], "word_index": p[26], "word": _be(p, 27, 2),
            "space_packet_count": _be(p, 29, 4), "pri_count": _be(p, 33, 4), "baq_mode": p[37] & 0x1F,
            "rank": p[49] & 0x1F, "pri": _be(p, 50, 3), "swst": _be(p, 53, 3), "swl": _be(p, 56, 3),
            "signal_type": p[63] >> 4, "swath": p[64], "nq": _be(p, 65, 2)}


def _changes(rp, op):
    out = []
    for i in range(min(len(rp), len(op))):
        if rp[i] != op[i]:
            out.append({"offset": i, "received": rp[i], "original": op[i]})
            if len(out) >= MAX_CHANGES:
                break
    return out


def inspect(received, original=None, at=()):
    """{"total", "whole", "compared" (an original was given), "changed": [indexes of packets that differ from the
    original, at most MAX_CHANGED], "packets": [{"index", "offset", "why": ["changed"|"asked"], "fields", "header":
    its HDR octets, "changes": [{"offset", "received", "original"}] or None uncompared, "window": {"start",
    "received", "original"} around the first change, or None}]}: the packets asked for (indexes in the file) and
    those that changed, in that order of first appearance"""
    spans, whole = index(received)
    ospans = index(original)[0] if original is not None else []
    changed = []
    if original is not None:
        for i, (s, e) in enumerate(spans):
            if i >= len(ospans) or received[s:e] != original[ospans[i][0]:ospans[i][1]]:
                changed.append(i)
                if len(changed) >= MAX_CHANGED:
                    break
    wanted = []
    for i in list(changed) + [int(x) for x in at]:
        if 0 <= i < len(spans) and i not in wanted:
            wanted.append(i)
    out = []
    for i in wanted:
        s, e = spans[i]
        p = received[s:e]
        why = (["changed"] if i in changed else []) + (["asked"] if i in [int(x) for x in at] else [])
        item = {"index": i, "offset": s, "why": why, "fields": fields(p), "header": list(p[:HDR]),
                "changes": None, "window": None}
        if original is not None and i < len(ospans):
            op = original[ospans[i][0]:ospans[i][1]]
            item["changes"] = _changes(p, op)
            if item["changes"]:
                w0 = max(0, item["changes"][0]["offset"] - 16)
                w1 = min(len(p), w0 + WINDOW)
                item["window"] = {"start": w0, "received": list(p[w0:w1]), "original": list(op[w0:w1])}
        out.append(item)
    return {"total": len(spans), "whole": whole, "compared": original is not None, "changed": changed, "packets": out}
