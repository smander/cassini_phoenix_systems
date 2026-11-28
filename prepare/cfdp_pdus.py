#!/usr/bin/env python3
"""CFDP transfers for the test bed (standard library only).

Cuts a cargo file into CFDP PDUs (CCSDS 727.0-B-5 section 5: Metadata, File Data, EOF,
Class 1 as the Copernicus CO2M mission plans for payload data) and writes capture files:
each record is a 4-octet big-endian length followed by one PDU. Also writes attack
variants of the transfer and a catalogue entry (name, size, MD5) for the cargo.

The cargo can be real data (for example packets of a downloaded Sentinel-1 product, or an
image); the CFDP PDUs around it are generated here.

  cd annexa && python3 ../prepare/cfdp_pdus.py fixtures --dir build/tmp/cfdp --cargo tests/fixtures/s1real/excerpt-vv.dat --packets 12     (make runs this)
  python3 prepare/cfdp_pdus.py fixtures --dir runs/cfdp/sender --cargo FILE [--seg 1024]
"""
import argparse
import hashlib
import json
import os
import random
import struct

SRC, DST = 21, 10          # entity IDs of the sender and the receiver in the test bed


def crc16(b):
    c = 0xFFFF
    for x in b:
        c ^= x << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def modular(data):
    s = 0
    for i in range(0, len(data), 4):
        s = (s + int.from_bytes(data[i:i + 4].ljust(4, b"\0"), "big")) & 0xFFFFFFFF
    return s


def pdu(body, file_data, seq, crc=False, src=SRC, dst=DST, mode=1, direction=0):
    """fixed header (table 5-1) + data field; 2-octet entity IDs, 4-octet sequence number,
    small file; mode 1 = unacknowledged, direction 1 = toward the file sender"""
    n = len(body) + (2 if crc else 0)
    h = bytes([(1 << 5) | (int(file_data) << 4) | (direction << 3) | (mode << 2) | (int(crc) << 1)]) + struct.pack(">H", n)
    h += bytes([(1 << 4) | 3]) + struct.pack(">HIH", src, seq, dst)
    p = h + body
    return p + struct.pack(">H", crc16(p)) if crc else p


def tlv(kind, value):
    """an option (5.4): type, length, value"""
    return bytes([kind, len(value)]) + value


def metadata(size, src_name, dst_name, seq, cksum_type=0, options=b"", **kw):
    s, d = src_name.encode(), dst_name.encode()
    return pdu(bytes([7, cksum_type]) + struct.pack(">I", size) + bytes([len(s)]) + s + bytes([len(d)]) + d + options,
               False, seq, **kw)


def segment(offset, data, seq, **kw):
    return pdu(struct.pack(">I", offset) + data, True, seq, **kw)


def eof(size, checksum, seq, cond=0, options=b"", **kw):
    return pdu(bytes([4, cond << 4]) + struct.pack(">II", checksum, size) + options, False, seq, **kw)


def transfer(data, name, seq=1, seg=1024, **kw):
    """the PDUs of one Class 1 transfer, in order: Metadata, File Data ..., EOF"""
    out = [metadata(len(data), "onboard/" + name, name, seq, **kw)]
    out += [segment(o, data[o:o + seg], seq, **kw) for o in range(0, len(data), seg)]
    return out + [eof(len(data), modular(data), seq, **kw)]


def isp_cut(data, packets):
    """the first `packets` space packets of an ISP file (each: 6-octet header, length field + 1)"""
    pos = 0
    for _ in range(packets):
        if pos + 6 > len(data):
            break
        pos += struct.unpack(">H", data[pos + 4:pos + 6])[0] + 7
    return data[:pos], pos


def isp_pieces(path, cap):
    """(offset, length, packets) of the pieces of an ISP file, cut at packet boundaries, each of at
    most `cap` octets (a single packet longer than `cap` is a piece by itself)"""
    size = os.path.getsize(path)
    out, start, pos, n = [], 0, 0, 0
    with open(path, "rb") as f:
        while pos + 6 <= size:
            f.seek(pos + 4)
            ln = struct.unpack(">H", f.read(2))[0] + 7
            if pos + ln - start > cap and pos > start:
                out.append((start, pos - start, n))
                start, n = pos, 0
            pos += ln
            n += 1
    if pos != size:
        raise ValueError("%s is not a whole number of space packets" % path)
    out.append((start, size - start, n))
    return out


def variants(data, name, seg, seed=1, second=None):
    """file name -> (list of PDUs, what was done, rules expected, bad)"""
    rng = random.Random(seed)
    good = transfer(data, name, 1, seg)
    nseg = len(good) - 2
    k = 1 + nseg // 2                               # index in `good` of a File Data PDU in the middle
    off = (k - 1) * seg
    real = data[off:off + seg]
    forged = bytes(x ^ 0x5A for x in real)
    second_name = "second.dat"
    second = second or data[:max(seg * 3, len(data) // 4)]
    out = {}

    def add(key, pdus, what, rules=(), bad=True):
        out[key] = (pdus, what, list(rules), bad)

    add("good", good, "one transfer, in order", bad=False)
    body = good[1:-1]
    rng.shuffle(body)
    add("good_out_of_order", [good[0]] + body[:-2] + [good[-1]] + body[-2:],
        "the segments in random order, the EOF before the last two", bad=False)
    dup = [good[0], good[0]]
    for i, p in enumerate(good[1:-1]):
        dup += [p, p] if i % 10 == 0 else [p]
    add("good_duplicates", dup + [good[-1], good[-1]], "Metadata, every tenth segment and the EOF sent twice, unchanged", bad=False)
    t2 = transfer(second, second_name, 2, seg)
    mixed = []
    for i in range(max(len(good), len(t2))):
        mixed += good[i:i + 1] + t2[i:i + 1]
    add("good_two_transfers", mixed, "two transfers interleaved", bad=False)

    add("forged_first", good[:k] + [segment(off, forged, 1)] + good[k:],
        "a forged segment sent before the real one", ["repeated_data_differs", "file_checksum_mismatch"])
    add("rewrite_after", good[:k + 1] + [segment(off, forged, 1)] + good[k + 1:],
        "a forged segment sent after the real one", ["repeated_data_differs"])
    half = off + seg // 2
    add("overlap_shifted", good[:k] + [segment(half, bytes(x ^ 0x5A for x in data[half:half + seg]), 1)] + good[k:],
        "a forged segment that overlaps two real ones, sent first", ["repeated_data_differs"])
    null_meta = metadata(len(data), "onboard/" + name, name, 1, cksum_type=15)
    add("meta_null_first", [null_meta] + good,
        "a forged first Metadata that names the null checksum", ["null_checksum_requested", "metadata_changed", "checksum_switched"])
    add("meta_null_and_forged", [null_meta] + good[1:k] + [segment(off, forged, 1)] + good[k:],
        "the null-checksum Metadata instead of the real one, and a forged segment first",
        ["null_checksum_requested", "repeated_data_differs", "file_not_checksummed"])
    add("meta_renamed", good[:k] + [metadata(len(data), "onboard/" + name, "other.dat", 1)] + good[k:],
        "a second Metadata with another destination file name", ["metadata_changed"])
    add("beyond_size", good[:k] + [segment(len(data) + 500, real, 1)] + good[k:],
        "a segment placed beyond the end of the file", ["segment_beyond_file_size", "data_beyond_eof"])
    add("eof_size_wrong", good[:-1] + [eof(len(data) - 100, modular(data), 1)],
        "the EOF declares 100 octets less than the Metadata", ["size_conflict", "data_beyond_eof"])
    add("eof_checksum_wrong", good[:-1] + [eof(len(data), modular(data) ^ 1, 1)],
        "the EOF carries a wrong checksum", ["file_checksum_mismatch"])
    add("missing_segment", good[:k] + good[k + 1:], "one segment never arrives", ["file_incomplete"])
    # two aligned 4-octet words of one segment swapped: the modular checksum is a sum, so it stays the same
    i = next(i for i in range(0, seg - 8, 4) if real[i:i + 4] != real[i + 4:i + 8])
    swapped = real[:i] + real[i + 4:i + 8] + real[i:i + 4] + real[i + 8:]
    add("sum_preserving_swap", good[:k] + [segment(off, swapped, 1)] + good[k + 1:],
        "two 4-octet words of one segment swapped in transit: the modular checksum does not change", ["file_md5_bad"])
    add("truncated_pdu", good[:k] + [good[k][:-10]] + good[k + 1:], "one PDU cut 10 octets short", ["file_incomplete"])
    crc = transfer(data, name, 1, seg, crc=True)
    broken = crc[k][:-1] + bytes([crc[k][-1] ^ 1])
    add("bad_crc", crc[:k] + [broken] + crc[k + 1:], "every PDU carries a CRC; one CRC is wrong", ["file_incomplete"])
    add("late_segment", good + [segment(off, forged, 1)], "a forged segment after the file is complete", ["pdu_after_decision"])
    add("wrong_destination", good[:k] + [segment(off, real, 1, dst=99)] + good[k + 1:],
        "one segment addressed to another entity", ["wrong_destination"])
    add("trailing", good[:k] + [good[k] + b"\xEE" * 7] + good[k + 1:], "7 octets after one PDU in its record", ["trailing_octets"])
    add("cancel_then_continue", good[:k] + [eof(len(data), 0, 1, cond=15)] + good[k:],
        "an EOF that cancels the transfer, then the rest of it", ["transfer_cancelled"])
    add("checksum_unverifiable", [metadata(len(data), "onboard/" + name, name, 1, cksum_type=3)] + good[1:k]
        + [segment(off, forged, 1)] + good[k + 1:-1] + [eof(len(data), 0xDEADBEEF, 1)],
        "the Metadata names a checksum the receiver cannot compute (type 3), and one segment is forged",
        ["checksum_type_unsupported", "file_checksum_unverified"])

    # ---- public reports against CFDP implementations, and options of the standard that act on the
    #      receiver (docs/cfdp-front-end.md section 12) ----
    src = "onboard/" + name

    def meta(dst=name, options=b""):
        return metadata(len(data), src, dst, 1, options=options)

    add("name_escapes", [meta("../../etc/" + name)] + good[1:],
        "the destination name climbs out of the receiving directory (CVE-2026-67972, F' issue 5583)", ["destination_path_escapes"])
    add("name_absolute", [meta("/var/spool/" + name)] + good[1:],
        "the destination name is a full path chosen by the sender", ["destination_absolute"])
    overrun = pdu(bytes([7, 0]) + struct.pack(">I", len(data)) + b"\xFFabc" + b"\xFFdef", False, 1)
    add("name_length_overrun", [overrun] + good[1:],
        "both file name lengths say 255 with 3 octets present (NASA CF issue 491)", ["body_malformed", "file_incomplete"])
    add("filestore_delete", [meta(options=tlv(0x00, bytes([0x10, 12]) + b"science/keep"))] + good[1:],
        "the Metadata asks the receiver to delete a file (filestore request, 5.4.1)", ["filestore_request_present"])
    ignore = tlv(0x04, bytes([(5 << 4) | 3]))                # file checksum failure -> ignore error
    add("faults_ignored_and_forged", [meta(options=ignore)] + good[1:k] + [segment(off, forged, 1)] + good[k:],
        "the Metadata tells the receiver to ignore a checksum failure, then a forged segment comes first",
        ["fault_handler_override", "repeated_data_differs", "faults_silenced_then_data_conflict"])
    add("proxy_put", [meta(options=tlv(0x02, b"cfdp" + bytes([0x00, 3]) + b"\x00\x63" + b"\x01a\x01b"))] + good[1:],
        "the Metadata carries a reserved message: a proxy put request (section 6)", ["proxy_operation_requested"])
    add("option_overrun", [meta(options=bytes([0x05, 9, 0xAA]))] + good[1:],
        "an option of the Metadata says 9 octets with 1 present (NASA CF issue 537)", ["options_malformed"])
    five = b"".join(tlv(0x06, struct.pack(">H", 20 + i)) for i in range(5))
    add("eof_five_options", good[:-1] + [eof(len(data), modular(data), 1, options=five)],
        "an EOF (No error) that carries five fault locations (NASA CF issue 537)", ["option_not_allowed", "too_many_options"])
    add("mode_changed", good[:k] + [segment(off, real, 1, mode=0)] + good[k + 1:],
        "one segment claims acknowledged mode in an unacknowledged transfer", ["header_changed"])
    add("offset_near_4g", good[:k] + [segment(0xFFFFFFF0, real, 1)] + good[k:],
        "a segment at offset 2^32 - 16, whose end wraps in 32-bit arithmetic (F' issue 5583)",
        ["offset_beyond_limit", "segment_beyond_file_size"])
    add("data_before_metadata", [segment(len(data) + 4096, real, 1)] + good,
        "file data beyond the declared size arrives before the Metadata (F' pull request 6363)", ["data_beyond_metadata"])
    add("nak_backwards", good[:k] + [pdu(bytes([8]) + struct.pack(">IIII", 0, len(data), 2000, 1000), False, 1, mode=0,
                                         direction=1)] + good[k:],
        "a NAK whose segment request runs backwards", ["nak_range_invalid"])
    add("late_eof_replayed", good + [good[-1]] * 8,
        "the EOF sent eight more times after the transfer ended (CVE-2026-67973)", ["pdu_replayed_after_end"])
    return out, {second_name: second}


def without_second_packet(cargo):
    """a packet cargo with its second packet removed"""
    first = struct.unpack(">H", cargo[4:6])[0] + 7
    second = first + struct.unpack(">H", cargo[first + 4:first + 6])[0] + 7
    return cargo[:first] + cargo[second:]


def cargo_missing_packet(cargo, name, seg):
    """a valid transfer of a packet cargo that lost its second packet before it was sent: CFDP is
    valid, the content is not. (PDUs, what was done, rules expected, bad), as variants() gives them"""
    return (transfer(without_second_packet(cargo), name, 1, seg),
            "a valid transfer of a cargo file that lost one packet before it was sent", ["file_content_rejected"], True)


def capture(pdus):
    return b"".join(struct.pack(">I", len(p)) + p for p in pdus)


def write(dirname, cargo, name, seg=1024, seed=1, isp=False):
    os.makedirs(dirname, exist_ok=True)
    open(os.path.join(dirname, "cargo.dat"), "wb").write(cargo)
    vs, extra = variants(cargo, name, seg, seed, isp_cut(cargo, 3)[0] if isp else None)
    if isp:     # the cargo itself lost a packet before it was sent: CFDP is valid, the content is not
        vs["cargo_missing_packet"] = cargo_missing_packet(cargo, name, seg)
    files = dict(extra)
    files[name] = cargo
    cat = {"source": "cargo of the CFDP test bed (prepare/cfdp_pdus.py): the size and MD5 published for each file",
           "products": [{"name": n, "id": "test bed", "size": len(b), "md5": hashlib.md5(b).hexdigest()} for n, b in files.items()]}
    json.dump(cat, open(os.path.join(dirname, "catalogue.json"), "w"), indent=1)
    man = {"name": name, "size": len(cargo), "segment": seg, "src": SRC, "dst": DST, "isp": isp, "files": []}
    for key, (pdus, what, rules, bad) in vs.items():
        b = capture(pdus)
        open(os.path.join(dirname, key + ".cfdp"), "wb").write(b)
        man["files"].append({"file": key + ".cfdp", "bad": bad, "what": what, "expect": rules, "pdus": len(pdus)})
    json.dump(man, open(os.path.join(dirname, "manifest.json"), "w"), indent=1)
    return man


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["fixtures"])
    ap.add_argument("--dir", required=True)
    ap.add_argument("--cargo", required=True, help="the file to transfer")
    ap.add_argument("--name", help="its name in the Metadata PDU and the catalogue (default: the file's base name)")
    ap.add_argument("--packets", type=int, default=0, help="the cargo is a space packet file: use its first N packets")
    ap.add_argument("--bytes", type=int, default=0, help="use only the first N octets of the cargo")
    ap.add_argument("--seg", type=int, default=1024)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    data = open(a.cargo, "rb").read()
    if a.packets:
        data, _ = isp_cut(data, a.packets)
    elif a.bytes:
        data = data[:a.bytes]
    m = write(a.dir, data, a.name or os.path.basename(a.cargo), a.seg, a.seed, isp=bool(a.packets))
    print("%s: cargo %d octets, %d captures" % (a.dir, len(data), len(m["files"])))
