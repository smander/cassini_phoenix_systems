# T1 rules, CFDP, version 2: the transfer as it grows. Attack patterns over the window of
# the transfer's last PDUs; each is anchored on the newest (LAST == 1).

# Two versions of the same octets were sent. The standard has the receiver discard the
# later one without looking (4.6.1.2.7 a); whichever came first is in the file.
P(repeated_data_differs) = B('storeSeg', [LAST == 1 && OVL_DIFF > 0, 1]),
# a segment that ends beyond the file size the Metadata or the EOF declared
P(segment_beyond_file_size) = B('storeSeg', [LAST == 1 && BEYOND == 1, 1]),
# a second Metadata PDU that is not the first one again: the receiver keeps the first and
# discards this one (4.6.1.2.4), so one of the two is not the sender's
P(metadata_changed) = B('metaPdu', [LAST == 1 && FIRST == 0 && SAME == 0, 1]),
# the checksum algorithm named by one Metadata PDU differs from the one named before
P(checksum_switched) = B('metaPdu', [t == CKSUM_TYPE, 1]) . B('*')* . B('metaPdu', [LAST == 1 && CKSUM_TYPE != t, 1]),
# a second EOF (No error) with another size or checksum
P(eof_changed) = B('eofPdu', [LAST == 1 && FIRST == 0 && SAME == 0, 1]),
# the Metadata and the EOF declare different file sizes
P(size_conflict) = B('eofPdu', [LAST == 1 && COND == 0 && META_SIZE >= 0 && SIZE != META_SIZE, 1])
                   + B('metaPdu', [LAST == 1 && EOF_SIZE >= 0 && SIZE != EOF_SIZE, 1]),
# the sender cancelled the transfer (an EOF with a condition other than No error ends it,
# 4.6.6.1.1): whatever comes after, the file is never delivered
P(transfer_cancelled) = B('eofPdu', [LAST == 1 && COND != 0, 1]),
# data already held lies beyond the size the EOF declares
P(data_beyond_eof) = B('eofPdu', [LAST == 1 && COND == 0 && MAX_END > SIZE, 1]),

# ---- added with the public reports (docs/cfdp-front-end.md section 12) ----

# a PDU of the transfer whose header differs from the transfer's first PDU: version, mode,
# CRC flag, large-file flag or the lengths of entity IDs and sequence number (4.6.1.2.2)
P(header_changed) = B('metaPdu', [LAST == 1 && HDR_SAME == 0, 1]) + B('storeSeg', [LAST == 1 && HDR_SAME == 0, 1])
                    + B('eofPdu', [LAST == 1 && HDR_SAME == 0, 1]),
# file data that came before the Metadata lies beyond the size the Metadata declares
P(data_beyond_metadata) = B('metaPdu', [LAST == 1 && FIRST == 1 && SIZE > 0 && MAX_END > SIZE, 1]),
# a combination: the Metadata switched a fault handler to "ignore", and now two versions of
# the same octets have arrived
P(faults_silenced_then_data_conflict) = B('storeSeg', [LAST == 1 && OVL_DIFF > 0 && FAULTS_IGNORED > 0, 1]),
