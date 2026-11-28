# T2 rules, Sentinel-1 packets, version 1: the combined units. ancBlock is the ancillary
# data set reassembled from up to 64 packets; unit is the complete file.

# the reassembled position or velocity is not that of the Sentinel-1 orbit
P(orbit_radius_implausible) = B('ancBlock', [PVT_OK == 1 && (R_KM < R_MIN_KM || R_KM > R_MAX_KM), 1]),
P(orbit_speed_implausible) = B('ancBlock', [PVT_OK == 1 && (V_MS < V_MIN_MS || V_MS > V_MAX_MS), 1]),
# the same data set (same time stamp) repeated with different position or velocity words
P(ancillary_word_rewritten) = B('ancBlock', [SAME_STAMP == 1 && PVT_DIFF > 0, 1]),
# a data set older than the one before
P(ancillary_time_went_back) = B('ancBlock', [STAMP_BACK == 1, 1]),

# a file with no packet in it
P(empty_file) = B('unit', [PACKETS == 0, 1]),
# bytes that are not packets: undecodable stretches, bytes skipped to find the next sync
# marker, or bytes left after the last packet
P(stream_desynchronised) = B('unit', [MALFORMED > 0 || SKIPPED > 0 || TRAILING > 0, 1]),
# the ground station annotated a different number of packets
P(packet_count_mismatch) = B('unit', [A_RECORDS >= 0 && A_RECORDS != PACKETS, 1]),
# the annotation file does not end on a record boundary (26 octets per packet)
P(annotation_partial_record) = B('unit', [A_STRAY > 0, 1]),
# the file against the checksums published for it (the product's manifest)
P(file_unknown) = B('unit', [KNOWN == 0, 1]),
P(file_size_bad) = B('unit', [KNOWN == 1 && SIZE_OK == 0, 1]),
P(file_checksum_bad) = B('unit', [KNOWN == 1 && MD5_OK == 0, 1]),
