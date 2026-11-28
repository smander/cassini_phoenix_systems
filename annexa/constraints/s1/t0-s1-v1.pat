# T0 rules, Sentinel-1 packets, version 1: one packet on arrival. Attack patterns over
# receivePacket (constraints/s1.sem). The fixed values are those of S1-IF-ASD-PL-0007
# Table 3.1-2 and section 3.2.2.1.

# not a Sentinel-1 SAR packet: version 0, telemetry, secondary header present, PID 65, PCAT 12
P(bad_packet_id) = B('receivePacket', [VERSION != 0 || TYPE != 0 || SHF != 1 || PID != 65 || PCAT != 12, 1]),
# SAR packets are never segmented
P(segmented_packet) = B('receivePacket', [SEQ_FLAGS != 3, 1]),
# the packet length is always a multiple of 4 octets
P(length_not_multiple_of_4) = B('receivePacket', [LEN_MOD4 != 0, 1]),
# the sync marker is one constant for the mission
P(sync_marker_bad) = B('receivePacket', [SYNC_OK == 0, 1]),
# a packet of another data take, mode or receive channel than this file is for
P(wrong_data_take) = B('receivePacket', [EXPECT_DTID >= 0 && DTID != EXPECT_DTID, 1]),
P(wrong_mode) = B('receivePacket', [EXPECT_ECC >= 0 && ECC != EXPECT_ECC, 1]),
P(wrong_channel) = B('receivePacket', [EXPECT_RXCH >= 0 && RX_CH != EXPECT_RXCH, 1]),
# the ancillary word index runs 0 to 64
P(word_index_out_of_range) = B('receivePacket', [WIDX > 64, 1]),
# the ground station's record disagrees with the packet, or reports missing transfer frames
P(annotation_missing) = B('receivePacket', [A_PRESENT == 0, 1]),
P(annotation_length_mismatch) = B('receivePacket', [A_PRESENT == 1 && A_LEN != PDL + A_LEN_OFFSET, 1]),
P(frames_missing) = B('receivePacket', [A_PRESENT == 1 && A_MISSING > 0, 1]),
