# T1 rules, Sentinel-1 packets, version 1: the stream as it grows. Attack patterns over
# the window of the last stored packets (storePacket, constraints/s1.sem); each rule is
# anchored on the newest packet (LAST == 1), so a finding is reported once.

# ESA's own anomaly rule (section 3.2.4.1): the space packet count jumps; LOST packets missing
P(packets_lost) = B('storePacket', [LAST == 1 && FIRST == 0 && DUP == 0 && OLDER == 0 && D_SPCT > 1, 1]),
# the same packet again
P(duplicate_packet) = B('storePacket', [LAST == 1 && DUP == 1, 1]),
# two neighbours swapped: the stream jumps one ahead, then the skipped packet arrives
P(swapped_pair) = B('storePacket', [OLDER == 0 && DUP == 0 && D_SPCT == 2, 1])
                  . B('storePacket', [LAST == 1 && OLDER == 1 && DUP == 0 && D_SPCT == 0 - 1, 1]),
# an older packet that is neither a recent duplicate nor a swapped neighbour: a replay
P(older_packet) = B('storePacket', [LAST == 1 && OLDER == 1 && DUP == 0 && D_SPCT < 0 - 1, 1]),
# the two counters of one packet step disagree (the 14-bit sequence count wraps, the 32-bit one does not)
P(counters_disagree) = B('storePacket', [LAST == 1 && FIRST == 0 && DUP == 0 && OLDER == 0
                                         && D_SEQ != D_SPCT % 16384, 1]),
# packet time goes back, or jumps further than a data take allows
P(time_went_back) = B('storePacket', [LAST == 1 && FIRST == 0 && DUP == 0 && OLDER == 0 && D_TIME_US < 0, 1]),
P(time_jump) = B('storePacket', [LAST == 1 && FIRST == 0 && DUP == 0 && OLDER == 0 && D_TIME_US > MAX_DT_US, 1]),
# values that are constant in a data take change
P(data_take_changed) = B('storePacket', [LAST == 1 && SAME_DTID == 0, 1]),
P(configuration_changed) = B('storePacket', [LAST == 1 && (SAME_ECC == 0 || SAME_ICID == 0 || SAME_RXCH == 0), 1]),
# the ancillary word index goes 1, 2, ... 64, 1, ...; a refresh of the data restarts it at 1
# from any position, directly or after packets with index 0 (seen in a downloaded product:
# 24 refreshes with index 0 first, 9 without). Any other step is out of order.
P(word_index_broken) = B('storePacket', [LAST == 1 && FIRST == 0 && DUP == 0 && OLDER == 0 && D_SPCT == 1
                                         && WIDX != 0 && WIDX != 1 && WIDX != PREV_WIDX + 1, 1]),
