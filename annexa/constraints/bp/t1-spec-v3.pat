# T1 specification, version 3: the legal partially combined set. Every arrival repeats
# the first one's total, destination and neighbour; the store view starts at the zero
# boundary and no stored fragment rewrites bytes already held. Starts in measure mode.
S(legal_set) = B('receiveFrag', [t == TOTAL && d == DST_NODE && p == PREV_CL, 1])
               . B('receiveFrag', [TOTAL == t && DST_NODE == d && PREV_CL == p, 1])*
               . B('storeFrag', [OFF == 0 && LEN == 0, 1]) . B('storeFrag', [OVL_DIFF == 0, 1])*,
