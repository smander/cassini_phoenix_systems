# T2 specification, Sentinel-1 packets, version 1: the legal combined unit. Either an
# ancillary data set that fits the orbit and repeats unchanged, or a non-empty file made only of
# packets, as many as were annotated, with the published size and MD5 when one is known.
S(legal_unit) = B('ancBlock', [PVT_OK == 0 || (R_KM >= R_MIN_KM && R_KM <= R_MAX_KM && V_MS >= V_MIN_MS && V_MS <= V_MAX_MS
                               && (SAME_STAMP != 1 || PVT_DIFF == 0) && STAMP_BACK != 1), 1])
                + B('unit', [PACKETS > 0 && MALFORMED == 0 && SKIPPED == 0 && TRAILING == 0 && A_STRAY == 0
                             && (A_RECORDS < 0 || A_RECORDS == PACKETS)
                             && KNOWN != 0 && (KNOWN != 1 || (SIZE_OK == 1 && MD5_OK == 1)), 1]),
