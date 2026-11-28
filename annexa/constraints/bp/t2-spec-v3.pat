# T2 specification, version 3: the legal combined unit, a well-formed SNT2 product that
# is what this node reassembled (SHADOW_MATCH -1 means no copy to compare). Measure mode.
S(legal_unit) = B('unit', [SIZE >= 16 && MAGIC_OK == 1 && TYPE == 1 && DECLARED == ACTUAL && BODY_CRC_OK == 1
                           && SHADOW_MATCH != 0, 1]),
