# T1 specification, CFDP, version 2: the legal transfer. Whatever came before, the newest
# PDU is a first (or identical) Metadata, a segment that agrees with everything held and
# stays inside the declared size, or a first (or identical) EOF whose size agrees.
S(legal_transfer) = B('*')*
    . ( B('metaPdu', [LAST == 1 && HDR_SAME == 1 && (FIRST == 1 || SAME == 1) && (EOF_SIZE < 0 || SIZE == EOF_SIZE)
                    && (FIRST == 0 || SIZE == 0 || MAX_END <= SIZE), 1])
      + B('storeSeg', [LAST == 1 && HDR_SAME == 1 && OVL_DIFF == 0 && BEYOND == 0, 1])
      + B('eofPdu', [LAST == 1 && HDR_SAME == 1 && (FIRST == 1 || SAME == 1) && (COND != 0 || ((META_SIZE < 0 || SIZE == META_SIZE) && MAX_END <= SIZE)), 1]) ),
