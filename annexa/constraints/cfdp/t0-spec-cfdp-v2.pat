# T0 specification, CFDP, version 2: the legal PDU. Starts in measure mode.
S(legal_pdu) = B('receivePdu', [VERSION <= 1 && BODY_OK == 1 && LATE == 0 && TRAILING == 0
                                && (TYPE == 1 || DIRECTIVE == 4 || DIRECTIVE == 5 || DIRECTIVE == 6 || DIRECTIVE == 7
                                    || DIRECTIVE == 8 || DIRECTIVE == 9 || DIRECTIVE == 12)
                                && (EXPECT_SRC < 0 || SRC == EXPECT_SRC) && (EXPECT_DST < 0 || DST == EXPECT_DST)
                                && (TYPE == 0 || (LEN <= MAX_SEGMENT && OFF + LEN <= MAX_FILE))
                                && (DIRECTIVE != 7 || CKSUM_TYPE != 15 || ALLOW_NULL_CHECKSUM != 0)
                                && (DIRECTIVE != 7 || CKSUM_TYPE == 0 || CKSUM_TYPE == 2 || CKSUM_TYPE == 15)
                                && (DIRECTIVE != 7 || REQUIRE_CHECKSUM < 0 || CKSUM_TYPE == 15 || CKSUM_TYPE == REQUIRE_CHECKSUM)
                                && NOT_HELD == 0
                                && TLV_OK == 1 && TLV_BAD == 0 && TLV_N <= MAX_OPTIONS && DST_PARENT == 0 && NAME_CTRL == 0
                                && (DST_ABSOLUTE == 0 || ALLOW_ABSOLUTE_DESTINATION != 0)
                                && (FILESTORE_REQ == 0 || ALLOW_FILESTORE_REQUESTS != 0)
                                && (FAULT_OVERRIDE == 0 || ALLOW_FAULT_OVERRIDE != 0)
                                && (RESERVED_MSG == 0 || ALLOW_PROXY_OPERATIONS != 0)
                                && NAK_OK == 1 && REPEATS <= MAX_REPEATS
                                && (CLASS1_ONLY == 0 || (MODE == 1 && DIRECTION == 0 && (TYPE == 1 || DIRECTIVE == 4 || DIRECTIVE == 7))), 1]),
