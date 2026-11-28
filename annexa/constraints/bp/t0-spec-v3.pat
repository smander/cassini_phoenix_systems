# T0 specification, version 3: the legal arriving part (Behavior Algebra S rule: the
# whole one-event behaviour must match). Catches a part that is off-plan, off-path, out
# of time or malformed in a way no pattern names yet. Starts in measure mode.
S(legal_part) = B('receiveFrag', [VERSION == 7 && F_RESV == 0 && CRC_OK != 0 && IN_WIN == 1 && PREV_CL == C_FROM
                                  && (PREV_BLK == 0 || PREV_BLK == PREV_CL) && REMAIN >= 0 && FUTURE <= SKEW_MS
                                  && (F_FRAG == 0 || (OFF >= 0 && OFF + LEN <= TOTAL && TOTAL <= MAX_TOTAL))
                                  && CBOR_CANON == 1 && TRAILING == 0 && N_PAYLOAD == 1 && PAYLOAD_LAST == 1, 1]),
