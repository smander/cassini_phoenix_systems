# T0 specification, Sentinel-1 packets, version 1: the legal packet. Starts in measure mode.
S(legal_packet) = B('receivePacket', [VERSION == 0 && TYPE == 0 && SHF == 1 && PID == 65 && PCAT == 12
                                      && SEQ_FLAGS == 3 && PDL >= 61 && LEN_MOD4 == 0 && SYNC_OK == 1 && WIDX <= 64
                                      && A_PRESENT != 0 && (A_PRESENT != 1 || (A_LEN == PDL + A_LEN_OFFSET && A_MISSING == 0)), 1]),
