# T1 specification, Sentinel-1 packets, version 1: the legal stream. Whatever came before,
# the newest packet is the first of the file or the direct successor of the stream so far,
# in the same data take and configuration. Starts in measure mode. The PRI count is left
# out: it is broken in normal operation (section 3.2.4.2).
S(legal_stream) = B('storePacket')*
                  . B('storePacket', [LAST == 1 && (FIRST == 1 || (DUP == 0 && OLDER == 0 && D_SPCT == 1 && D_SEQ == 1
                                      && D_TIME_US >= 0 && D_TIME_US <= MAX_DT_US
                                      && SAME_DTID == 1 && SAME_ECC == 1 && SAME_ICID == 1 && SAME_RXCH == 1)), 1]),
