# T2 specification, CFDP, version 2: the legal file. Complete, its checksum verified (so not
# the null checksum and not a type the gate cannot compute), no octet sent in two
# versions, its content accepted, and the published size and MD5 when one is known.
S(legal_file) = B('file', [COMPLETE == 1 && CKSUM_OK == 1 && DIFF_BYTES == 0 && CONTENT_OK != 0
                           && KNOWN != 0 && (KNOWN != 1 || (SIZE_OK == 1 && MD5_OK == 1)), 1]),
