# T2 rules, CFDP, version 2: the reassembled file.

# the transfer ended and octets of the file are still missing
P(file_incomplete) = B('file', [COMPLETE == 0, 1]),
# the gate's own checksum over the file differs from the EOF's (4.6.1.2.8)
P(file_checksum_mismatch) = B('file', [COMPLETE == 1 && CKSUM_OK == 0, 1]),
# the transfer named a checksum the gate could not verify
P(file_checksum_unverified) = B('file', [COMPLETE == 1 && CKSUM_OK == -1 && CKSUM_TYPE != 15, 1]),
# the transfer ran with the null checksum: nothing in CFDP protects this file
P(file_not_checksummed) = B('file', [COMPLETE == 1 && CKSUM_TYPE == 15, 1]),
# the content check (the packets inside, annexa-node s1) found something
P(file_content_rejected) = B('file', [CONTENT_OK == 0, 1]),
# the file against the size and MD5 published for it
P(file_unknown) = B('file', [KNOWN == 0, 1]),
P(file_size_bad) = B('file', [KNOWN == 1 && SIZE_OK == 0, 1]),
P(file_md5_bad) = B('file', [KNOWN == 1 && MD5_OK == 0, 1]),
