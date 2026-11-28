# T0 rules, CFDP, version 2: one PDU on arrival (receivePdu, constraints/cfdp.sem).

# the protocol version: 0 (727.0-B-4) or 1 (727.0-B-5)
P(bad_version) = B('receivePdu', [VERSION > 1, 1]),
# a File Directive whose code table 5-4 reserves
P(unknown_directive) = B('receivePdu', [TYPE == 0 && DIRECTIVE != 4 && DIRECTIVE != 5 && DIRECTIVE != 6 && DIRECTIVE != 7
                                        && DIRECTIVE != 8 && DIRECTIVE != 9 && DIRECTIVE != 12, 1]),
# the data field is too short for the fields its type must hold
P(body_malformed) = B('receivePdu', [BODY_OK == 0, 1]),
# not from the entity, or not for the entity, this gate is set up for
P(wrong_source) = B('receivePdu', [EXPECT_SRC >= 0 && SRC != EXPECT_SRC, 1]),
P(wrong_destination) = B('receivePdu', [EXPECT_DST >= 0 && DST != EXPECT_DST, 1]),
# a Metadata PDU that asks the receiver to use the null checksum (4.2.2.4): with it the file
# is "deemed Complete" unchecked (4.6.1.2.8 c)
P(null_checksum_requested) = B('receivePdu', [DIRECTIVE == 7 && CKSUM_TYPE == 15 && ALLOW_NULL_CHECKSUM == 0, 1]),
# a Metadata PDU that names a checksum this gate cannot verify (it verifies 0, modular, and
# 2, CRC32C); a receiver without the algorithm uses the null checksum (4.2.2.8.2)
P(checksum_type_unsupported) = B('receivePdu', [DIRECTIVE == 7 && BODY_OK == 1 && CKSUM_TYPE != 0 && CKSUM_TYPE != 2 && CKSUM_TYPE != 15, 1]),
# a Metadata PDU that names another checksum than the one this link is set up for
P(checksum_type_not_allowed) = B('receivePdu', [DIRECTIVE == 7 && BODY_OK == 1 && REQUIRE_CHECKSUM >= 0 && CKSUM_TYPE != 15
                                                && CKSUM_TYPE != REQUIRE_CHECKSUM, 1]),
# more than the gate is set up to hold
P(segment_too_large) = B('receivePdu', [TYPE == 1 && LEN > MAX_SEGMENT, 1]),
P(offset_beyond_limit) = B('receivePdu', [TYPE == 1 && OFF + LEN > MAX_FILE, 1]),
P(file_too_large) = B('receivePdu', [(DIRECTIVE == 7 || DIRECTIVE == 4) && FILE_SIZE > MAX_FILE, 1]),
# a PDU for a transfer that is already decided
P(pdu_after_decision) = B('receivePdu', [LATE == 1, 1]),
# a PDU of a transfer the gate could not hold (every slot was in use): it is never delivered
P(transfer_not_held) = B('receivePdu', [NOT_HELD == 1, 1]),
# octets after the PDU in the same record
P(trailing_octets) = B('receivePdu', [TRAILING > 0, 1]),

# ---- what a sender can ask of the receiver, and what public reports show receivers get wrong ----
# (docs/cfdp-front-end.md section 12 names the report behind each rule)

# the destination name climbs out of the receiving directory ("..")
P(destination_path_escapes) = B('receivePdu', [DIRECTIVE == 7 && DST_PARENT == 1, 1]),
# the destination name is a full path chosen by the sender
P(destination_absolute) = B('receivePdu', [DIRECTIVE == 7 && DST_ABSOLUTE == 1 && ALLOW_ABSOLUTE_DESTINATION == 0, 1]),
# a zero octet, a control octet or a backslash in a file name
P(name_has_control_octets) = B('receivePdu', [DIRECTIVE == 7 && NAME_CTRL == 1, 1]),
# an option runs past the end of the PDU, or its own fields do not fit in it
P(options_malformed) = B('receivePdu', [TLV_OK == 0, 1]),
# an option this kind of PDU must not carry (tables 5-6, 5-7, 5-9), or of an unknown type
P(option_not_allowed) = B('receivePdu', [TLV_BAD > 0, 1]),
# more options than the receiver keeps: NASA CF issue 537 drops those after the fourth, so the
# receiver acts on another set of options than the one checked here
P(too_many_options) = B('receivePdu', [TLV_N > MAX_OPTIONS, 1]),
# the Metadata asks the receiver to create, delete, rename, append or replace files (5.4.1)
P(filestore_request_present) = B('receivePdu', [FILESTORE_REQ > 0 && ALLOW_FILESTORE_REQUESTS == 0, 1]),
# the Metadata changes how the receiver reacts to faults (5.4.4)
P(fault_handler_override) = B('receivePdu', [FAULT_OVERRIDE > 0 && ALLOW_FAULT_OVERRIDE == 0, 1]),
# the Metadata carries a reserved "cfdp" message: a proxy or directory operation (section 6)
P(proxy_operation_requested) = B('receivePdu', [RESERVED_MSG > 0 && ALLOW_PROXY_OPERATIONS == 0, 1]),
# a NAK whose scope or segment request runs backwards or leaves the scope
P(nak_range_invalid) = B('receivePdu', [DIRECTIVE == 8 && BODY_OK == 1 && NAK_OK == 0, 1]),
# acknowledged-mode traffic on a link set up as one-way and unacknowledged
P(not_class1) = B('receivePdu', [CLASS1_ONLY == 1 && (MODE == 0 || DIRECTION == 1 || DIRECTIVE == 5 || DIRECTIVE == 6
                                                     || DIRECTIVE == 8 || DIRECTIVE == 9 || DIRECTIVE == 12), 1]),
# the Metadata or a final PDU of a transfer that has ended, sent again more often than the link allows
P(pdu_replayed_after_end) = B('receivePdu', [REPEATS > MAX_REPEATS, 1]),
