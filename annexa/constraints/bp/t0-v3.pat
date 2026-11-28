# T0 rules, version 3: one bundle or fragment, on arrival. Behavior Algebra attack
# patterns over receiveFrag (fields: constraints/bp.sem; meanings and the attack each
# rule answers: docs/bp-features-and-attacks.md, ids in brackets). Wave 1: features
# the decoder already reads. Constants (SKEW_MS, MAX_TOTAL, ...) come from the node config.

# [A5] a fragment ends past the total it declares
P(offset_out_of_range) = B('receiveFrag', [F_FRAG == 1 && OFF + LEN > TOTAL, 1]),
# [A7] a declared total that would make reassembly reserve too much
P(total_too_large) = B('receiveFrag', [F_FRAG == 1 && TOTAL > MAX_TOTAL, 1]),
# [A9] the same part (source, creation, sequence, offset, length) seen more than twice before
P(replayed_fragment) = B('receiveFrag', [DUP > 2, 1]),

# [B1] arrives outside every planned contact to this node
P(outside_contact) = B('receiveFrag', [IN_WIN == 0, 1]),
# [B2] inside a contact, but from a node that is not the contact's sender
P(wrong_neighbour) = B('receiveFrag', [IN_WIN == 1 && PREV_CL != C_FROM, 1]),
# [B3] the previous-node block names a node other than the link-level sender
P(prev_node_mismatch) = B('receiveFrag', [PREV_BLK != 0 && PREV_BLK != PREV_CL, 1]),
# [B7] more hops than the hop limit allows
P(hop_limit_exceeded) = B('receiveFrag', [HOP_LIMIT >= 0 && HOPS > HOP_LIMIT, 1]),

# [C1] lifetime already over on arrival
P(expired_on_arrival) = B('receiveFrag', [REMAIN < 0, 1]),
# [C2] created in the future (beyond the clock skew allowed)
P(created_in_future) = B('receiveFrag', [FUTURE > SKEW_MS, 1]),
# [C3] no creation clock and no bundle-age block (RFC 9171 requires one of them)
P(no_clock_no_age) = B('receiveFrag', [CREATED == 0 && AGE == -1, 1]),
# [C4] the bundle-age block disagrees with the creation time
P(age_inconsistent) = B('receiveFrag', [AGE >= 0 && CREATED != 0 && (AGE_GAP > SKEW_MS || AGE_GAP < 0 - SKEW_MS), 1]),
# [C5] a lifetime long enough to pin storage
P(lifetime_too_long) = B('receiveFrag', [LIFETIME > MAX_LIFETIME_MS, 1]),
# [C6] the lifetime ends before the next planned contact toward the destination
P(cannot_arrive) = B('receiveFrag', [NEXT_OUT >= 0 && REMAIN < NEXT_OUT, 1]),

# [D1] the primary-block CRC does not check
P(primary_crc_bad) = B('receiveFrag', [CRC_OK == 0, 1]),
# [E1] a BIB or BCB on a fragment (RFC 9172 does not allow it)
P(security_on_fragment) = B('receiveFrag', [F_FRAG == 1 && (BIB > 0 || BCB > 0), 1]),
# [F1] status reports requested, to a node other than the source (reflection)
P(report_reflection) = B('receiveFrag', [F_RPT > 0 && RPT_NODE != SRC_NODE && RPT_NODE != 0, 1]),
# [F3] an administrative record that is fragmented
P(admin_fragment) = B('receiveFrag', [F_ADMIN == 1 && F_FRAG == 1, 1]),
# ([G1] too_many_open_sets is a node-wide rule: constraints/t1-v3.pat, on nodeState.)

# ---- attack wave 2: decoder extensions ----

# [A8] a fragment smaller than the node's minimum that does not end the unit
P(frag_too_small) = B('receiveFrag', [F_FRAG == 1 && LEN < MIN_FRAG && OFF + LEN < TOTAL, 1]),
# [A10] a fragment of a bundle flagged must-not-fragment
P(fragment_of_mnf) = B('receiveFrag', [F_FRAG == 1 && F_MNF == 1, 1]),
# [A12] an extension block in a later fragment without the replicate flag (per-hop blocks exempt)
P(nonreplicated_ext) = B('receiveFrag', [NONREPL_EXT > 0, 1]),
# [B5] a datagram from an address that is no configured peer
P(unknown_peer) = B('receiveFrag', [PREV_CL == 0, 1]),
# [B6] a source the routes do not put behind this neighbour (spoofing)
P(implausible_source) = B('receiveFrag', [SRC_PLAUSIBLE == 0, 1]),
# [B10] more bytes from the neighbour in this contact than the link can carry
P(contact_overrun) = B('receiveFrag', [IN_WIN == 1 && C_BYTES > C_BUDGET, 1]),
# [D2] no primary CRC where the node requires one
P(crc_required) = B('receiveFrag', [REQUIRE_CRC == 1 && CRC_TYPE == 0, 1]),
# [D3] a canonical block whose CRC does not check
P(block_crc_bad) = B('receiveFrag', [BLK_CRC_BAD > 0, 1]),
# [D5] bytes after the bundle in the datagram (one parser reads them, another does not)
P(trailing_bytes) = B('receiveFrag', [TRAILING > 0, 1]),
# [D6] non-canonical CBOR is measured through S(legal_part) (RFC 9171 allows it on receipt)
# [D7] the same block number twice
P(dup_block_number) = B('receiveFrag', [DUP_BLKNUM > 0, 1]),
# [D8] payload missing, doubled, not last, or not block 1
P(payload_layout) = B('receiveFrag', [N_PAYLOAD != 1 || PAYLOAD_LAST == 0 || PAYLOAD_BLKNUM_OK == 0, 1]),
# [D9] an unknown block that tells nodes to delete the bundle if they cannot process it
P(unknown_delete_block) = B('receiveFrag', [UNK_DELETE > 0, 1]),
# [D10] reserved flag bits set, or a version other than 7
P(bad_flags_or_version) = B('receiveFrag', [F_RESV != 0 || VERSION != 7, 1]),
# [E2] a security target that names a block the bundle does not have
P(sec_target_missing) = B('receiveFrag', [SEC_TGT_BAD > 0, 1]),
# [E3] a BCB on the primary block, or a BIB on a BCB (RFC 9172 forbids both)
P(sec_forbidden_target) = B('receiveFrag', [BCB_ON_PRIMARY > 0 || BIB_ON_BCB > 0, 1]),
# [E4] the payload is not signed though the node requires a BIB
P(bib_missing) = B('receiveFrag', [REQUIRE_BIB == 1 && BIB_ON_PAYLOAD == 0, 1]),
# [F2] an administrative record from a source the routes do not put behind this neighbour
P(admin_from_unexpected) = B('receiveFrag', [F_ADMIN == 1 && SRC_PLAUSIBLE == 0, 1]),
