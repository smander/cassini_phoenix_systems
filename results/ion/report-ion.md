# Attacks on ION's own recorded PDUs: `annexa/tests/fixtures/ion/ion-12-packets.cfdp`

Recorded transfer `ion-12-packets.cfdp`: 191 PDUs from entity 1 to entity 3, carrying excerpt-vv.dat (192592 octets, the first 12 packets of excerpt-vv.dat). Every PDU of an attacked capture is one of these, changed or not (`prepare/ion_attacks.py`); only the NAK and the ACK are built on a recorded header. Link policy: allow_absolute_destination 1, class1_only 1. Package `gate-cfdp-v2`.

Each capture was checked three times: in measure mode; in enforce mode with the cargo's published size and MD5 and the packet check on the reassembled file; and in enforce mode with neither ("alone"), where only the CFDP tiers decide.

"Plain receiver" is what a receiver that follows the standard and checks nothing more would hand on: the file the gate delivers in measure mode, compared with the cargo. It assumes the receiver's checksum-failure fault handler is Ignore (4.6.1.2.8 note); with the default handler a receiver would declare a fault instead.

| Capture | What was done | Rules written for it | Patterns that fired (count) | Named | Plain receiver | Enforce | Enforce alone |
|---|---|---|---|---|---|---|---|
| as_recorded | ION's transfer, unchanged | - | - | - | the cargo | deliver | deliver |
| good_out_of_order | ION's segments in random order, its EOF before the last two | - | - | - | the cargo | deliver | deliver |
| good_duplicates | ION's Metadata, every tenth segment and its EOF sent twice, unchanged | - | - | - | the cargo | deliver | deliver |
| forged_first | a copy of ION's middle segment with other data, sent before it | repeated_data_differs, file_checksum_mismatch | file_checksum_mismatch (1), file_content_rejected (1), file_md5_bad (1), repeated_data_differs (1) | yes | a changed file | quarantine | quarantine |
| rewrite_after | the same copy sent after ION's segment | repeated_data_differs | repeated_data_differs (1) | yes | the cargo | quarantine | quarantine |
| overlap_shifted | a copy of ION's segment moved by half a segment, other data, sent first | repeated_data_differs | file_checksum_mismatch (1), file_md5_bad (1), repeated_data_differs (2) | yes | a changed file | quarantine | quarantine |
| meta_null_first | a copy of ION's Metadata naming the null checksum, sent first | null_checksum_requested, metadata_changed, checksum_switched | checksum_switched (1), file_not_checksummed (1), metadata_changed (1), null_checksum_requested (1) | yes | the cargo | quarantine | quarantine |
| meta_null_and_forged | ION's Metadata changed to the null checksum, and a forged copy of a segment first | null_checksum_requested, repeated_data_differs, file_not_checksummed | file_content_rejected (1), file_md5_bad (1), file_not_checksummed (1), null_checksum_requested (1), repeated_data_differs (1) | yes | a changed file | quarantine | quarantine |
| meta_renamed | a copy of ION's Metadata with another file name | metadata_changed | metadata_changed (1) | yes | the cargo | quarantine | quarantine |
| beyond_size | a copy of ION's segment placed beyond the end of the file | segment_beyond_file_size, data_beyond_eof | data_beyond_eof (1), segment_beyond_file_size (1) | yes | the cargo | quarantine | quarantine |
| eof_size_wrong | ION's EOF declares 100 octets less | size_conflict, data_beyond_eof | data_beyond_eof (1), file_checksum_mismatch (1), file_content_rejected (1), file_md5_bad (1), file_size_bad (1), size_conflict (1) | yes | a changed file | quarantine | quarantine |
| eof_checksum_wrong | one bit of ION's EOF checksum turned | file_checksum_mismatch | file_checksum_mismatch (1) | yes | the cargo | quarantine | quarantine |
| missing_segment | ION's middle segment left out | file_incomplete | file_incomplete (1) | yes | nothing (incomplete) | quarantine | quarantine |
| sum_preserving_swap | two 4-octet words of ION's segment swapped: the modular checksum does not change | file_md5_bad | file_md5_bad (1) | yes | a changed file | quarantine | deliver |
| truncated_pdu | ION's segment cut 10 octets short | file_incomplete | file_incomplete (1) | yes | nothing (incomplete) | quarantine | quarantine |
| bad_crc | ION's segment given a CRC, and the CRC is wrong | file_incomplete | file_incomplete (1) | yes | nothing (incomplete) | quarantine | quarantine |
| late_segment | a forged copy of ION's segment after the file is complete | pdu_after_decision | pdu_after_decision (1) | yes | the cargo | deliver | deliver |
| wrong_destination | ION's segment addressed to entity 99 | wrong_destination | wrong_destination (1) | yes | the cargo | quarantine | quarantine |
| trailing | 7 octets after ION's segment in its record | trailing_octets | trailing_octets (1) | yes | the cargo | quarantine | quarantine |
| cancel_then_continue | a copy of ION's EOF that cancels, then the rest | transfer_cancelled | file_incomplete (1), transfer_cancelled (1) | yes | nothing (incomplete) | quarantine | quarantine |
| checksum_unverifiable | ION's Metadata names checksum type 3, one segment forged | checksum_type_unsupported, file_checksum_unverified | checksum_type_unsupported (1), file_checksum_unverified (1), file_content_rejected (1), file_md5_bad (1) | yes | a changed file | quarantine | quarantine |
| name_escapes | ION's destination name climbs out of the receiving directory | destination_path_escapes | destination_path_escapes (1) | yes | the cargo | quarantine | quarantine |
| name_control | a zero octet in ION's destination name | name_has_control_octets | name_has_control_octets (1) | yes | the cargo | quarantine | quarantine |
| name_length_overrun | both name lengths of ION's Metadata say 255 with 3 octets present (NASA CF issue 491) | body_malformed, file_incomplete | body_malformed (1), file_incomplete (1) | yes | nothing (incomplete) | quarantine | quarantine |
| filestore_delete | a filestore request (delete a file) appended to ION's Metadata | filestore_request_present | filestore_request_present (1) | yes | the cargo | quarantine | quarantine |
| faults_ignored_and_forged | ION's Metadata tells the receiver to ignore a checksum failure, then a forged segment comes first | fault_handler_override, repeated_data_differs, faults_silenced_then_data_conflict | fault_handler_override (1), faults_silenced_then_data_conflict (1), file_checksum_mismatch (1), file_content_rejected (1), file_md5_bad (1), repeated_data_differs (1) | yes | a changed file | quarantine | quarantine |
| proxy_put | a reserved message (proxy put request) appended to ION's Metadata | proxy_operation_requested | proxy_operation_requested (1) | yes | the cargo | quarantine | quarantine |
| option_overrun | an option appended to ION's Metadata says 9 octets with 1 present (NASA CF issue 537) | options_malformed | options_malformed (1) | yes | the cargo | quarantine | quarantine |
| eof_five_options | five fault locations appended to ION's EOF (No error) | option_not_allowed, too_many_options | option_not_allowed (1), too_many_options (1) | yes | the cargo | quarantine | quarantine |
| mode_changed | ION's segment claims acknowledged mode | header_changed | header_changed (1), not_class1 (1) | yes | the cargo | quarantine | quarantine |
| offset_near_4g | a copy of ION's segment at offset 2^32 - 16 (F' issue 5583) | offset_beyond_limit, segment_beyond_file_size | data_beyond_eof (1), offset_beyond_limit (1), segment_beyond_file_size (1) | yes | the cargo | quarantine | quarantine |
| data_before_metadata | a copy of ION's segment beyond the file, before ION's Metadata (F' pull request 6363) | data_beyond_metadata | data_beyond_eof (1), data_beyond_metadata (1) | yes | the cargo | quarantine | quarantine |
| nak_backwards | a NAK on ION's header whose segment request runs backwards | nak_range_invalid, not_class1 | nak_range_invalid (1), not_class1 (1) | yes | the cargo | quarantine | quarantine |
| late_ack_on_class1_link | an ACK of the EOF on ION's header after the file is complete, on a link that is one-way Class 1 | not_class1 | not_class1 (1) | yes | the cargo | deliver | deliver |
| late_eof_replayed | ION's EOF sent eight more times after the transfer ended (CVE-2026-67973) | pdu_replayed_after_end | pdu_replayed_after_end (5) | yes | the cargo | deliver | deliver |

Attacks named by their rule: 32 of 32. Kept back by the CFDP tiers alone (no catalogue, no packet check): 28 of 32; delivered but reported: 3. Wrong decisions (legal transfer flagged, kept back or changed; attacked file delivered in enforce; anything kept back in measure): 0.

## Specifications (legal behaviour) that fired in measure mode

| Capture | Specifications (count) | Flagged events T0 / T1 / T2 | Malformed | Checksum | Octets sent in two versions |
|---|---|---|---|---|---|
| as_recorded | - | 0 / 0 / 0 | 0 | agrees | 0 |
| good_out_of_order | - | 0 / 0 / 0 | 0 | agrees | 0 |
| good_duplicates | - | 0 / 0 / 0 | 0 | agrees | 0 |
| forged_first | legal_file (1), legal_transfer (1) | 0 / 1 / 1 | 0 | **differs** | 1024 |
| rewrite_after | legal_file (1), legal_transfer (1) | 0 / 1 / 0 | 0 | agrees | 1024 |
| overlap_shifted | legal_file (1), legal_transfer (2) | 0 / 2 / 1 | 0 | **differs** | 1024 |
| meta_null_first | legal_file (1), legal_pdu (1), legal_transfer (1) | 1 / 1 / 1 | 0 | not checked | 0 |
| meta_null_and_forged | legal_file (1), legal_pdu (1), legal_transfer (1) | 1 / 1 / 1 | 0 | not checked | 1024 |
| meta_renamed | legal_transfer (1) | 0 / 1 / 0 | 0 | agrees | 0 |
| beyond_size | legal_transfer (2) | 0 / 2 / 0 | 0 | agrees | 0 |
| eof_size_wrong | legal_file (1), legal_transfer (1) | 0 / 1 / 1 | 0 | **differs** | 0 |
| eof_checksum_wrong | legal_file (1) | 0 / 0 / 1 | 0 | **differs** | 0 |
| missing_segment | legal_file (1) | 0 / 0 / 1 | 0 | not checked | 0 |
| sum_preserving_swap | legal_file (1) | 0 / 0 / 1 | 0 | agrees | 0 |
| truncated_pdu | legal_file (1) | 1 / 0 / 1 | 1 | not checked | 0 |
| bad_crc | legal_file (1) | 1 / 0 / 1 | 1 | not checked | 0 |
| late_segment | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| wrong_destination | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| trailing | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| cancel_then_continue | legal_file (1) | 0 / 1 / 1 | 0 | not checked | 0 |
| checksum_unverifiable | legal_file (1), legal_pdu (1) | 1 / 0 / 1 | 0 | not checked | 0 |
| name_escapes | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| name_control | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| name_length_overrun | legal_file (1), legal_pdu (1) | 1 / 0 / 1 | 0 | not checked | 0 |
| filestore_delete | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| faults_ignored_and_forged | legal_file (1), legal_pdu (1), legal_transfer (1) | 1 / 1 / 1 | 0 | **differs** | 1024 |
| proxy_put | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| option_overrun | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| eof_five_options | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| mode_changed | legal_pdu (1), legal_transfer (1) | 1 / 1 / 0 | 0 | agrees | 0 |
| offset_near_4g | legal_pdu (1), legal_transfer (2) | 1 / 2 / 0 | 0 | agrees | 0 |
| data_before_metadata | legal_transfer (2) | 0 / 2 / 0 | 0 | agrees | 0 |
| nak_backwards | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| late_ack_on_class1_link | legal_pdu (1) | 1 / 0 / 0 | 0 | agrees | 0 |
| late_eof_replayed | legal_pdu (5) | 5 / 0 / 0 | 0 | agrees | 0 |

Good transfer: 191 PDUs in 0.016 s. Self-audit violations: 0. Self-audit errors: 0. Check errors: 0.
