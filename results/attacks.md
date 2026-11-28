# Attacks through annexa-node: `attacks-real`

Cargo: packets 0 to 2999 of s1d-iw-raw-s-vv-20261118t173833-20261118t173905-005525-00a91d.dat, as downlinked (real Sentinel-1 data; the attacks are injected into it); 45009252 octets in a file named `s1d-iw-raw-s-vv-20261118t173833-20261118t173905-005525-00a91d.dat`.

15 attacks change the packets before they are converted (`prepare/s1packets.py`), and 32 change the transfer of the good cargo (`prepare/cfdp_pdus.py`). Every capture is one CFDP Class 1 transfer with PDUs of 1024 octets, checked by `annexa-node cfdp` (package `gate-cfdp-v2`) with the packet check inside T2 (package `gate-s1-v1`), one capture at a time, in three modes:

- **measure:** every tier in measure mode, with the published size and MD5 (the catalogue), the packet gate's settings for this data take, mode and channel, and the cargo's annotation. Measure mode delivers every complete file, so its column also shows what a receiver that checks nothing would hand on: the cargo, or a changed file;
- **enforce:** the same in enforce mode, which keeps flagged files back;
- **alone:** enforce mode with the packet check and its settings, but without the published size and MD5 and without the annotation. This mode decides the tier each attack is credited to.

**How the tier is decided** (`mission-control/tiers.py`). "First" is the lowest place where a pattern fired: CFDP T0, T1, T2, then the packet tiers T0, T1, T2. The CFDP gate's own file checks at T2 come before the packet tiers. When the packet check refused a file (`file_content_rejected`), the refusal is traced to the packet gate's records for that file (`content/<id>/gate/` in the run folder). The specifications (legal behaviour) count only when no pattern fired. An attack the alone mode lets through but the enforce mode catches is credited to the published checksum.

Two choices of this run. The published size and MD5 sit at the CFDP gate, so a packet attack written for the packet gate's catalogue rule `file_checksum_bad` is named by the CFDP gate's `file_md5_bad`. An annotation file describes one file, so the capture of two transfers (`good_two_transfers`) is checked without it.

## Summary by tier

| Caught first | Attacks | Kept back alone | Kept back with the published MD5 and size |
|---|---|---|---|
| CFDP T0, each PDU | meta_null_first, meta_null_and_forged, late_segment, wrong_destination, trailing, checksum_unverifiable, name_escapes, name_absolute, name_length_overrun, filestore_delete, faults_ignored_and_forged, proxy_put, option_overrun, eof_five_options, offset_near_4g, nak_backwards, late_eof_replayed (17) | 15 of 17 | 15 of 17 |
| CFDP T1, the transfer | forged_first, rewrite_after, overlap_shifted, meta_renamed, beyond_size, eof_size_wrong, cancel_then_continue, mode_changed, data_before_metadata (9) | 9 of 9 | 9 of 9 |
| CFDP T2, the file | eof_checksum_wrong, missing_segment, truncated_pdu, bad_crc (4) | 4 of 4 | 4 of 4 |
| packets T0, each packet | spliced, broken_sync, channel_swapped (3) | 3 of 3 | 3 of 3 |
| packets T1, the window | duplicate, dropped_run, swapped, replayed_old, index_jump, cargo_missing_packet (6) | 6 of 6 | 6 of 6 |
| packets T2, the blocks and the file | word_rewritten, orbit_shift, wrong_length, tail_orbit, junk_gap, truncated_file (6) | 6 of 6 | 6 of 6 |
| only the published checksum | payload_changed, sum_preserving_swap (2) | 0 of 2 | 2 of 2 |
| not caught | none (0) | - | - |

Attacks named by the rule written for them: 47 of 47.
Wrong decisions (attack delivered in enforce mode, anything kept back in measure mode): 0.
False alarms (legal transfers flagged, kept back or changed): 0.

`late_segment` and `late_eof_replayed` come after the file was complete and delivered: they are reported, and enforce mode cannot keep back what it has already delivered.

## Every attack

| Attack | Added to | What was done | Rule written for it | Caught first | Rules that fired (where, hits) | Measure | Enforce | Alone | Packets not accepted |
|---|---|---|---|---|---|---|---|---|---|
| duplicate | packets | one packet sent twice | duplicate_packet | CFDP T2 → packets T1: duplicate_packet | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), duplicate_packet (packets T1, 1), packet_count_mismatch (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 3001 (counts 279669 to 282668) |
| dropped_run | packets | five packets removed | packets_lost | CFDP T2 → packets T1: packets_lost | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), packets_lost (packets T1, 1), packet_count_mismatch (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 2995 (counts 279669 to 282668) |
| swapped | packets | two neighbouring packets swapped | swapped_pair | CFDP T2 → packets T1: packets_lost, swapped_pair | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), packets_lost (packets T1, 1), swapped_pair (packets T1, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| replayed_old | packets | a packet from 200 packets earlier sent again | older_packet | CFDP T2 → packets T1: older_packet | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), older_packet (packets T1, 1), packet_count_mismatch (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 3001 (counts 279669 to 282668) |
| word_rewritten | packets | one ancillary word (position) rewritten in one packet | ancillary_word_rewritten | CFDP T2 → packets T2: ancillary_word_rewritten | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), ancillary_word_rewritten (packets T2, 2) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| orbit_shift | packets | the satellite position of one data set replaced in every packet that carries it | orbit_radius_implausible | CFDP T2 → packets T2: orbit_radius_implausible | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), orbit_radius_implausible (packets T2, 24) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| spliced | packets | ten packets replaced by packets of another data take | data_take_changed | CFDP T2 → packets T0: wrong_channel, wrong_data_take, wrong_mode | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), wrong_channel (packets T0, 10), wrong_data_take (packets T0, 10), wrong_mode (packets T0, 10), configuration_changed (packets T1, 10), data_take_changed (packets T1, 10), older_packet (packets T1, 10), packets_lost (packets T1, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| broken_sync | packets | the sync marker of one packet zeroed | sync_marker_bad | CFDP T2 → packets T0: sync_marker_bad | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), sync_marker_bad (packets T0, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| wrong_length | packets | the length field of one packet 8 octets too small | stream_desynchronised | CFDP T2 → packets T2: stream_desynchronised | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| channel_swapped | packets | every packet carries the other receive channel | wrong_channel | CFDP T2 → packets T0: wrong_channel | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), wrong_channel (packets T0, 3000) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| payload_changed | packets | ten octets of radar samples changed, headers intact | file_md5_bad | only the published checksum: file_md5_bad | file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | deliver | 3000 (counts 279669 to 282668) |
| index_jump | packets | the ancillary word index of one packet moved three ahead | word_index_broken | CFDP T2 → packets T1: word_index_broken | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), word_index_broken (packets T1, 2) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| tail_orbit | packets | the file ends inside an ancillary block whose position was replaced | orbit_radius_implausible | CFDP T2 → packets T2: ancillary_word_rewritten, orbit_radius_implausible | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), ancillary_word_rewritten (packets T2, 1), orbit_radius_implausible (packets T2, 1), packet_count_mismatch (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 2985 (counts 279669 to 282653) |
| junk_gap | packets | 300,000 octets that are not packets inserted | stream_desynchronised | CFDP T2 → packets T2: stream_desynchronised | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| truncated_file | packets | the file cut inside the last packet | stream_desynchronised | CFDP T2 → packets T2: stream_desynchronised | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), packet_count_mismatch (packets T2, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 2999 (counts 279669 to 282667) |
| forged_first | CFDP | a forged segment sent before the real one | repeated_data_differs, file_checksum_mismatch | CFDP T1: repeated_data_differs | repeated_data_differs (CFDP T1, 1), file_checksum_mismatch (CFDP T2, 1), file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| rewrite_after | CFDP | a forged segment sent after the real one | repeated_data_differs | CFDP T1: repeated_data_differs | repeated_data_differs (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| overlap_shifted | CFDP | a forged segment that overlaps two real ones, sent first | repeated_data_differs | CFDP T1: repeated_data_differs | repeated_data_differs (CFDP T1, 2), file_checksum_mismatch (CFDP T2, 1), file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| meta_null_first | CFDP | a forged first Metadata that names the null checksum | null_checksum_requested, metadata_changed, checksum_switched | CFDP T0: null_checksum_requested | null_checksum_requested (CFDP T0, 1), checksum_switched (CFDP T1, 1), metadata_changed (CFDP T1, 1), file_not_checksummed (CFDP T2, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| meta_null_and_forged | CFDP | the null-checksum Metadata instead of the real one, and a forged segment first | null_checksum_requested, repeated_data_differs, file_not_checksummed | CFDP T0: null_checksum_requested | null_checksum_requested (CFDP T0, 1), repeated_data_differs (CFDP T1, 1), file_md5_bad (CFDP T2, 1), file_not_checksummed (CFDP T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| meta_renamed | CFDP | a second Metadata with another destination file name | metadata_changed | CFDP T1: metadata_changed | metadata_changed (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| beyond_size | CFDP | a segment placed beyond the end of the file | segment_beyond_file_size, data_beyond_eof | CFDP T1: data_beyond_eof, segment_beyond_file_size | data_beyond_eof (CFDP T1, 1), segment_beyond_file_size (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| eof_size_wrong | CFDP | the EOF declares 100 octets less than the Metadata | size_conflict, data_beyond_eof | CFDP T1: data_beyond_eof, size_conflict | data_beyond_eof (CFDP T1, 1), size_conflict (CFDP T1, 1), file_checksum_mismatch (CFDP T2, 1), file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), packet_count_mismatch (packets T2, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| eof_checksum_wrong | CFDP | the EOF carries a wrong checksum | file_checksum_mismatch | CFDP T2: file_checksum_mismatch | file_checksum_mismatch (CFDP T2, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| missing_segment | CFDP | one segment never arrives | file_incomplete | CFDP T2: file_incomplete | file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| sum_preserving_swap | CFDP | two 4-octet words of one segment swapped in transit: the modular checksum does not change | file_md5_bad | only the published checksum: file_md5_bad | file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | deliver | 3000 (counts 279669 to 282668) |
| truncated_pdu | CFDP | one PDU cut 10 octets short | file_incomplete | CFDP T2: file_incomplete | file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| bad_crc | CFDP | every PDU carries a CRC; one CRC is wrong | file_incomplete | CFDP T2: file_incomplete | file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| late_segment | CFDP | a forged segment after the file is complete | pdu_after_decision | CFDP T0: pdu_after_decision | pdu_after_decision (CFDP T0, 1) | deliver: the cargo | deliver | deliver | none (delivered) |
| wrong_destination | CFDP | one segment addressed to another entity | wrong_destination | CFDP T0: wrong_destination | wrong_destination (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| trailing | CFDP | 7 octets after one PDU in its record | trailing_octets | CFDP T0: trailing_octets | trailing_octets (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| cancel_then_continue | CFDP | an EOF that cancels the transfer, then the rest of it | transfer_cancelled | CFDP T1: transfer_cancelled | transfer_cancelled (CFDP T1, 1), file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| checksum_unverifiable | CFDP | the Metadata names a checksum the receiver cannot compute (type 3), and one segment is forged | checksum_type_unsupported, file_checksum_unverified | CFDP T0: checksum_type_unsupported | checksum_type_unsupported (CFDP T0, 1), file_checksum_unverified (CFDP T2, 1), file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| name_escapes | CFDP | the destination name climbs out of the receiving directory (CVE-2026-67972, F' issue 5583) | destination_path_escapes | CFDP T0: destination_path_escapes | destination_path_escapes (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| name_absolute | CFDP | the destination name is a full path chosen by the sender | destination_absolute | CFDP T0: destination_absolute | destination_absolute (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| name_length_overrun | CFDP | both file name lengths say 255 with 3 octets present (NASA CF issue 491) | body_malformed, file_incomplete | CFDP T0: body_malformed | body_malformed (CFDP T0, 1), file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| filestore_delete | CFDP | the Metadata asks the receiver to delete a file (filestore request, 5.4.1) | filestore_request_present | CFDP T0: filestore_request_present | filestore_request_present (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| faults_ignored_and_forged | CFDP | the Metadata tells the receiver to ignore a checksum failure, then a forged segment comes first | fault_handler_override, repeated_data_differs, faults_silenced_then_data_conflict | CFDP T0: fault_handler_override | fault_handler_override (CFDP T0, 1), faults_silenced_then_data_conflict (CFDP T1, 1), repeated_data_differs (CFDP T1, 1), file_checksum_mismatch (CFDP T2, 1), file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| proxy_put | CFDP | the Metadata carries a reserved message: a proxy put request (section 6) | proxy_operation_requested | CFDP T0: proxy_operation_requested | proxy_operation_requested (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| option_overrun | CFDP | an option of the Metadata says 9 octets with 1 present (NASA CF issue 537) | options_malformed | CFDP T0: options_malformed | options_malformed (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| eof_five_options | CFDP | an EOF (No error) that carries five fault locations (NASA CF issue 537) | option_not_allowed, too_many_options | CFDP T0: option_not_allowed, too_many_options | option_not_allowed (CFDP T0, 1), too_many_options (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| mode_changed | CFDP | one segment claims acknowledged mode in an unacknowledged transfer | header_changed | CFDP T1: header_changed | header_changed (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| offset_near_4g | CFDP | a segment at offset 2^32 - 16, whose end wraps in 32-bit arithmetic (F' issue 5583) | offset_beyond_limit, segment_beyond_file_size | CFDP T0: offset_beyond_limit | offset_beyond_limit (CFDP T0, 1), data_beyond_eof (CFDP T1, 1), segment_beyond_file_size (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| data_before_metadata | CFDP | file data beyond the declared size arrives before the Metadata (F' pull request 6363) | data_beyond_metadata | CFDP T1: data_beyond_eof, data_beyond_metadata | data_beyond_eof (CFDP T1, 1), data_beyond_metadata (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| nak_backwards | CFDP | a NAK whose segment request runs backwards | nak_range_invalid | CFDP T0: nak_range_invalid | nak_range_invalid (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 3000 (counts 279669 to 282668) |
| late_eof_replayed | CFDP | the EOF sent eight more times after the transfer ended (CVE-2026-67973) | pdu_replayed_after_end | CFDP T0: pdu_replayed_after_end | pdu_replayed_after_end (CFDP T0, 5) | deliver: the cargo | deliver | deliver | none (delivered) |
| cargo_missing_packet | CFDP | a valid transfer of a cargo file that lost one packet before it was sent | file_content_rejected | CFDP T2 → packets T1: packets_lost | file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), annotation_length_mismatch (packets T0, 1), packets_lost (packets T1, 1), packet_count_mismatch (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 2999 (counts 279669 to 282668) |

## Specifications (legal behaviour) that fired in measure mode

| Attack | Specifications (where, hits) |
|---|---|
| duplicate | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_stream (packets T1, 1), legal_unit (packets T2, 1) |
| dropped_run | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_stream (packets T1, 1), legal_unit (packets T2, 1) |
| swapped | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_stream (packets T1, 2) |
| replayed_old | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_stream (packets T1, 1), legal_unit (packets T2, 1) |
| word_rewritten | legal_file (CFDP T2, 1), legal_unit (packets T2, 2) |
| orbit_shift | legal_file (CFDP T2, 1), legal_unit (packets T2, 24) |
| spliced | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_stream (packets T1, 11) |
| broken_sync | legal_file (CFDP T2, 1), legal_packet (packets T0, 1) |
| wrong_length | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_unit (packets T2, 1) |
| channel_swapped | legal_file (CFDP T2, 1) |
| payload_changed | legal_file (CFDP T2, 1) |
| index_jump | legal_file (CFDP T2, 1) |
| tail_orbit | legal_file (CFDP T2, 1), legal_unit (packets T2, 2) |
| junk_gap | legal_file (CFDP T2, 1), legal_unit (packets T2, 1) |
| truncated_file | legal_file (CFDP T2, 1), legal_unit (packets T2, 1) |
| forged_first | legal_transfer (CFDP T1, 1), legal_file (CFDP T2, 1) |
| rewrite_after | legal_transfer (CFDP T1, 1), legal_file (CFDP T2, 1) |
| overlap_shifted | legal_transfer (CFDP T1, 2), legal_file (CFDP T2, 1) |
| meta_null_first | legal_pdu (CFDP T0, 1), legal_transfer (CFDP T1, 1), legal_file (CFDP T2, 1) |
| meta_null_and_forged | legal_pdu (CFDP T0, 1), legal_transfer (CFDP T1, 1), legal_file (CFDP T2, 1) |
| meta_renamed | legal_transfer (CFDP T1, 1) |
| beyond_size | legal_transfer (CFDP T1, 2) |
| eof_size_wrong | legal_transfer (CFDP T1, 1), legal_file (CFDP T2, 1), legal_unit (packets T2, 1) |
| eof_checksum_wrong | legal_file (CFDP T2, 1) |
| missing_segment | legal_file (CFDP T2, 1) |
| sum_preserving_swap | legal_file (CFDP T2, 1) |
| truncated_pdu | legal_file (CFDP T2, 1) |
| bad_crc | legal_file (CFDP T2, 1) |
| late_segment | legal_pdu (CFDP T0, 1) |
| wrong_destination | legal_pdu (CFDP T0, 1) |
| trailing | legal_pdu (CFDP T0, 1) |
| cancel_then_continue | legal_file (CFDP T2, 1) |
| checksum_unverifiable | legal_pdu (CFDP T0, 1), legal_file (CFDP T2, 1) |
| name_escapes | legal_pdu (CFDP T0, 1) |
| name_absolute | legal_pdu (CFDP T0, 1) |
| name_length_overrun | legal_pdu (CFDP T0, 1), legal_file (CFDP T2, 1) |
| filestore_delete | legal_pdu (CFDP T0, 1) |
| faults_ignored_and_forged | legal_pdu (CFDP T0, 1), legal_transfer (CFDP T1, 1), legal_file (CFDP T2, 1) |
| proxy_put | legal_pdu (CFDP T0, 1) |
| option_overrun | legal_pdu (CFDP T0, 1) |
| eof_five_options | legal_pdu (CFDP T0, 1) |
| mode_changed | legal_transfer (CFDP T1, 1) |
| offset_near_4g | legal_pdu (CFDP T0, 1), legal_transfer (CFDP T1, 2) |
| data_before_metadata | legal_transfer (CFDP T1, 2) |
| nak_backwards | legal_pdu (CFDP T0, 1) |
| late_eof_replayed | legal_pdu (CFDP T0, 5) |
| cargo_missing_packet | legal_file (CFDP T2, 1), legal_packet (packets T0, 1), legal_stream (packets T1, 1), legal_unit (packets T2, 1) |

## Packets not accepted

Every packet of a transfer that enforce mode did not deliver; then the packets that packet rules named, by their sequence counts in the packet gate's records.

- **duplicate** (quarantine): 3001 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 2641
  - named by duplicate_packet: 1 packet, sequence count 2641
- **dropped_run** (quarantine): 2995 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 2646
  - named by packets_lost: 1 packet, sequence count 2646
- **swapped** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 2642
  - named by packets_lost: 1 packet, sequence count 2642
  - named by swapped_pair: 1 packet, sequence count 2641
- **replayed_old** (quarantine): 3001 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 2641
  - named by older_packet: 1 packet, sequence count 2641
- **word_rewritten** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by ancillary_word_rewritten: 2 blocks, recorded at sequence counts 2733, 2797
- **orbit_shift** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by orbit_radius_implausible: 24 blocks, recorded at sequence counts 2221, 2285, 2349, 2413, 2477, 2541, 2605, 2669, 2733, 2797, …
- **spliced** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 1500
  - named by wrong_channel: 10 packets, sequence counts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509
  - named by wrong_data_take: 10 packets, sequence counts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509
  - named by wrong_mode: 10 packets, sequence counts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509
  - named by configuration_changed: 10 packets, sequence counts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509
  - named by data_take_changed: 10 packets, sequence counts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509
  - named by older_packet: 10 packets, sequence counts 1500, 1501, 1502, 1503, 1504, 1505, 1506, 1507, 1508, 1509
  - named by packets_lost: 1 packet, sequence count 2651
- **broken_sync** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by sync_marker_bad: 1 packet, sequence count 2641
- **wrong_length** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 2641
- **channel_swapped** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by wrong_channel: 3000 packets, sequence counts 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149, 1150, … (the records keep the first 200)
- **payload_changed** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **index_jump** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by word_index_broken: 2 packets, sequence counts 2645, 2646
- **tail_orbit** (quarantine): 2985 packets, packet counts 279669 to 282653, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.503 UTC.
- **junk_gap** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **truncated_file** (quarantine): 2999 packets, packet counts 279669 to 282667, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.511 UTC.
- **forged_first** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **rewrite_after** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **overlap_shifted** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **meta_null_first** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **meta_null_and_forged** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **meta_renamed** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **beyond_size** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **eof_size_wrong** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **eof_checksum_wrong** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **missing_segment** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **sum_preserving_swap** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **truncated_pdu** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **bad_crc** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **wrong_destination** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **trailing** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **cancel_then_continue** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **checksum_unverifiable** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **name_escapes** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **name_absolute** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **name_length_overrun** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **filestore_delete** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **faults_ignored_and_forged** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **proxy_put** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **option_overrun** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **eof_five_options** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **mode_changed** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **offset_near_4g** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **data_before_metadata** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **nak_backwards** (quarantine): 3000 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
- **cargo_missing_packet** (quarantine): 2999 packets, packet counts 279669 to 282668, 2026-11-18 17:38:33.573 to 2026-11-18 17:38:35.512 UTC.
  - named by annotation_length_mismatch: 1 packet, sequence count 1143
  - named by packets_lost: 1 packet, sequence count 1143

## Legal transfers

| Capture | What was done | Rules that fired | Measure | Enforce | Alone | Delivered file is the cargo |
|---|---|---|---|---|---|---|
| good | one transfer, in order | none | deliver | deliver | deliver | yes |
| good_out_of_order | the segments in random order, the EOF before the last two | none | deliver | deliver | deliver | yes |
| good_duplicates | Metadata, every tenth segment and the EOF sent twice, unchanged | none | deliver | deliver | deliver | yes |
| good_two_transfers | two transfers interleaved | none | deliver / deliver | deliver / deliver | deliver / deliver | yes |

## ION's recorded PDUs

Recorded transfer `ion-12-packets.cfdp`: 191 PDUs from entity 1 to entity 3, carrying excerpt-vv.dat (192592 octets, the first 12 packets of excerpt-vv.dat). Every PDU of an attacked capture is one of ION's, changed or not (`prepare/ion_attacks.py`). The same three modes, with the packet check and its settings; no annotation is recorded for ION's cargo. Link policy: allow_absolute_destination 1, class1_only 1.

| Attack | Added to | What was done | Rule written for it | Caught first | Rules that fired (where, hits) | Measure | Enforce | Alone | Packets not accepted |
|---|---|---|---|---|---|---|---|---|---|
| forged_first | CFDP | a copy of ION's middle segment with other data, sent before it | repeated_data_differs, file_checksum_mismatch | CFDP T1: repeated_data_differs | repeated_data_differs (CFDP T1, 1), file_checksum_mismatch (CFDP T2, 1), file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), packets_lost (packets T1, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 12 (counts 280664 to 280675) |
| rewrite_after | CFDP | the same copy sent after ION's segment | repeated_data_differs | CFDP T1: repeated_data_differs | repeated_data_differs (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| overlap_shifted | CFDP | a copy of ION's segment moved by half a segment, other data, sent first | repeated_data_differs | CFDP T1: repeated_data_differs | repeated_data_differs (CFDP T1, 2), file_checksum_mismatch (CFDP T2, 1), file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | quarantine | 12 (counts 280664 to 280675) |
| meta_null_first | CFDP | a copy of ION's Metadata naming the null checksum, sent first | null_checksum_requested, metadata_changed, checksum_switched | CFDP T0: null_checksum_requested | null_checksum_requested (CFDP T0, 1), checksum_switched (CFDP T1, 1), metadata_changed (CFDP T1, 1), file_not_checksummed (CFDP T2, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| meta_null_and_forged | CFDP | ION's Metadata changed to the null checksum, and a forged copy of a segment first | null_checksum_requested, repeated_data_differs, file_not_checksummed | CFDP T0: null_checksum_requested | null_checksum_requested (CFDP T0, 1), repeated_data_differs (CFDP T1, 1), file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_not_checksummed (CFDP T2, 1), packets_lost (packets T1, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 12 (counts 280664 to 280675) |
| meta_renamed | CFDP | a copy of ION's Metadata with another file name | metadata_changed | CFDP T1: metadata_changed | metadata_changed (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| beyond_size | CFDP | a copy of ION's segment placed beyond the end of the file | segment_beyond_file_size, data_beyond_eof | CFDP T1: data_beyond_eof, segment_beyond_file_size | data_beyond_eof (CFDP T1, 1), segment_beyond_file_size (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| eof_size_wrong | CFDP | ION's EOF declares 100 octets less | size_conflict, data_beyond_eof | CFDP T1: data_beyond_eof, size_conflict | data_beyond_eof (CFDP T1, 1), size_conflict (CFDP T1, 1), file_checksum_mismatch (CFDP T2, 1), file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), file_size_bad (CFDP T2, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 12 (counts 280664 to 280675) |
| eof_checksum_wrong | CFDP | one bit of ION's EOF checksum turned | file_checksum_mismatch | CFDP T2: file_checksum_mismatch | file_checksum_mismatch (CFDP T2, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| missing_segment | CFDP | ION's middle segment left out | file_incomplete | CFDP T2: file_incomplete | file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 12 (counts 280664 to 280675) |
| sum_preserving_swap | CFDP | two 4-octet words of ION's segment swapped: the modular checksum does not change | file_md5_bad | only the published checksum: file_md5_bad | file_md5_bad (CFDP T2, 1) | deliver: a changed file | quarantine | deliver | 12 (counts 280664 to 280675) |
| truncated_pdu | CFDP | ION's segment cut 10 octets short | file_incomplete | CFDP T2: file_incomplete | file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 12 (counts 280664 to 280675) |
| bad_crc | CFDP | ION's segment given a CRC, and the CRC is wrong | file_incomplete | CFDP T2: file_incomplete | file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 12 (counts 280664 to 280675) |
| late_segment | CFDP | a forged copy of ION's segment after the file is complete | pdu_after_decision | CFDP T0: pdu_after_decision | pdu_after_decision (CFDP T0, 1) | deliver: the cargo | deliver | deliver | none (delivered) |
| wrong_destination | CFDP | ION's segment addressed to entity 99 | wrong_destination | CFDP T0: wrong_destination | wrong_destination (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| trailing | CFDP | 7 octets after ION's segment in its record | trailing_octets | CFDP T0: trailing_octets | trailing_octets (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| cancel_then_continue | CFDP | a copy of ION's EOF that cancels, then the rest | transfer_cancelled | CFDP T1: transfer_cancelled | transfer_cancelled (CFDP T1, 1), file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 12 (counts 280664 to 280675) |
| checksum_unverifiable | CFDP | ION's Metadata names checksum type 3, one segment forged | checksum_type_unsupported, file_checksum_unverified | CFDP T0: checksum_type_unsupported | checksum_type_unsupported (CFDP T0, 1), file_checksum_unverified (CFDP T2, 1), file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), packets_lost (packets T1, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 12 (counts 280664 to 280675) |
| name_escapes | CFDP | ION's destination name climbs out of the receiving directory | destination_path_escapes | CFDP T0: destination_path_escapes | destination_path_escapes (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| name_control | CFDP | a zero octet in ION's destination name | name_has_control_octets | CFDP T0: name_has_control_octets | name_has_control_octets (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| name_length_overrun | CFDP | both name lengths of ION's Metadata say 255 with 3 octets present (NASA CF issue 491) | body_malformed, file_incomplete | CFDP T0: body_malformed | body_malformed (CFDP T0, 1), file_incomplete (CFDP T2, 1) | kept | quarantine | quarantine | 12 (counts 280664 to 280675) |
| filestore_delete | CFDP | a filestore request (delete a file) appended to ION's Metadata | filestore_request_present | CFDP T0: filestore_request_present | filestore_request_present (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| faults_ignored_and_forged | CFDP | ION's Metadata tells the receiver to ignore a checksum failure, then a forged segment comes first | fault_handler_override, repeated_data_differs, faults_silenced_then_data_conflict | CFDP T0: fault_handler_override | fault_handler_override (CFDP T0, 1), faults_silenced_then_data_conflict (CFDP T1, 1), repeated_data_differs (CFDP T1, 1), file_checksum_mismatch (CFDP T2, 1), file_content_rejected (CFDP T2, 1), file_md5_bad (CFDP T2, 1), packets_lost (packets T1, 1), stream_desynchronised (packets T2, 1) | deliver: a changed file | quarantine | quarantine | 12 (counts 280664 to 280675) |
| proxy_put | CFDP | a reserved message (proxy put request) appended to ION's Metadata | proxy_operation_requested | CFDP T0: proxy_operation_requested | proxy_operation_requested (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| option_overrun | CFDP | an option appended to ION's Metadata says 9 octets with 1 present (NASA CF issue 537) | options_malformed | CFDP T0: options_malformed | options_malformed (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| eof_five_options | CFDP | five fault locations appended to ION's EOF (No error) | option_not_allowed, too_many_options | CFDP T0: option_not_allowed, too_many_options | option_not_allowed (CFDP T0, 1), too_many_options (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| mode_changed | CFDP | ION's segment claims acknowledged mode | header_changed | CFDP T0: not_class1 | not_class1 (CFDP T0, 1), header_changed (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| offset_near_4g | CFDP | a copy of ION's segment at offset 2^32 - 16 (F' issue 5583) | offset_beyond_limit, segment_beyond_file_size | CFDP T0: offset_beyond_limit | offset_beyond_limit (CFDP T0, 1), data_beyond_eof (CFDP T1, 1), segment_beyond_file_size (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| data_before_metadata | CFDP | a copy of ION's segment beyond the file, before ION's Metadata (F' pull request 6363) | data_beyond_metadata | CFDP T1: data_beyond_eof, data_beyond_metadata | data_beyond_eof (CFDP T1, 1), data_beyond_metadata (CFDP T1, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| nak_backwards | CFDP | a NAK on ION's header whose segment request runs backwards | nak_range_invalid, not_class1 | CFDP T0: nak_range_invalid, not_class1 | nak_range_invalid (CFDP T0, 1), not_class1 (CFDP T0, 1) | deliver: the cargo | quarantine | quarantine | 12 (counts 280664 to 280675) |
| late_ack_on_class1_link | CFDP | an ACK of the EOF on ION's header after the file is complete, on a link that is one-way Class 1 | not_class1 | CFDP T0: not_class1 | not_class1 (CFDP T0, 1) | deliver: the cargo | deliver | deliver | none (delivered) |
| late_eof_replayed | CFDP | ION's EOF sent eight more times after the transfer ended (CVE-2026-67973) | pdu_replayed_after_end | CFDP T0: pdu_replayed_after_end | pdu_replayed_after_end (CFDP T0, 5) | deliver: the cargo | deliver | deliver | none (delivered) |

Legal captures:

| Capture | What was done | Rules that fired | Measure | Enforce | Alone | Delivered file is the cargo |
|---|---|---|---|---|---|---|
| as_recorded | ION's transfer, unchanged | none | deliver | deliver | deliver | yes |
| good_out_of_order | ION's segments in random order, its EOF before the last two | none | deliver | deliver | deliver | yes |
| good_duplicates | ION's Metadata, every tenth segment and its EOF sent twice, unchanged | none | deliver | deliver | deliver | yes |

ION's PDUs: 32 of 32 attacks named by the rule written for them; wrong decisions 0; false alarms 0.

Self-audit violations: 0. Self-audit errors: 0. Check errors: 0.
