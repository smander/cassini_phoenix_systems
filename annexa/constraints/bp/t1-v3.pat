# T1 rules, version 3: the partially combined set. Starts from constraints/ba-v2.pat
# (Round 1 baseline + central's hdr_total_mismatch) and adds attack wave 1.
# Tier 1 rules, version 1 (baseline), in Behavior Algebra form.
# Same rules as constraints/v1.json. Actions and operand names: constraints/bp.sem.
#
# A rule is a behavior over actions:
#   B('act', [pre, post])   one action; pre/post = conditions on the state before/after
#   B('act')                the action in any state      B('*')  any action
#   B(!'act')               any action except act         1       any value
#   .  next action    +  choice    *  repetition          B('*')*  a gap
# Lowercase names are pattern variables, bound by the first action that mentions
# them (o == OFF) and compared by later actions. Comparisons are unsigned.
#
# Tier 1 runs the twin on each held fragment set (receiveFrag in arrival order,
# then the storeFrag view) and on one node-wide trace (holdFrag), and flags a set
# when a rule is confirmed. The finding's address names the fragment that completed it.

# All fragments of one unit declare the same total ADU length (any two arrivals).
P(conflicting_total) = B('receiveFrag', [t == TOTAL, 1]).B('*')*.B('receiveFrag', [TOTAL != t, 1]),

# A fragment ends within the total it declares.
P(offset_out_of_range) = B('receiveFrag', [OFF + LEN > TOTAL, 1]),

# (Round 1's overlapping_fragments, which flags any overlap, is replaced by overlap_rewrite below:
# an overlap that repeats the bytes already held is a harmless retransmission.)

# A gap between neighbours of the store view (head and tail included, through the
# boundary entries) once no planned contact can bring the missing bytes.
P(unfillable_gap) = B('storeFrag', [e == OFF + LEN, 1]).B('storeFrag', [OFF > e && MORE == 0, 1]),

# Node-wide: bytes held for incomplete units stay within the reassembly budget.
P(partial_store_over_budget) = B('holdFrag', [1, HELD > 65536]),

# Issued by central, constraint set v2: SAPLE pattern hdr_total_mismatch confirmed (Concrete) on central/models/reject_set_6.spl, run run1-20261116-230951;
# twin: fires on set 6, on none of 2 controls.
P(hdr_total_mismatch) = B('receiveFrag', [OFF == 0 && HDR >= 0 && HDR + 16 != TOTAL, 1]),

# ---- attack wave 1 (docs/bp-features-and-attacks.md) ----

# [A1] an overlap whose bytes differ from the bytes already held (shadow copy)
P(overlap_rewrite) = B('storeFrag', [OVL_DIFF > 0, 1]),
# [A11] fragments of one unit disagree on fields every fragment must repeat
P(unit_fields_differ) = B('receiveFrag', [d == DST_NODE && s == DST_SVC && l == LIFETIME && f == FLAGS && r == RPT_NODE && c == CRC_TYPE, 1])
                        . B('*')* . B('receiveFrag', [DST_NODE != d || DST_SVC != s || LIFETIME != l || FLAGS != f || RPT_NODE != r || CRC_TYPE != c, 1]),
# [B4] fragments of one unit arrive from different neighbours
P(mixed_prev_node) = B('receiveFrag', [p == PREV_CL, 1]) . B('*')* . B('receiveFrag', [PREV_CL != p, 1]),
# [A13] a partial set held far too long, with no contact left that could complete it
P(set_too_old) = B('storeFrag', [SET_AGE > MAX_HOLD_MS && MORE == 0, 1]),
# [H1] the product header (once 16 bytes from offset 0 are held) has the wrong magic
P(bad_magic) = B('storeFrag', [HDR_MAGIC_OK == 0, 1]),
# [H2] an unknown product type
P(unknown_type) = B('storeFrag', [HDR_TYPE >= 0 && HDR_TYPE != 1, 1]),
# [H5] an overlap rewrites bytes of the product header
P(header_overlap) = B('storeFrag', [OVL_DIFF > 0 && OFF < 16, 1]),
# [H6] the header's set id is not the bundle's sequence number (unit swap)
P(header_set_mismatch) = B('storeFrag', [HDR_SET >= 0 && HDR_SET != SEQ, 1]),
# [G1] more partial sets open at this node than it allows (node-wide: a node finding)
P(too_many_open_sets) = B('nodeState', [OPEN_SETS > MAX_OPEN, 1]),
# [A8] more fragments than the unit's size needs at the minimum fragment size (tiny-fragment flood)
P(too_many_fragments) = B('storeFrag', [MIN_FRAG > 0 && N_FRAGS > TOTAL / MIN_FRAG + 1, 1]),
