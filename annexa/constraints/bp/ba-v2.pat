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

# No two fragments cover the same bytes, in whatever order they arrive (identical
# duplicates excepted).
P(overlapping_fragments) = B('receiveFrag', [o == OFF && l == LEN, 1]).B('*')*
                          .B('receiveFrag', [OFF < o + l && o < OFF + LEN && (OFF != o || LEN != l), 1]),

# A gap between neighbours of the store view (head and tail included, through the
# boundary entries) once no planned contact can bring the missing bytes.
P(unfillable_gap) = B('storeFrag', [e == OFF + LEN, 1]).B('storeFrag', [OFF > e && MORE == 0, 1]),

# Node-wide: bytes held for incomplete units stay within the reassembly budget.
P(partial_store_over_budget) = B('holdFrag', [1, HELD > 65536]),

# Issued by central, constraint set v2: SAPLE pattern hdr_total_mismatch confirmed (Concrete) on central/models/reject_set_6.spl, run run1-20261116-230951;
# twin: fires on set 6, on none of 2 controls.
P(hdr_total_mismatch) = B('receiveFrag', [OFF == 0 && HDR >= 0 && HDR + 16 != TOTAL, 1]),
