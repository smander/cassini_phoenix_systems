# T2 rules, version 3 (same as version 1 until wave 2 adds shadow_mismatch): the combined unit, before the application sees it (Behavior
# Algebra attack patterns over unit). These restate the Round 1 JSON Tier 2 checks of
# constraints/v1.json under the same names; SIZE >= 16 guards keep a short unit to
# the one reason `structure`, as pkg/tier2.py did.

# The unit is at least a product header.
P(structure) = B('unit', [SIZE < 16, 1]),

# The header starts with the SNT2 magic.
P(magic) = B('unit', [SIZE >= 16 && MAGIC_OK == 0, 1]),

# The product type is one this mission knows.
P(product_type) = B('unit', [SIZE >= 16 && TYPE != 1, 1]),

# The header declares exactly the body the unit carries.
P(declared_equals_actual) = B('unit', [SIZE >= 16 && DECLARED != ACTUAL, 1]),

# The body checksum in the header matches the declared body.
P(body_crc) = B('unit', [SIZE >= 16 && BODY_CRC_OK == 0, 1]),

# [H7] the unit ION delivered differs from what this node reassembled (wave 2)
P(shadow_mismatch) = B('unit', [SRC == 2 && SHADOW_MATCH == 0, 1]),
