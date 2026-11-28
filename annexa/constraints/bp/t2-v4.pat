# T2 rules, version 4: the combined unit. SNT2 checks (guarded by PRODUCT == -1, so they
# never fire on a Copernicus product), product checks against the uplinked catalogue, and
# shadow_mismatch for both. Earlier text of version 3 follows: the combined unit, before the application sees it (Behavior
# Algebra attack patterns over unit). These restate the Round 1 JSON Tier 2 checks of
# constraints/v1.json under the same names; SIZE >= 16 guards keep a short unit to
# the one reason `structure`, as pkg/tier2.py did.

# The unit is at least a product header.
P(structure) = B('unit', [PRODUCT == -1 && SIZE < 16, 1]),

# The header starts with the SNT2 magic.
P(magic) = B('unit', [PRODUCT == -1 && SIZE >= 16 && MAGIC_OK == 0, 1]),

# The product type is one this mission knows.
P(product_type) = B('unit', [PRODUCT == -1 && SIZE >= 16 && TYPE != 1, 1]),

# The header declares exactly the body the unit carries.
P(declared_equals_actual) = B('unit', [PRODUCT == -1 && SIZE >= 16 && DECLARED != ACTUAL, 1]),

# The body checksum in the header matches the declared body.
P(body_crc) = B('unit', [PRODUCT == -1 && SIZE >= 16 && BODY_CRC_OK == 0, 1]),

# [H7] the unit ION delivered differs from what this node reassembled (wave 2)
P(shadow_mismatch) = B('unit', [SRC == 2 && SHADOW_MATCH == 0, 1]),

# ---- Copernicus products (envelope CPR1), checked against the uplinked catalogue ----

# [P1] where products are expected, a unit without a product envelope, or one whose envelope lies
P(product_envelope_bad) = B('unit', [PRODUCT == 0 || (PRODUCT == 1 && ENVELOPE_OK == 0), 1]),
# [P2] a product the catalogue does not list
P(product_unknown) = B('unit', [PRODUCT == 1 && ENVELOPE_OK == 1 && PRODUCT_KNOWN == 0, 1]),
# [P3] a catalogued product whose size is not the published size (truncated, padded)
P(product_size_bad) = B('unit', [PRODUCT_KNOWN == 1 && SIZE_OK == 0, 1]),
# [P4] a catalogued product whose MD5 is not the published MD5 (tampered, substituted)
P(product_checksum_bad) = B('unit', [PRODUCT_KNOWN == 1 && MD5_OK == 0, 1]),
