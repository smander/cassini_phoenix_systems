# T2 specification, version 4: the legal combined unit. Either a well-formed SNT2 product,
# or a Copernicus product whose envelope is honest and whose size and MD5 are the ones the
# catalogue publishes; in both cases what this node reassembled (SHADOW_MATCH -1: no copy).
S(legal_unit) = B('unit', [SHADOW_MATCH != 0 &&
                           ((PRODUCT == -1 && SIZE >= 16 && MAGIC_OK == 1 && TYPE == 1 && DECLARED == ACTUAL && BODY_CRC_OK == 1)
                            || (PRODUCT == 1 && ENVELOPE_OK == 1 && PRODUCT_KNOWN == 1 && SIZE_OK == 1 && MD5_OK == 1)), 1]),
