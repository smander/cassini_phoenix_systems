# ION CFDP over Bundle Protocol: `cfdp-ion-2`

ION 4.2.0 `cfdptest`, Class 1 (unacknowledged), modular checksum, 1,024-octet segments.
Cargo: 12 real Sentinel-1 packets (192,592 octets, from annexa/tests/fixtures/s1real/excerpt-vv.dat),
node 1 to node 3 through the relay (node 2), bundles to ipn:3.65.

| Where | PDUs | CFDP gate (enforce, catalogue, packet check) | Delivered file equals the cargo |
|---|---|---|---|
| ION's receiver on node 3 | - | - | yes |
| the relay's bundle gate (node 2) recording | 191 (1 Metadata, 189 File Data, 1 EOF) | no finding, delivered | yes |
| the dish's bundle gate (node 3) recording | 191 | no finding, delivered | yes |

UDP receive errors on the relay: 0.

The first run, `cfdp-ion-1`, lost the last 7 bundles at the relay (kernel `RcvbufErrors 7`):
the bundle gate checked one datagram per turn of its loop while the burst waited in the
socket buffer. ION's receiver kept an incomplete file of 187,392 octets; the CFDP gate on the
relay's recording reported `file_incomplete`. The bundle gate now takes every waiting
datagram before checking any.

## `cfdp-ion-crc32c`

The same transfer with ION's CRC32C checksum (checksum type 2 on both entities). ION's file
equals the cargo; the CFDP gate on the relay's and the dish's recordings verified ION's
CRC32C (checksum type 2, checksum_ok 1), no finding, delivered file equals the cargo.


## `cfdp-ion-32m`: a full 32 MiB piece of a real product

```
python3 testbed/cfdp_ion.py --label cfdp-ion-32m --cargo PRODUCT.SAFE/s1d-iw-raw-s-vv-...-00a91d.dat \
    --packets 2144 --name s1d-iw-raw-s-vv-20261118t173833-20261118t173905-005525-00a91d.dat.part001
```

Cargo: the first 2,144 packets of the VV measurement file of
`S1D_IW_RAW__0SDV_20261118T173833_20261118T173905_005525_00A91D_EE9B` (33,552,564 octets), the
same octets as piece 1 of 27 in [product.md](../product.md). ION 4.2.0 `cfdptest`, Class 1,
modular checksum, 1,024-octet segments, contacts of 287 s at 150,000 octets per second.

| Where | PDUs | CFDP gate (enforce, catalogue, packet check) | Delivered file equals the cargo |
|---|---|---|---|
| ION's receiver on node 3 | - | - | yes, after 275 s |
| the relay's bundle gate (node 2) recording | 32,769 (1 Metadata, 32,767 File Data, 1 EOF) | no finding, delivered | yes |
| the dish's bundle gate (node 3) recording | 32,769 | no finding, delivered | yes |

UDP receive errors: 0 on the relay, 0 on the dish. About 118 bundles per second.

What a file of this size needed:

- **ION's memory.** With ION's defaults (2 MB heap, 1 MB SDR working memory) `cfdptest` could
  not prepare a 4,533,152-octet file: "Not enough available SDR working memory", "CFDP failed
  creating file data PDU", and `bpclock` and `rfxclock` ended. `testbed/ion.ionconfig` now
  gives every node a 200 MB heap and 100 MB of each working memory.
- **A slower contact.** In a 4,533,152-octet trial at 1,000,000 octets per second ION sent
  about 320 bundles per second and the relay's ION forwarded about 200; the relay's kernel
  dropped 374 datagrams (`RcvbufErrors 374`) at ION's `udpcli`. The relay's bundle gate had
  recorded all 4,429 PDUs (CFDP gate: delivered, equals the cargo); the dish saw 4,055, ION's
  receiver kept an incomplete file of 3,459,072 octets, and the CFDP gate on the dish's
  recording reported `file_incomplete` and kept it back. `testbed/cfdp_ion.py` now defaults to
  150,000 octets per second and makes the contacts as long as the file needs.
- **Fresh nodes.** On nodes that had been up for 13 hours ION's working memory was exhausted
  before the transfer started. Recreate the containers before a run.

## What the bundle gates say about these bundles

In every run on this page the bundle gates were in measure mode: they record and forward. Their
tiers 0 and 1 accepted every bundle. Their tier 2 flagged every bundle (`magic`,
`product_type`, `declared_equals_actual`, `body_crc`, `legal_unit`), in the default and in the
products profile: tier 2 expects the payload to be a product of the test bed's own format,
and a CFDP PDU is not one. In enforce mode the bundle gates would have kept these transfers
back. The bundle gate has no setting yet for bundles that carry CFDP PDUs; the CFDP gate
checks the recordings after the transfer and is not in the live path.
