# A radar picture from the packets that passed the gate

![Radar picture of the Gulf of Lion coast in false colour](picture-colour-1500.jpg)

Made on 2026-11-19 from the two measurement files of
`S1D_IW_RAW__0SDV_20261118T173833_20261118T173905_005525_00A91D_EE9B` (Sentinel-1D, IW mode),
read from the 51 pieces the CFDP gate delivered in [../product.md](../product.md).
Nothing in it comes from ESA's processed products. Red is the VV channel, green is VH, blue is
their ratio. North is roughly up (about 14 degrees west of north); the area is about 252 km
wide and 212 km tall. Contains modified Copernicus Sentinel data 2026.

The pieces are the measurement files cut at packet boundaries, and every one was delivered
unchanged, so the files themselves give the same picture. A product run no longer keeps the
pieces it delivered; to make the picture again:

```
SAFE=datasets/raw/S1D_IW_RAW__0SDV_20261118T173833_20261118T173905_005525_00A91D_EE9B.SAFE
python3 tools/s1image.py make --vv $SAFE/s1d-iw-raw-s-vv-20261118t173833-20261118t173905-005525-00a91d.dat \
    --vh $SAFE/s1d-iw-raw-s-vh-20261118t173833-20261118t173905-005525-00a91d.dat --out runs/s1-picture/repo2
```

A detail at full size, 82 m per pixel (Montpellier, the coastal lagoons, the Camargue). It is cut
by hand from `picture-colour.png`, pixels 1150 to 2450 across and 1480 to 2180 down; the tool has
no command for it:

![Detail of the radar picture](picture-detail.jpg)

## Numbers

| | VV | VH |
|---|---|---|
| Packets | 51,708 | 51,708 |
| Echo packets (FDBAQ), decoded to the end of their user data | 51,204 of 51,204 | 51,204 of 51,204 |
| Sample values | 2,316,176,928 | 2,316,176,928 |
| Blocks of 128 samples by bit rate code 0 / 1 / 2 / 3 / 4 | 1,325,113 / 1,008,211 / 1,673,586 / 501,057 / 53,065 | 4,463,156 / 74,626 / 22,309 / 941 / 0 |
| Bursts focused | 36 (35 whole, and the first one, of which the product holds the last 209 pulses) | 36 |
| Time to check, index, decode and focus | 70 s | 71 s |

Picture: 3,082 x 2,590 pixels of 81.8 m, zero-Doppler time 0.7 s to 31.8 s after the first
packet, ground range 368 km to 620 km from the track.

| Sub-swath | Pulses per whole burst | PRF, Hz | Doppler centroid rate measured in the whole bursts, Hz/s (VV) | Nominal, Hz/s | Centroid at zero steering, Hz |
|---|---|---|---|---|---|
| IW1 (swath number 10) | 1,409 | 1,717.1 | 7,564 to 7,626 | 7,598 | -38 to -30 |
| IW2 (11) | 1,548 | 1,451.6 | 4,612 to 4,732 | 4,681 | -40 to -3 |
| IW3 (12) | 1,410 | 1,685.8 | 6,548 to 6,726 | 6,676 | -36 to -4 |

"Nominal" assumes 0.002 degrees of steering per azimuth beam address step. It is used to unwrap
the measured centroid, and in place of a measured rate for a piece of fewer than 1,000 pulses
(here the first burst of IW1, 209 pulses, nominal rate 7,554 Hz/s).

## What was checked

- **The Huffman codes.** The specification gives them only as drawings (figures 4-7 to 4-11).
  Its worked examples spell out two of them (BRC 2, code 5 and BRC 3, code 9), and the decoder
  has those (`test_codes_of_the_worked_examples`). With the full set every echo packet of both
  channels ends exactly at the end of its user data or 2 octets before it (the user data is
  filled to a multiple of 4 octets). That does not tell two codes of equal length apart; what
  does is that, in real packets, the counts fall from each magnitude code to the next
  (`test_real_packets_of_every_bit_rate`, on two packets that use all five bit rate codes).
- **The tables.** The tests carry their own copy of the reconstruction levels, the simple
  reconstruction values, 26 sigma factors and the codes, and check every row.
- **The chirp.** During development, over land, correlating with the chirp rebuilt from the
  header fields raised the range detail of 256 averaged pulses from 0.0009 (raw) to 0.146, and
  with the conjugate chirp it stayed at 0.0008. The script that measured this is not in the
  repository. What is: the self-test checks that the three sub-swaths' header codes give
  Sentinel-1's bandwidths (56.5, 48.3 and 42.8 MHz) and a start frequency of minus half of it.
- **Focusing.** `tools/s1image.py selftest` puts 45 synthetic targets under a steered beam and
  finds each within one row of its place with at least 98.4% of its power within one row. It
  fails with the focusing phase removed (92.3%), halved (96.9%) or reversed (76%), with the chirp
  or the position sign reversed, and with pulse times that ignore missing pulses. The targets
  and the focusing share one geometry, so a wrong satellite speed is not seen by it.
- **Missing packets.** With 200 packets removed from the middle of a real burst, the tool
  reports the missing pulses, focuses the two pieces by themselves and leaves the hole empty;
  the rest of that burst matches the whole-file picture at a shift of 0 rows (correlation
  0.98). Before the independent review it shifted that burst by 10 to 25 rows without a word.
- **Against ESA's preview** of the same pass (`S1D_IW_GRDH_1SDV_20261118T173837_..._F62C`,
  297 x 193 pixels): the same sea, coastline, river and lagoons, by eye. ESA draws south at the
  top. No pixel-by-pixel comparison was made.

## Limits

- **Not calibrated.** Each sub-swath is divided by its own smooth range profile; faint joins
  between sub-swaths show over the sea. Brightness is not a radar cross-section.
- **Not a map.** Rows are zero-Doppler time and columns are ground range on a sphere; no
  terrain, no projection. Place names are read from the shapes.
- **Orbit by hand.** Speed (7,592 m/s) and orbit radius (7,069.8 km) are defaults of the tool,
  taken from this product's ancillary words; another product needs `--speed` and
  `--orbit-radius`.
- **One product, IW mode only.** Other modes and satellites were not tried.
- **Decoding is not an integrity check.** Of 200 single-bit changes in a real packet 179
  still decode to the end; the gate's rules and checksums are what detect a change.
- **Needs numpy and scipy** (Pillow to write pictures): the only part of the repository that
  is not standard-library Python or C without libraries. Without them the test is skipped.
- Azimuth resolution is that of 64-pulse blocks (about 85 m); ESA's products are finer.
- `mosaic` and `pictures` (joining the sub-swaths, stretching, writing files) have no test of
  their own; they are exercised only by making this picture.
- Slant range of the first sample: `rank * PRI + SWST + 320 / (8 f_ref)`, as section 3.2.5.11
  says. The first version subtracted the last term (320 m too near); the review caught it.
