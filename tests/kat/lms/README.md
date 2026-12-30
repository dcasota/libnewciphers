# Test data of nc_lms (LMS / HSS signature verification)

Read by `tests/test_lms.c`, `src_rust/nc_lms/tests/kat.rs`, `src_python/tests/test_lms.py` and
(the two IETF files) `src_python/tests/test_native_cross.py`. Every file is converted by
`tools/convert_lms.py` (format conversion only, no value computed; the format is described at
the top of the script). Repeat and check the conversion with

    python -I tests/kat/lms/tools/convert_lms.py fetch   <new empty directory>
    python -I tests/kat/lms/tools/convert_lms.py check   <that directory> tests/kat/lms

`fetch` compares the SHA-256 of every downloaded file with the table below; `check` converts
again, compares byte for byte, and reads every record file back with a second reader.

| File | Source | Content |
|---|---|---|
| `rfc8554_testcases.txt` | RFC 8554 (April 2019), Appendix F "Test Cases", `https://www.rfc-editor.org/rfc/rfc8554.txt` (SHA-256 `d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055`), fetched 2026-12-30; SHA-256 of the converted file `b6624bfb231c62b3e559e42b1be811ff7706b6a97e3dda85e5d03b0008e8b783` | Both test cases: HSS public key, message, HSS signature. Two levels each: test case 1 LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8 on both levels; test case 2 LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4, then LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8. The private keys of the appendix are not copied. |
| `draft_fluhrer_lms_more_parm_sets_19.txt` | draft-fluhrer-lms-more-parm-sets-19 (12 February 2025), Appendix A "Test Cases", the XML source `https://www.ietf.org/archive/id/draft-fluhrer-lms-more-parm-sets-19.xml` (SHA-256 `e5d4c88485e544064fe2c8502a691183597733045079dbfc0b81cd47fd656c26`), fetched 2026-12-30; SHA-256 of the converted file `9e86e57e8e784357f431460f54968739df80b42292a99a963822307aea368f5d` | All 4 test cases, one level each: 1 LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W8, 2 LMS_SHAKE_M24_H5 / LMOTS_SHAKE_N24_W8, 3 LMS_SHAKE_M32_H5 / LMOTS_SHAKE_N32_W8, 4 LMS_SHA256_M24_H20 / LMOTS_SHA256_N24_W4. The XML source is the form the draft was written in; the text rendering of revision 19 (SHA-256 `96a87820d650935c1bf29054ff901fdbc38ab18a1703413b1c1425860d0954d2`) gives the same values for all four test cases (checked with the converter's parser on 2026-12-30). |
| `acvp_lms_sigver.txt` | NIST ACVP, <https://github.com/usnistgov/ACVP-Server>, `gen-val/json-files/LMS-sigVer-1.0/internalProjection.json` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01; SHA-256 `298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd`); converted file `0bf1f2190875bb36741dc2b19b7c903acd6bed0b5549b4cad3afd1cf12e7f76c` | 8 sigVer tests in 2 groups (LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W1, LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_W2): 2 valid, 2 each "modify message", "modify signature", "modify signature header". |
| `acvp_lms_sigver_sp800208.txt` | the same, `LMS-sigVer-SP800-208` (SHA-256 `015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf`); converted file `7ebeef8e874ee99f3334056f1036f477f4225961db1d9a3797d06b61f08d0f8d` | 8 sigVer tests, the same two parameter sets and kinds, with `messageLength`. |
| `acvp_lms_siggen.txt` | the same, `LMS-sigGen-1.0` (SHA-256 `32c6d19ce7af41eac61f2cb005c63a2eaaf5bbed2d6942954e23cece4bc2cbdc`); converted file `977aae9e0ebe821a3dddc15d62e0df530f4f4fbf2f704be003e004390c0b9ffb` | 20 signatures (10 per parameter set) with the public key of their group. This library does not sign; the tests verify each expected signature under that key, so the file serves as 20 more valid verification vectors. |
| `acvp_lms_siggen_sp800208.txt` | the same, `LMS-sigGen-SP800-208` (SHA-256 `10c3cd4be12a8cf58bf4c3e2cf63b61b88688e7e7a9892eda01373538227968e`); converted file `3dee4bd263919c9c0c02cd2c2f2936d8e731d6b82292926d17aef7f20907d370` | 42 signatures (32 for LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W1, 10 for LMS_SHA256_M24_H10 / LMOTS_SHA256_N24_W2), used the same way. |
| `LICENSE.acvp` | the section "License" of `README.md` of ACVP-Server at that commit (SHA-256 of `README.md` `46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39`), unchanged; written and checked by the converter | The NIST software notice, the licence of the ACVP files. Source of the data: the National Institute of Standards and Technology. |
| `tools/convert_lms.py` | written for libnewciphers | The converter. |

Sizes: 763,200 bytes for the six record files, the largest `acvp_lms_siggen_sp800208.txt`
with 397,333 bytes; below the 2 MB of `docs/CONVENTIONS.md`.

What the tests do with them (all records in every language, in the default run): every HSS
signature through `nc_lms_hss_verify`, every LMS signature inside it through `nc_lms_verify`
(for the RFC's two-level signatures: the signed public key of level 1 is the message of the
level-0 signature); every ACVP signature through `nc_lms_verify` with the expected result, and
with the 4-byte prefixes of L = 1 through `nc_lms_hss_verify` with the same result. Invalid
inputs (truncations, extensions, typecodes, q, levels, flipped bits, mutations) are derived
from these vectors in the test programs.

## Licences of the IETF documents

RFC 8554: "Copyright (c) 2019 IETF Trust and the persons identified as the document authors.
All rights reserved. This document is subject to BCP 78 and the IETF Trust's Legal Provisions
Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of
publication of this document." The draft carries the same notice for 2025 and adds that Code
Components extracted from it are under the Revised BSD License (Section 4.e of the Trust Legal
Provisions). Only the test values are copied (hex data; no text of either document), with the
document named in the header of each file.

## Coverage, and what no external vector covers

The external vectors cover the hash functions SHA-256 (RFC), SHA-256/192 (draft, ACVP),
SHAKE256/256 and SHAKE256/192 (draft), the Winternitz widths 1 and 2 (ACVP), 4 (RFC, draft) and
8 (RFC, draft), the tree heights 5, 10 (RFC, ACVP) and 20 (draft), and HSS with one and two
levels. Not covered by an external vector: heights 15 and 25, SHAKE with w = 1, 2 or 4, and HSS
with more than two levels. The code for these is the same as for the covered ones (the
parameters come from one table; RFC 8554 Appendix B's formulas for p and ls are checked against
that table in all three languages), but no third-party signature exercises them. NIST ACVP's
LMS files at this commit contain only the two SHA-256/192 parameter sets listed above.
`LMS-keyGen-1.0` is not used: this library does not generate keys. Project Wycheproof has no
LMS or HSS file (tree of `C2SP/wycheproof`, branch `main`, 2026-12-30).
