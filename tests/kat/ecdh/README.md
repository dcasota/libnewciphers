# Test vectors for nc_ecdh

All originals were downloaded on 2026-12-19. The files here were written by
`src/ecdh/tools/convert_vectors.py` from the originals; the conversion copies hex strings and
changes only the layout (rules in the script header and below). No expected value was computed
by the library or by any other code.

| File | What it is | Source (original, SHA-256 of the original) |
|---|---|---|
| `KAS_ECC_CDH_PrimitiveTest.txt` | **NIST CAVP**, "ECC CDH Primitive (SP800-56A Section 5.7.1.2)", CAVS 14.1. 25 vectors per curve: peer key `QCAVSx/y`, own private key `dIUT`, own public key `QIUTx/y`, shared secret `ZIUT`. | https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip (zip `5fff0925…b0ea39`), file `KAS_ECC_CDH_PrimitiveTest.txt` (`456068d3f8aad8ac62a03d19ed3173f00ad51f42b51aeab4753c20f30c01cf23`). **Trimmed** to the sections `[P-256]`, `[P-384]` (P-192, P-224, P-521 and the binary curves dropped: the library has P-256 and P-384 only); lines unchanged. |
| `KeyPair.rsp` | **NIST CAVP**, FIPS 186-4 ECDSA "Key Pair", CAVS 11.0. 10 pairs `d`, `Qx`, `Qy` per curve. | https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-4ecdsatestvectors.zip (zip `fe47cc92…824752`), file `KeyPair.rsp` (`a85cc17bf78868326dffde6ebfc298987fe187606d406ba5dd417d491d67411d`). Trimmed to the same two sections. |
| `PKV.rsp` | **NIST CAVP**, FIPS 186-4 ECDSA "PKV" (public-key validation), CAVS 11.0. 12 keys per curve with `Result = P` or `F (1 - Q_x or Q_y out of range)` / `F (2 - Point not on curve)`. | Same zip, file `PKV.rsp` (`1d33551c1a199b1fc2b0e4075cdfd52d4830503ef37e6b16f04ce617d524f3f1`). Trimmed to the same two sections. |
| `rfc5903_sec8.txt` | **RFC 5903** (June 2010), Section 8: one Diffie-Hellman exchange per curve (8.1 256-bit, 8.2 384-bit random ECP group; 8.3, the 521-bit group, is not copied): `i`, `gix`, `giy`, `r`, `grx`, `gry`, `girx`, `giry`. | https://www.rfc-editor.org/rfc/rfc5903.txt (`939fab548a6e6bb49a5b3c4dd24a3c5df54a46645447b2d6f4df4fd88ff2d69f`). Values copied by the script, blanks between the 32-bit groups removed. |
| `wycheproof_ecdh_ecpoint.txt` | **Project Wycheproof**, ECDH with raw point encoding: `ecdh_secp256r1_ecpoint_test.json` (355 tests: 330 valid, 24 invalid, 1 acceptable), `ecdh_secp384r1_ecpoint_test.json` (790: 771 / 18 / 1); 1,145 tests. `ecdh_secp521r1_ecpoint_test.json` is not converted (no P-521 in the library). Flags: `InvalidCurveAttack` (public key is a low-order point on the twist), `WrongCurve`, `InvalidEncoding`, `CompressedPoint`, `InvalidCompressedPublic`, `EdgeCaseSharedSecret`, `EdgeCaseEphemeralKey`, `EdgeCaseDoubling`, `AdditionChain`, `CVE-2017-8932`, `CVE_2017_10176`, `Normal`. | https://github.com/C2SP/wycheproof, directory `testvectors_v1/`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14). SHA-256 of the two JSON files: `648f16d0…6dd9f886`, `ffa7835f…56c6dca3`. Licence: Apache-2.0. **Converted from JSON to text** (the C and Rust tests have no JSON parser): every test of every group, fields `tcId`, `comment`, `flags`, `public`, `private`, `shared`, `result` copied verbatim. The two files are not trimmed (0.6 MB). |
| `own_public_keys.txt` | **SELF-MADE, not a standard.** 164 public keys for the validation tests, 32 valid and 132 invalid (82 per curve: 20 points on a curve with another `b`, 32 twist points, coordinates with `p` added, range cases, 16 valid points). | `src/ecdh/tools/gen_own_invalid.py` (Python integers only, fixed seed, no library code). The verdict of each record follows from the curve equation and is asserted by the script. |

How the vectors are used (the same in `tests/test_ecdh.c`, `src_rust/nc_ecdh/tests/kat.rs`,
`src_python/tests/test_ecdh.py`):

- CAVP CDH: `public_from_private(dIUT) == QIUT`, `shared_secret(dIUT, QCAVS) == ZIUT`.
- CAVP KeyPair: `public_from_private(d) == Q`; in addition `keypair()` with an RNG that returns the
  candidate `c = d - 1` must return `(Q, d)` (FIPS 186-5 A.4.2: `d = c + 1`).
- CAVP PKV: `validate_public` must agree with `Result`. 8 of the 24 keys have a coordinate
  `>= 2^(8 * field bytes)`, which has no fixed-length encoding at all; they are counted as "not
  encodable" (all have `Result = F`).
- RFC 5903: both public keys and the shared secret from both sides. (`giry` is checked only by the
  Python test, with its reference arithmetic.)
- Wycheproof: `valid` must give `shared`; `invalid` **and** `acceptable` must be rejected by
  `validate_public` and by `shared_secret`, with the output zeroed (the single `acceptable` test
  per curve is a compressed point, which this library does not implement). `private` is an
  integer in hex (shorter than the field, or with a leading `00` byte): the tests convert it to
  the fixed length. 12 keys have another length than the uncompressed encoding; in C, where the
  API takes a fixed-length buffer, they are rejected by the length check of the test harness (the
  caller's duty), in Rust and Python by the library.
- The counts above are asserted by the tests, so a changed file fails instead of silently
  skipping cases.

To rebuild: download the originals into one directory, check the SHA-256 values, then
`python -I src/ecdh/tools/convert_vectors.py <originals> tests/kat/ecdh` and
`python -I src/ecdh/tools/gen_own_invalid.py tests/kat/ecdh/own_public_keys.txt`.

SHA-256 of the files here: `KAS_ECC_CDH_PrimitiveTest.txt` `15a21c91…94bc774f`, `KeyPair.rsp`
`656abd58…32eef12c`, `PKV.rsp` `b43be707…2d67a3f0`, `rfc5903_sec8.txt` `155d2786…0f17703a`,
`wycheproof_ecdh_ecpoint.txt` `277fbcc2…03c72a86`, `own_public_keys.txt` `2efcc71d…eece5717`.
