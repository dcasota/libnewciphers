# Test vectors of nc_ascon

Nothing in this directory was produced by the code under test. The C, Rust and Python tests
read the same files: `tests/test_ascon.c`, `src_rust/nc_ascon/tests/kat.rs` and
`src_rust/nc_ascon/tests/external.rs`, `src_python/tests/test_ascon.py` and
`src_python/tests/test_ascon_external.py`.

| Files | What | Source |
|---|---|---|
| `LWC_AEAD_KAT_128_128.txt`, `LWC_HASH_KAT_128_256.txt`, `LWC_XOF_KAT_128_512.txt`, `LWC_CXOF_KAT_128_512.txt` | the KAT files of the reference implementation (1089 / 1025 / 1025 / 1089 vectors) | ascon-c; repository, commit and what the tests do: `src/ascon/README.md` |
| `wycheproof_ascon_sp800_232_aead128_test.txt` | Project Wycheproof, 252 tests of Ascon-AEAD128 | see "Project Wycheproof" below |
| `acvp_ascon_{aead128,hash256,xof128,cxof128}.txt` | NIST ACVP sample vector sets, 420 tests | see "NIST ACVP" below |
| `LICENSE.wycheproof` | Apache License 2.0, the licence of the Wycheproof file | the file `LICENSE` of the Wycheproof repository at the commit below, unchanged (SHA-256 `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd`) |
| `LICENSE.acvp` | the NIST software notice, the licence of the ACVP files | the section "License" of `README.md` of ACVP-Server at the commit below, unchanged; written and checked by the converter |

## Project Wycheproof

Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14), downloaded on 2026-12-22: the file
for Ascon-AEAD128 of SP 800-232. (The three files `ascon128_test.json`, `ascon128a_test.json`
and `ascon80pq_test.json` of that directory are for the pre-standard Ascon v1.2, which the
library does not implement.)

Licence: Apache-2.0, text in `LICENSE.wycheproof`; the repository has no `NOTICE` file. The
file here is a changed form of the original: converted by
`tools/wycheproof/convert_hpke_ascon.py`, which copies every test in file order and every value
unchanged, and computes nothing (not copied: `header` and the `effect` and `links` of the
notes). Fetch, check and convert as described in `tests/kat/hpke/README.md` (same script).

| File | Upstream file in `testvectors_v1/` | Tests | valid / invalid / acceptable | Groups | Bytes |
|---|---|---|---|---|---|
| `wycheproof_ascon_sp800_232_aead128_test.txt` | `ascon_sp800_232_aead128_test.json` | 252 | 128 / 124 / 0 | 1 | 87050 |

Total: 252 tests

| Upstream file | SHA-256 of the upstream file | SHA-256 of the converted file |
|---|---|---|
| `ascon_sp800_232_aead128_test.json` | `45605555aaf2fa9f35cc90dcbe3544c5c6d404918dac0e2e5b97170a42fa328b` | `dd8671092eca6b495d623606c11a72955daba82a431c8f5b4775aa4b4d2ad71f` |

Flags: `ModifiedTag` (114), `Pseudorandom` (89), `RateBoundary` (19), `ByteOrder` (16),
`ModifiedCiphertext` (7), `BytePattern` (3), `ModifiedInput` (3), `Ktv` (1). Every test has a
16-byte key, nonce and tag. All 252 tests run in each language: a valid test must encrypt to
`ct || tag` and decrypt to `msg`; an invalid one must fail to decrypt.

The record format is that of the HPKE files (`tests/kat/hpke/README.md`); the group has
`ivSize`, `keySize` and `tagSize` (bits), a test has `key`, `iv`, `aad`, `msg`, `ct`, `tag`.

## NIST ACVP

Source: <https://github.com/usnistgov/ACVP-Server>, directory `gen-val/json-files/`, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01), downloaded on 2026-12-22: the file
`internalProjection.json` (prompt and expected result of every test in one object) of the four
directories `Ascon-AEAD128-SP800-232`, `Ascon-Hash256-SP800-232`, `Ascon-XOF128-SP800-232`,
`Ascon-CXOF128-SP800-232`. They are sample vector sets (`isSample = true`).

Licence: the NIST software notice in `LICENSE.acvp` (the section "License" of the ACVP-Server
`README.md`, SHA-256 of that file
`46e2f346d7ba4755427bd34dac35b091567ebc6778838ab839565d5724525e39`). Source of the data: the
National Institute of Standards and Technology. The files here are a changed form: converted by
`tools/acvp/convert_xwing_ascon.py` on 2026-12-22 (format conversion only; every test in file
order, every value copied unchanged):

```
python -I tools/acvp/convert_xwing_ascon.py fetch   <new directory>
python -I tools/acvp/convert_xwing_ascon.py check   <that directory> tests/kat
python -I tools/acvp/convert_xwing_ascon.py convert <that directory> tests/kat
```

| File | ACVP directory | Tests | Byte-aligned (run) | Groups | Bytes |
|---|---|---|---|---|---|
| `ascon/acvp_ascon_aead128.txt` | `Ascon-AEAD128-SP800-232` | 240 | 1 | 4 | 66260 |
| `ascon/acvp_ascon_hash256.txt` | `Ascon-Hash256-SP800-232` | 60 | 12 | 1 | 61071 |
| `ascon/acvp_ascon_xof128.txt` | `Ascon-XOF128-SP800-232` | 60 | 3 | 1 | 56447 |
| `ascon/acvp_ascon_cxof128.txt` | `Ascon-CXOF128-SP800-232` | 60 | 1 | 1 | 15216 |

| `internalProjection.json` of | SHA-256 of the upstream file | SHA-256 of the converted file |
|---|---|---|
| `Ascon-AEAD128-SP800-232` | `0c5baffbab9000cd2329c1a2670f4d480e4e184c52e49f9c785f9baebeb15b1b` | `83cb38590df7c8d95c9bdc433c1d3056bc4725c5480b0b4b1e438d1dc4f1efbd` |
| `Ascon-Hash256-SP800-232` | `643274a80f256c517c2fbb34fca4eda13b6526d48f6f9387ad22ae6a515d0136` | `84f8f6afc7af240d720d02eef8fbc97f07d0bca55337dcd47b4e0de9a22934d1` |
| `Ascon-XOF128-SP800-232` | `66efeb34ae67c8ea01ef2fade03d9c61c3fc46a4a5c0a75cb5bb11627e66a983` | `c5231fae613b4a5ede6b76a7dd3ebf9a97467fe768cd4483853db0a1aad1ae36` |
| `Ascon-CXOF128-SP800-232` | `a387c6d9254a312a32c7bd23a23db68ec14fd1d8fe1d2854d07977642bd13db6` | `ca819a65cb0e9c5ae32bbf43bc115f7f263c6e1872e1b5b922ccd6428e2b72f8` |

**Bit lengths.** ACVP draws the lengths of Ascon inputs and outputs in bits; in these files
403 of the 420 tests have a message, associated data, tag, output or customization string
whose length is not a multiple of 8. The interface of this library (and of SP 800-232's
byte-oriented implementations) takes byte strings, so these tests are **not applicable**: the
converter keeps their tcId and lengths with the line `bits = not byte-aligned` and leaves out
their hex values (they are in the pinned upstream file; with them the four files would be
about 6.4 MB instead of 0.2 MB). The 17 tests with whole bytes are copied in full and run:

- AEAD128 (1 of 240): tcId 197 (decrypt, no nonce masking, 7594-byte payload, 4-byte
  associated data, 15-byte tag) through `decrypt_ex` and `encrypt_ex` with the tag truncated
  to tagLen. None of the 120 tests with nonce masking has whole-byte lengths, so the masked
  mode is covered by the round-trip tests only, not by ACVP.
- Hash256 (12 of 60), XOF128 (3 of 60), CXOF128 (1 of 60): one-shot digest equal to `md`.

Each program counts run + not applicable and fails unless the sum is the number of tests of
the file (C `external_suites` in `tests/test_ascon.c`).

The record format is that of `tools/acvp/convert_xwing_ascon.py` (text at the top of the
script): file fields `algorithm`, `mode`, `revision`, `isSample`, `numberOfTests`, `groups`;
group fields `tgId`, `testType` and for AEAD128 `direction` and `supportsNonceMasking`; test
fields in a fixed order (AEAD128: `reason`, `testPassed`, `payloadLen`, `adLen`, `tagLen`,
`key`, `secondKey`, `nonce`, `ad`, `pt`, `ct`, `tag`; Hash256 / XOF128 / CXOF128: `len`,
`outLen`, `csLen`, `msg`, `cs`, `md`). Hex values are upper case, as upstream.
