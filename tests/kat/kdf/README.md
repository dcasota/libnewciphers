# Test vectors for nc_kdf

All files were downloaded on 2026-12-19. No expected value was produced by this library.

| File | Source | Content |
|---|---|---|
| `rfc4231.rsp` | RFC 4231 (December 2005), section 4, <https://www.rfc-editor.org/rfc/rfc4231.txt> | test cases 1-7 for HMAC-SHA-224/256/384/512 (28 vectors; case 5 is truncated to 128 bits) |
| `rfc5869.rsp` | RFC 5869 (May 2010), appendix A, <https://www.rfc-editor.org/rfc/rfc5869.txt> | test cases 1-3 (HKDF-SHA-256: IKM, salt, info, L, PRK, OKM) |
| `HMAC.rsp` | NIST CAVP `hmactestvectors.zip` (CAVS 11.0, 2011), `https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/hmactestvectors.zip`, SHA-256 of the archive `418c3837d38f249d6668146bd0090db24dd3c02d2e6797e3de33860a387ae4bd` | 1275 vectors for L = 28, 32, 48, 64 (HMAC-SHA-224/256/384/512), keys of 40 to 145 bytes, full and truncated tags |
| `hmac_sha224_test.json`, `hmac_sha256_test.json`, `hmac_sha384_test.json`, `hmac_sha512_test.json`, `hmac_sha512_256_test.json`, `hmac_sha3_224_test.json`, `hmac_sha3_256_test.json`, `hmac_sha3_384_test.json`, `hmac_sha3_512_test.json` | Project Wycheproof, <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` | 172 to 175 tests each: 66 valid (full and half-length tags, three key sizes) and 106 to 109 invalid (modified tags; in the SHA-512/256 file also a truncated HMAC-SHA-512 tag) |
| `hkdf_sha256_test.json`, `hkdf_sha384_test.json`, `hkdf_sha512_test.json` | same Wycheproof commit | 86 / 83 / 83 tests: empty salt, maximal output size (255 x HashLen), output size one above the maximum (invalid) |

## What was changed

- `rfc4231.rsp` and `rfc5869.rsp` are not files of the RFC editor: `src/kdf/tools/rfc_vectors.py`
  extracts the values from the RFC text and writes them as `Name = value` lines (the layout of
  `HMAC.rsp`). No value was typed by hand. RFC 5869 test cases 4-7 use SHA-1, which this
  library does not implement; they are left out.
- `HMAC.rsp`: the section `[L=20]` (HMAC-SHA-1, 300 vectors) was removed; the rest is unchanged
  (the comment at the top of the file says so). Script: `src/hash/tools/prep_vectors.py`.
- The Wycheproof files are unchanged copies (line ends normalised to LF).

Not used: Wycheproof `hmac_sha1_test.json`, `hmac_sha512_224_test.json`, `hmac_sm3_test.json`,
`hkdf_sha1_test.json` (hash functions not implemented).

The C and Rust tests read the Wycheproof files line by line (`"name": value,`), which relies on
the pretty-printed layout of the repository; the number of tests found is checked against the
`numberOfTests` field of each file. The Python test uses `json`.
