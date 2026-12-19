# Test vectors of nc_aead

Downloaded on 2026-12-19. Nothing in this directory was produced by the code under test. The
files were selected and re-formatted by `src/aead/tools/prepare_vectors.py`, which computes no
expected value. The C, Rust and Python tests read the same files.

Common format: `name = value` lines (hex), records separated by blank lines; lines starting with
`#` or `[` are comments / group headers; a bare `FAIL` line (CAVP) means "must be rejected".

## NIST CAVP, AES-GCM

Source: `gcmtestvectors.zip`,
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip>
(CAVS 14.0, generated 2012-08-31; SHA-256 of the archive
`f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023`).

| File | Vectors kept (of 7875) |
|---|---|
| `gcmEncryptExtIV128.rsp`, `gcmEncryptExtIV192.rsp`, `gcmEncryptExtIV256.rsp` | 1125 each |
| `gcmDecrypt128.rsp`, `gcmDecrypt192.rsp`, `gcmDecrypt256.rsp` | 1125 each (586 / 560 / 557 are `FAIL`) |

Trim rule: only groups with `Taglen` >= 96 (the library does not offer 32- and 64-bit tags), and
of each remaining group the first three tests (`Count` 0, 1, 2). Every combination that the
original files contain stays covered: key 128/192/256 bits; IV 8, 96 and 1024 bits; plaintext 0,
104, 128, 256, 408 bits; AAD 0, 128, 160, 384, 720 bits; tag 96, 104, 112, 120, 128 bits
(375 groups per file). Not used: `gcmEncryptIntIV*.rsp` (IV generated inside the module under
test; not a known-answer test).

## McGrew-Viega GCM specification

`gcm_spec_testcases.txt`: test cases 1-18 of appendix B of D. McGrew and J. Viega, "The
Galois/Counter Mode of Operation (GCM)" (`gcm-spec.pdf`, the specification submitted to NIST).
NIST no longer serves the file at its original address
(`csrc.nist.gov/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf` answers with an
HTML page); it was taken from the archive mirror
<https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf>
(SHA-256 `8cec9d63d2e28400773fff488c7aa9fcecb9636d50d994baca3cc025aa23df95`) and converted with
`pdftotext -layout`. The text extraction keeps the value column in order but misaligns the
labels, so the script takes K, P, A, IV from the top and C, T from the bottom of each test case,
using the shape of the cases given in the specification (key 128 / 192 / 256 bits for cases
1-6 / 7-12 / 13-18; per six: empty, one block, four blocks, 60 bytes + 20 bytes AAD, the same
with a 64-bit IV, the same with a 480-bit IV). A wrong extraction would show as a failing test: all 18 cases are reproduced by
the three implementations, which also pass the independent CAVP and Wycheproof vectors.

## RFC 8439

`rfc8439_vectors.txt`: 28 vectors extracted from <https://www.rfc-editor.org/rfc/rfc8439.txt>
(RFC 8439, June 2018): section 2.3.2 and A.1 #1-#5 (block function, 6), 2.4.2 and A.2 #1-#3
(encryption, 4), 2.5.2 and A.3 #1-#11 (Poly1305, 12), 2.6.2 and A.4 #1-#3 (key generation, 4),
2.8.2 and A.5 (AEAD, 2). Not included: the quarter-round examples of sections 2.1.1 and 2.2.1
(internal steps without an interface of their own).

## RFC 3394 and RFC 5649

`rfc3394_rfc5649_vectors.txt`: the six examples of RFC 3394 section 4 (4.1-4.6) and the two of
RFC 5649 section 6, extracted from <https://www.rfc-editor.org/rfc/rfc3394.txt> and
<https://www.rfc-editor.org/rfc/rfc5649.txt>.

## NIST CAVP, key wrap

Source: `kwtestvectors.zip`,
<https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/kwtestvectors.zip>
(KW: CAVS 17.4, 2014-12-03; KWP: CAVS 21.4, 2018-04-06; SHA-256 of the archive
`04a4a82e4de65bca505125295003f9c75a5a815afda046dc83661b8b580dfdf3`).

Files: `KW_AE_{128,192,256}.txt`, `KW_AD_{128,192,256}.txt`, `KWP_AE_{128,192,256}.txt`,
`KWP_AD_{128,192,256}.txt`, 100 vectors each (of 500). Trim rule: the first 20 tests (`COUNT`
0..19) of each of the five plaintext lengths (KW: 128, 192, 256, 320, 4096 bits; KWP: 8, 64, 72,
248, 4096 bits); each AD file keeps exactly 20 `FAIL` cases. Not used: the `*_inv.txt` files (key
wrap built on the AES inverse cipher; not implemented) and `TKW_*.txt` (Triple-DES).

## Project Wycheproof

Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1/`, commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14).

| File | Tests | valid / invalid / acceptable |
|---|---|---|
| `wycheproof_aes_gcm_test.json` / `.txt` | 316 | 229 / 87 / 0 |
| `wycheproof_chacha20_poly1305_test.json` / `.txt` | 325 | 256 / 69 / 0 |
| `wycheproof_aes_wrap_test.json` / `.txt` | 165 | 36 / 126 / 3 |
| `wycheproof_aes_kwp_test.json` / `.txt` | 254 | 77 / 177 / 0 |

The `.json` files are the unmodified originals. The `.txt` files hold every test in file order
in the common record format (fields `tcId`, `key`, `iv`, `aad`, `msg`, `ct`, `tag`, `result`,
`flags`), because the C and Rust tests have no JSON parser; `src_python/tests/test_aead.py`
(`TestWycheproofConversion`) checks field by field that the `.txt` files equal the JSON.

What the invalid cases cover (by their Wycheproof flags): modified tags, empty IV for GCM, wrong nonce sizes for ChaCha20-Poly1305, modified KW initial values, wrong
ciphertext sizes, modified KWP padding and length fields. The valid cases include IVs of 8 to
2056 bits with J0 values whose 32-bit counter wraps, and Poly1305 edge cases. The three
"acceptable" cases wrap an 8-byte key with KW; this library rejects them (SP 800-38F requires at
least two semiblocks).
