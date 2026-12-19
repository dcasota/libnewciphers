# Test vectors for nc_x25519

| File | What it is | Source |
|---|---|---|
| `rfc7748.txt` | **Standard vectors.** RFC 7748 Sec. 5.2 (two X25519 vectors; iterated test after 1, 1,000 and 1,000,000 iterations) and Sec. 6.1 (Alice / Bob Diffie-Hellman). | Transcribed from https://www.rfc-editor.org/rfc/rfc7748.txt (RFC 7748, January 2016), fetched 2026-12-19; every hex string was checked to occur in the fetched text. Only the line format is ours (described in the file header). |
| `wycheproof_x25519_test.json` | **Third-party vectors.** Project Wycheproof XDH tests for curve25519: 518 cases (264 "valid", 254 "acceptable"), with flags `LowOrderPublic` (31), `ZeroSharedSecret` (31), `NonCanonicalPublic` (19), `Twist` (221), `SmallPublicKey`, `SpecialPublicKey`, `EdgeCaseMultiplication`, `EdgeCaseShared`, `EdgeCasePrivateKey`, `Ktv`, `Normal`. | https://github.com/C2SP/wycheproof, `testvectors_v1/x25519_test.json`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14). Byte-identical copy, only renamed; SHA-256 `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d`. Not trimmed (254 KB). Licence: Apache-2.0. |
| `crosscheck_selfgenerated.txt` | **Self-generated cross-check data, NOT standard vectors.** 924 inputs (random; special u-coordinates around 0, p, 2^255, 2^256 and the limb boundaries; special scalars; clamping pairs; sparse u) with the output of the pure-Python port. | `src/x25519/tools/gen_crosscheck.py`, fixed seed. It shows that the C, Rust and Python implementations agree with each other. When it was generated (2026-12-19) every output was additionally compared with the `cryptography` package 51.0.1 (OpenSSL) through `--verify`; that comparison is not repeated by the test suites. |

The C and Rust tests read the Wycheproof JSON with a line scanner (the upstream file has one
key per line) and check the number of cases and of flags against the values above, so a
changed layout fails the test instead of silently skipping cases. If the file is updated, update
those counts in `tests/test_x25519.c`, `src_rust/nc_x25519/tests/kat.rs` and
`src_python/tests/test_x25519.py`.

How the functions are checked against Wycheproof: every case has a defined expected output
(RFC 7748 defines X25519 for every input). `shared_secret_raw` and `scalarmult` must return it.
`shared_secret` (with the all-zero check of RFC 7748 Sec. 6.1) must return it unless the case
carries the flag `ZeroSharedSecret`, in which case it must fail.
