# Test vectors for nc_ed25519

**No expected value in this directory was produced by libnewciphers.** The C, Rust and Python
tests read the same files.

| File | What it is | Source |
|---|---|---|
| `rfc8032.txt` | **Standard vectors.** All test vectors of RFC 8032 for the edwards25519 schemes: Sec. 7.1 Ed25519 (TEST 1, 2, 3, the 1023-byte message "TEST 1024" and "TEST SHA(abc)"), Sec. 7.2 Ed25519ctx (4 vectors), Sec. 7.3 Ed25519ph (1 vector). 10 vectors. | Extracted by `src/ed25519/tools/extract_rfc_vectors.py` from https://www.rfc-editor.org/rfc/rfc8032.txt (RFC 8032, January 2017), fetched 2026-12-19. Nothing is computed: the hex digits are joined across the line and page breaks of the RFC text and the stated message length is checked. Only the line format is ours (described in the file header). |
| `wycheproof_ed25519_test.json` | **Third-party vectors.** Project Wycheproof EdDSA verification tests for edwards25519: 210 cases in 111 groups (117 "valid", 64 "invalid", 29 "acceptable"), flags `Valid`, `Ktv`, `TinkOverflow`, `InvalidEncoding` (22), `InvalidSignature` (20), `SignatureMalleability` (8), `SignatureWithGarbage`, `CompressedSignature`, `TruncatedSignature`, `InvalidKtv`, `SmallOrderPublicKey` (8), `MixedOrderPublicKey` (22). | https://github.com/C2SP/wycheproof, `testvectors_v1/ed25519_test.json`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14; the commit the other parts of this library pin). Byte-identical copy, only renamed; SHA-256 `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`. Not trimmed (169 KB). Licence: Apache-2.0. |
| `wycheproof_acceptable_verdicts.txt` | **Oracle verdicts.** What `nc_ed25519` must answer for the 29 cases that Wycheproof marks "acceptable" (the file leaves them to the implementation): 21 accept, 8 reject. | Verdict of **libsodium** (`crypto_sign_open`, default build, through PyNaCl), whose rule set is the one `nc_ed25519` documents. The verdict of OpenSSL is recorded next to it. Written by `src/ed25519/tools/gen_oracle_vectors.py`. |
| `speccheck.txt` | **Third-party vectors.** The 12 edge-case vectors of "Taming the many EdDSAs" (Chalkias, Garillot, Nikolaenko; https://eprint.iacr.org/2020/1244): small-order and mixed-order A and R, cofactored against cofactorless verification, S out of range, non-canonical A and R. 1 accept, 11 reject. | https://github.com/novifinancial/ed25519-speccheck, `cases.json`, commit `65519336fda78a3d016e947df6d82848aca0c9da` (2021-02-26), licence Apache-2.0. Public key, message and signature are copied unchanged into one line each. The verdict is the row **"LibSodium"** of the results table in that repository's README (`X X X V X X X X X X X X`); the generator reproduced it with libsodium, and the row "OpenSSL-3.0" with OpenSSL, when the file was written. |
| `edge_oracle.txt` | **Self-generated inputs, oracle verdicts.** 97 crafted verification inputs: honest signatures and manipulations (S + L, S = L, sign bits); R = neutral element with S = k*a (the cofactorless equation holds, R is of small order); mixed-order R; mixed-order A with and without `[k]T = 0`; mixed-order A and R whose torsion parts cancel; every encoding of every small-order A, canonical or not; non-canonical encodings of points that are not of small order; strings that are no point. 12 accept, 85 reject. | Inputs built by `src/ed25519/tools/gen_oracle_vectors.py` with its own integer arithmetic (fixed seed). The verdict is the one **libsodium** gives; for each input the generator also states the verdict the documented rules imply and stops if libsodium disagrees (it did not). The OpenSSL verdict is recorded for comparison: OpenSSL accepts 12 of the inputs rejected here (small-order R or A where the cofactorless equation holds). |
| `crosscheck_openssl.txt` | **Oracle vectors.** 212 key pairs and Ed25519 signatures: seed, public key, message (every length from 0 to 200 bytes, and 255 to 2000 bytes around the SHA-512 block boundaries), signature. | Computed by **OpenSSL** (Python package `cryptography`) and compared with libsodium by the same generator (fixed seed for the inputs). Not standard vectors, but not self-generated either. |

Versions used when the oracle files were written (2026-12-19): PyNaCl 1.6.2 with the libsodium
it bundles (PyNaCl does not expose the libsodium version string), `cryptography` 51.0.1 with
OpenSSL 4.1.1. `python src/ed25519/tools/gen_oracle_vectors.py <dir with cases.json> --check`
regenerates the four oracle files in memory and compares them with the files here; a different
libsodium or OpenSSL that changed a verdict would show up as a difference.

## How the tests use the files

- `rfc8032.txt`, `crosscheck_openssl.txt`: the public key derived from the seed and the
  signature must equal the file byte for byte (signing is deterministic), and the signature
  must verify. Ed25519, Ed25519ctx and Ed25519ph signatures must not verify under one of the
  other two schemes, under another context, or for a modified or truncated message.
- `wycheproof_ed25519_test.json`: "valid" must be accepted, "invalid" rejected, "acceptable"
  as `wycheproof_acceptable_verdicts.txt` says. The C and Rust tests read the JSON with a line
  scanner (the upstream file has one key per line) and check the number of groups and of
  cases per result class, so a changed layout fails the test instead of silently skipping
  cases. If the file is updated, update those counts in `tests/test_ed25519.c`,
  `src_rust/nc_ed25519/tests/kat.rs` and `src_python/tests/test_ed25519.py`, and regenerate
  the verdict file.
- `speccheck.txt`, `edge_oracle.txt`: the verdict of `verify` must be the one in the file.
  These are the files that pin the verification rules (strict decoding, small-order A and R
  rejected, cofactorless equation) and make the three implementations agree on them.

The "acceptable" Wycheproof cases, with this library's rules: the 8 `SmallOrderPublicKey`
cases are rejected (rule 4 of `include/nc_ed25519.h`; OpenSSL accepts them), the 21
`MixedOrderPublicKey` cases are accepted (for all of them the cofactorless equation holds;
libsodium and OpenSSL agree).

RFC 8410 Sec. 10 gives an Ed25519 key pair as PEM text. The files are in
`tests/kat/keys/rfc8410/` (decoded by the tests of `nc_keys`); the tests of `nc_ed25519` check,
with the two values typed in from the RFC text, that the public key belongs to the private key.
