# Ascon (NIST SP 800-232) in libnewciphers

Lightweight cryptography standard (NIST LWC winner), final SP 800-232 (August 2025).

## Upstream
- Repository: https://github.com/ascon/ascon-c
- Commit: `446347f21b209f3921c65ece70027c366cbe1693` (branch `main`, 2026-01-28,
  "update references to NIST SP 800-232 to final version"). The latest tag `v1.3.0`
  (2024-11) predates the final standard and the current KAT file layout, so the
  head of `main` was used; source files report `CRYPTO_VERSION "1.3.0"`.
- Implementations: the portable `ref` variants of
  `crypto_aead/asconaead128`, `crypto_hash/asconhash256`, `crypto_hash/asconxof128`,
  `crypto_cxof/asconcxof128`; prototype headers from `tests/`.
- License: CC0 1.0 Universal (`LICENSE`, copied from upstream).
- On 2026-12-22 this commit was still the head of `main`.
- To re-check when OpenSSL 4.2 is released (from the review of OpenSSL's commits of
  2024-12-20 to 2026-12-18, item I7): OpenSSL has its own Ascon-AEAD128 on its development
  branch (commit `0038f3ef9d`, 2026-09-16, and the later commits `f218ddb6a5`, `f7db0e6d62`,
  `c2651f0db8`, `c9ee84ba98`). Its `CHANGES.md` lists it under "Changes between 4.1 and 4.2";
  it is not in 4.1.0 or 4.1.1 (checked on 2026-12-22: no Ascon source in
  `providers/implementations/ciphers` at the tag `openssl-4.1.1`). It supports byte-aligned
  input and the full 16-byte tag only. Once a release has it, `nc_ascon_aead128_encrypt` /
  `_decrypt` can be cross-checked against OpenSSL's EVP cipher. OpenSSL's tests use further
  vectors from `gitlab.com/platsec/sp800232-rit`; their licence was not checked, and they are
  not taken into this repository before it is.

## Included algorithms (public API in `include/nc_ascon.h`)
| SP 800-232 name | function |
|---|---|
| Ascon-AEAD128 | `nc_ascon_aead128_encrypt` / `nc_ascon_aead128_decrypt` (ciphertext \|\| 16-byte tag) |
| Ascon-Hash256 | `nc_ascon_hash256` |
| Ascon-XOF128  | `nc_ascon_xof128` (any output length) |
| Ascon-CXOF128 | `nc_ascon_cxof128` (customization string <= 256 bytes, per SP 800-232) |
| Ascon-AEAD128 options, Sec. 4.2 | `nc_ascon_aead128_encrypt_ex` / `_decrypt_ex`: tag truncated to 4..16 bytes (Sec. 4.2.1), nonce masking with a 32-byte key K1 \|\| K2 (Sec. 4.2.2) |
| incremental Hash256 | `nc_ascon_hash256_init` / `_update` / `_final` |
| incremental XOF128 / CXOF128 | `nc_ascon_xof128_init` / `_absorb` / `_squeeze`, `nc_ascon_cxof128_init(cs)` / `_absorb` / `_squeeze`, `nc_ascon_hash_clear` |

The AEAD functions are one-shot (the whole message in one buffer; in place with `c == m` is
supported and tested). Hash256, XOF128 and CXOF128 have both one-shot and incremental forms.

### What the caller has to do (SP 800-232 Sec. 4.3; a stateless call cannot enforce these)
- R3: a nonce must never repeat under one key.
- R6/R7: at most 2^54 bytes (including nonces) under one key, then a new key.
- R4/R5 (truncated tags only): at least 32 bits (enforced: 4 bytes); fewer than 64 bits only after a
  risk analysis; one tag length for the life of a key; limit the number of failed decryptions.
- Nonce masking: K2 is secret key material; not for use where context commitment or related-key
  security matter (Sec. 4.2.2).

## Layout / changes
- `upstream/common/` shared ref headers (identical across the four upstream ref dirs);
  `upstream/<variant>/` holds each variant's `.c` and its own `api.h`.
- `upstream/xof128/hash.c`: generalized the fixed-length (`CRYPTO_BYTES`=64) squeeze
  into `crypto_xof(out, outlen, in, inlen)`; `crypto_hash` is now a wrapper.
- All four upstream `.c` files: the sponge state is wiped with `nc_memzero()` before returning; in
  `aead128/aead.c` also the key words `K0`/`K1` (no longer `const`) and the expected tag. Upstream
  left these on the stack. Each change is marked "libnewciphers modification". No other upstream
  code changes.
- `nc_ascon.c` also contains code of its own, built on the upstream permutation headers: the AEAD
  with the Sec. 4.2 options (the upstream entry points fix the tag length) and the incremental
  sponge. Both are checked against the upstream one-shot code on every KAT vector.
- Symbol namespacing via force-included `nc_ascon_namespace.h` (upstream
  `crypto_*` names -> `nc_ascon_ref_*`); `nc_ascon.c` provides the public wrappers
  (argument checks, CXOF customization-length limit, plaintext zeroized on tag failure).
- No randomness is used by Ascon.

## KAT status
`tests/test_ascon.c` (ctest `ascon`) verifies against upstream KAT files in
`tests/kat/ascon/`: all 1089 `LWC_AEAD_KAT_128_128.txt` vectors (encrypt, decrypt and a
tampered decrypt each), all 1089 `LWC_CXOF_KAT_128_512.txt` vectors, and all 1025 vectors
(message lengths 0..1024) of `LWC_HASH_KAT_128_256.txt` and `LWC_XOF_KAT_128_512.txt` (the
complete upstream files; earlier revisions shipped only the first 257). All pass. Plus 200 random
AEAD round trips with ct/AD/nonce/key tampering.

Every Hash/XOF/CXOF vector is also run through the incremental API with several input and output
chunk sizes (1, 3, 7, 8, 9, 16, 61 bytes, everything at once). Every AEAD vector is also run in
place, through `_ex` (16-byte key and tag must equal the upstream result), with a truncated tag
(must be the prefix; every tag byte is checked on decryption; the plaintext buffer is wiped on
failure) and with nonce masking (must equal plain Ascon-AEAD128 with the nonce N xor K2).
SP 800-232 and ascon-c publish no separate vectors for truncation or nonce masking; both options
are defined in terms of plain Ascon-AEAD128, which is what these tests check.

External conformance suites (`tests/kat/ascon/README.md`): the Project Wycheproof file
`ascon_sp800_232_aead128_test.json` (commit `cb2308fa`), all 252 tests (128 valid, 124 with a
modified tag, ciphertext, key, nonce or associated data that must be rejected); and the four
NIST ACVP sample sets `Ascon-{AEAD128,Hash256,XOF128,CXOF128}-SP800-232` (ACVP-Server commit
`c719d09b`), of whose 420 tests the 17 with whole-byte lengths run (one AEAD128 decryption with
a 15-byte tag, 12 Hash256, 3 XOF128, 1 CXOF128) and 403 with lengths in bits that are not whole
bytes are counted as not applicable (the interface takes byte strings). All pass in C, Rust and
Python.

## Constant-time
Checked with `tests/ct/ct_check` (Valgrind/ctgrind, key and plaintext poisoned): `ascon_aead128` and
`ascon_hash256` are clean. The permutation is bitsliced 64-bit Boolean logic (no tables, no secret
branches, no division). Upstream's tag check in `aead128/aead.c` is constant time (OR-accumulated XOR,
branch-free mapping to 0/-1, no `memcmp`). `nc_ascon.c` declassifies (`NC_CT_DECLASSIFY`) only that
final accept/reject verdict before branching on it to zero the output: it is the public return value.
