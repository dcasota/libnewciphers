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

## Included algorithms (public API in `include/nc_ascon.h`)
| SP 800-232 name | function |
|---|---|
| Ascon-AEAD128 | `nc_ascon_aead128_encrypt` / `nc_ascon_aead128_decrypt` (ciphertext \|\| 16-byte tag) |
| Ascon-Hash256 | `nc_ascon_hash256` |
| Ascon-XOF128  | `nc_ascon_xof128` (any output length) |
| Ascon-CXOF128 | `nc_ascon_cxof128` (customization string <= 256 bytes, per SP 800-232) |

## Layout / changes
- `upstream/common/` shared ref headers (identical across the four upstream ref dirs);
  `upstream/<variant>/` holds each variant's `.c` and its own `api.h`.
- `upstream/xof128/hash.c`: generalized the fixed-length (`CRYPTO_BYTES`=64) squeeze
  into `crypto_xof(out, outlen, in, inlen)`; `crypto_hash` is now a wrapper. No
  other upstream code changes.
- Symbol namespacing via force-included `nc_ascon_namespace.h` (upstream
  `crypto_*` names -> `nc_ascon_ref_*`); `nc_ascon.c` provides the public wrappers
  (argument checks, CXOF customization-length limit, plaintext zeroized on tag failure).
- No randomness is used by Ascon.

## KAT status
`tests/test_ascon.c` (ctest `ascon`) verifies against upstream KAT files in
`tests/kat/ascon/`: all 1089 `LWC_AEAD_KAT_128_128.txt` vectors (encrypt, decrypt and a
tampered decrypt each), all 1089 `LWC_CXOF_KAT_128_512.txt` vectors, and the first 257
vectors (message lengths 0..256) of `LWC_HASH_KAT_128_256.txt` and
`LWC_XOF_KAT_128_512.txt` (trimmed to keep the repo small). All pass. Plus 200 random
AEAD round trips with ct/AD/nonce/key tampering.

## Constant-time
Checked with `tests/ct/ct_check` (Valgrind/ctgrind, key and plaintext poisoned): `ascon_aead128` and
`ascon_hash256` are clean. The permutation is bitsliced 64-bit Boolean logic (no tables, no secret
branches, no division). Upstream's tag check in `aead128/aead.c` is constant time (OR-accumulated XOR,
branch-free mapping to 0/-1, no `memcmp`). `nc_ascon.c` declassifies (`NC_CT_DECLASSIFY`) only that
final accept/reject verdict before branching on it to zero the output: it is the public return value.
