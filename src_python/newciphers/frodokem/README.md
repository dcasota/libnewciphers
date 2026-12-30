# frodokem: FrodoKEM-640/976/1344, AES and SHAKE (LWE KEM, standard variant)

Pure-Python port of `../../../src/frodokem` (C API: `include/nc_frodokem.h`), that is, of the
official FrodoKEM implementation PQCrypto-LWEKE v1.1 (standard, salted FrodoKEM of
ISO/IEC 18033-2:2006/Amd 2:2026 and draft-longa-cfrg-frodokem). The ephemeral eFrodoKEM
variants are not part of the library.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets. In particular the noise sampler is a table lookup on secret input,
the matrix products use big integers whose run time depends on the values, and the
re-encryption check in `decaps` selects the key with a branch.

## What is ported

| Namespace (`PARAMETER_SETS` key) | Public key | Secret key | Ciphertext | Shared secret |
|---|---|---|---|---|
| `frodokem_640_aes` (`640_aes`) | 9616 | 19888 | 9752 | 16 |
| `frodokem_640_shake` (`640_shake`) | 9616 | 19888 | 9752 | 16 |
| `frodokem_976_aes` (`976_aes`) | 15632 | 31296 | 15792 | 24 |
| `frodokem_976_shake` (`976_shake`) | 15632 | 31296 | 15792 | 24 |
| `frodokem_1344_aes` (`1344_aes`) | 21520 | 43088 | 21696 | 32 |
| `frodokem_1344_shake` (`1344_shake`) | 21520 | 43088 | 21696 | 32 |

All six parameter sets of the C header are ported. Nothing is missing.

```python
from newciphers.frodokem import frodokem_976_shake as kem

pk, sk = kem.keypair()
ct, ss = kem.encaps(pk)
ss2 = kem.decaps(ct, sk)        # == ss
```

Size constants per namespace: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES`.
`keypair` draws s || seed_SE || z in one call of `randombytes`, `encaps` draws mu || salt in
one call, as the C code does. `decaps` uses implicit rejection: an invalid ciphertext of the
right length gives F(ct || s), not an error. Inputs of the wrong type or length raise
`NcError`.

## Implementation (`core.py`)

- Matrices are flat lists of integers mod 2^16 in the row order of the C arrays; reductions
  to log q bits happen where the C code masks, so every intermediate value is the C one.
- A is generated row by row as in `frodo_macrify.c`: SHAKE128(row index || seed_A) or AES-128
  (`newciphers.common.aes`, batched ECB) over the blocks (row, column, 0...).
- `A * S` packs the 8 entries of each column of S^T into one integer with 64-bit lanes;
  `S' * A` packs each row of A into one integer with 64-bit lanes. No lane can overflow (at
  most n products below 2^32 each, less than 2^44).
- The noise sampler is a 65536-entry table built from the CDF on first use; SHAKE128/256
  come from `hashlib`.

## Tests (`tests/test_frodokem.py`): all pass

The KAT follows the C test: the NIST CTR_DRBG seeded with 00..2F yields 100 seeds; each
seed re-seeds the DRBG for keypair and encaps. The 2 vectors per set of the trimmed files
`tests/kat/frodokem/PQCkemKAT_<sk>[_shake].rsp` are compared field by field; with a native
backend, or with `NC_FULL_KAT=1`, all 100 per set are regenerated and the SHA-256 of the
`.rsp` text is compared with that of the complete upstream file. With the pure backend the
default run takes about 30 s on the development machine (all six sets, 2 vectors each, plus
round trips with implicit rejection checked against F(ct || s), RNG failure and argument
checks); one vector of all six sets takes about 6.4 s.
