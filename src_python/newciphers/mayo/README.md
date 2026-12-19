# newciphers.mayo: MAYO in pure Python

Port of `../../../src/mayo` (MAYO-C, the round-3 code base vendored in libnewciphers: whipping
schedules, hash-derived linear term "lambda", implicit `L` in signing). Standard library only.

## What is ported

| Object (`newciphers.mayo`) | C prefix | (n, m, o, k) | pk | sk | signature |
|---|---|---|---:|---:|---:|
| `mayo_1` | `nc_mayo_mayo_1_` | 88, 80, 8, 10 | 1456 | 24 | 464 |
| `mayo_2` | `nc_mayo_mayo_2_` | 86, 64, 13, 5 | 2928 | 24 | 239 |
| `mayo_3` | `nc_mayo_mayo_3_` | 118, 108, 10, 11 | 2986 | 32 | 681 |
| `mayo_5` | `nc_mayo_mayo_5_` | 154, 142, 12, 12 | 5554 | 40 | 964 |

All four parameter sets of `include/nc_mayo.h`. `PARAMETER_SETS` maps the names to the objects.

```python
from newciphers.mayo import mayo_1
pk, sk = mayo_1.keypair()
sig = mayo_1.sign(b"message", sk)          # detached, fixed length mayo_1.BYTES
assert mayo_1.verify(sig, b"message", pk)  # -> bool
```

- `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`
- constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`
- a secret or public key of the wrong length raises `NcError`; a signature of the wrong length
  is rejected (`verify` returns `False`), as in the C library
- randomness comes from `newciphers.common.randombytes` (secret seed in `keypair`, salt
  randomizer in `sign`)

Not ported: the expanded-key API of upstream (`mayo_expand_sk`, `mayo_sign_signature_esk`,
`mayo_expand_pk`), which the C library does not expose either.

## How it is done

An m-vector (m elements of GF(16), nibble-packed) is one Python integer: adding two vectors is
one XOR, multiplying by a constant is four integer multiplications, and a linear combination
sorts the vectors into 16 bins first. The echelon form `EF()` follows upstream's procedure
step by step (same pivot search window, same row additions), because the solution it returns
depends on it. `P1`, `P2` are expanded with the batched AES-128-CTR of `newciphers.common.aes`,
lambda with AES-128-ECB over explicit counter blocks, as in the C code.

## Test status

`python -m unittest tests.test_mayo` (from `src_python`): **all pass**.

- Known-answer test: `../tests/kat/mayo/PQCsignKAT_*_MAYO_*.rsp`, read and seeded exactly as
  `tests/test_mayo.c` does (NIST AES-256 CTR_DRBG per vector, `keypair` then `sign`). The files
  hold 3 vectors per set; N = 3 = the full set, so `NC_FULL_KAT=1` runs the same vectors.
  pk, sk and sm = sig || msg are compared byte for byte, then the signature is verified.
  Result: 3/3 for MAYO-1, MAYO-2, MAYO-3, MAYO-5.
- All 100 official vectors: the complete `.rsp` text is regenerated and its SHA-256 is compared
  with the SHA-256 of upstream's KAT file (`../tests/kat/mayo/SHA256SUMS`). MAYO-1 and MAYO-2 run
  in the default run (about 25 s each), MAYO-3 and MAYO-5 with `NC_FULL_KAT=1`.
- Round trip, modified message / signature / salt rejected, wrong signature length rejected,
  wrong key lengths raise `NcError`, empty message.

Measured (one loaded desktop machine, CPython 3.14):

| Set | keygen | sign | verify | KAT (3 vectors) |
|---|---:|---:|---:|---:|
| MAYO-1 | 0.09 s | 0.15 s | 0.10 s | 0.5 s |
| MAYO-2 | 0.08 s | 0.11 s | 0.05 s | 0.3 s |
| MAYO-3 | 0.18 s | 0.27 s | 0.20 s | 0.9 s |
| MAYO-5 | 0.38 s | 0.54 s | 0.42 s | 2.7 s |

The whole test file runs in about 8 s.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.
