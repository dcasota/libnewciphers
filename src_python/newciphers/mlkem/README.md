# newciphers.mlkem: ML-KEM (FIPS 203) in pure Python

A native port of `../../../src/mlkem` (mlkem-native behind `include/nc_mlkem.h`), written from
FIPS 203 and checked against the C library's vectors. Standard library only (`hashlib` for
SHA3-256, SHA3-512, SHAKE128 and SHAKE256).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All three parameter sets, as the objects `mlkem_512`, `mlkem_768`, `mlkem_1024`:

| Set | pk (ek) | sk (dk) | ct | ss |
|---|---|---|---|---|
| ML-KEM-512 | 800 | 1632 | 768 | 32 |
| ML-KEM-768 | 1184 | 2400 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 |

| Python | C (`nc_mlkem_<ps>_...`) | Notes |
|---|---|---|
| `keypair() -> (pk, sk)` | `keypair` | one 64-byte RNG request (d \|\| z) |
| `keypair_derand(coins) -> (pk, sk)` | `keypair_derand` | coins = d \|\| z, 64 bytes: the key pair determined by the seed (seed-based key storage) |
| `encaps(pk) -> (ct, ss)` | `encaps` | one 32-byte RNG request (m) |
| `encaps_derand(pk, m) -> (ct, ss)` | `encaps_derand` | m = 32 fresh random secret bytes; known-answer tests or a caller-supplied RNG |
| `decaps(ct, sk) -> ss` | `decaps` | implicit rejection |
| `check_pk(pk) -> bool` | `check_pk` | FIPS 203 section 7.2 modulus check |
| `check_sk(sk) -> bool` | `check_sk` | FIPS 203 section 7.3 hash check |
| `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`, `BYTES` | `NC_MLKEM_<PS>_*` | |

```python
from newciphers.mlkem import mlkem_768
pk, sk = mlkem_768.keypair()
ct, ss = mlkem_768.encaps(pk)
assert mlkem_768.decaps(ct, sk) == ss
```

Behaviour that mirrors the C library:

- `encaps` and `encaps_derand` run the modulus check first; `decaps` runs the hash check first.
- `decaps` of a modified ciphertext does not fail: it returns the pseudorandom key J(z || ct).
- Key formats are the FIPS 203 encodings: `sk = dk_PKE || ek || H(ek) || z`.

Differences from the C API (Python conventions of `PORTING.md`):

- The C error codes become exceptions: a failed modulus check (`NC_MLKEM_ERR_INVALID_PK`), a
  failed hash check (`NC_MLKEM_ERR_INVALID_SK`) and an RNG failure all raise `NcError`.
- `check_pk` / `check_sk` return `True` for a valid key and `False` for an invalid one (C: 0 or
  a negative code).
- Inputs of the wrong length or type raise `NcError`. The C API has fixed-size buffers and
  leaves the length check to the caller.

Not ported: nothing of the public API is missing. The optional pairwise-consistency test of
mlkem-native (C build option `NC_MLKEM_KEYGEN_PCT`, off by default; a FIPS 140-3 module
self-test that FIPS 203 does not require) does not exist here.

## Tests

`python -m unittest tests.test_mlkem` (from `src_python`), 10 tests. Measured on 2026-12-20 on
the loaded development machine: 27 s with the pure backend, 0.5 s with the native backend.

- NIST ACVP vectors from `../tests/kat/mlkem/acvp_mlkem.txt`, **all 240, all pass**. Per
  parameter set (80 each): 25 keyGen (d, z -> ek, dk), 25 encapsulation (ek, m -> c, K),
  10 decapsulation (5 valid, 5 modified ciphertext -> implicit-rejection key),
  10 decapsulation-key checks, 10 encapsulation-key checks.
- Project Wycheproof, the twelve files `../tests/kat/mlkem/wycheproof_*.txt` (source, commit,
  SHA-256 and format in `../tests/kat/mlkem/README.md`), **all 1725 tests, all pass, in both
  backends**; no test is excluded. Key generation from the seed (300), encapsulation with a
  given m (399 valid; 336 encapsulation keys that fail the modulus check and 60 of a wrong
  length raise `NcError`, and `check_pk` returns `False` for the former), key generation
  plus decapsulation (483 valid, 90 of them with the implicit-rejection key; 60 ciphertexts
  and 60 seeds of a wrong length raise `NcError`), decapsulation with a given dk (9 valid; 6
  keys that fail the hash check, 6 keys and 6 ciphertexts of a wrong length raise `NcError`).
  The test fails unless the number of tests run equals `numberOfTests` of each file and the
  split is the expected one.
- The full set runs by default; nothing is cut, so `NC_FULL_KAT` has no effect here.
- Per set 5 random round trips with a tampered ciphertext (implicit rejection), tampered
  dk_PKE, tampered ek copy and H(ek) in dk (rejected), tampered z, an ek coefficient >= q
  (rejected) and q - 1 (accepted); the randomized functions equal the derand ones on the same
  RNG bytes and request exactly 64 and 32 bytes; RNG failure; wrong lengths raise `NcError`.

## Speed

Measured with CPython 3.14 on a loaded desktop machine, single runs, so only a rough guide:

| Set | keypair | encaps | decaps |
|---|---|---|---|
| ML-KEM-512 | 9 ms | 12 ms | 19 ms |
| ML-KEM-768 | 15 ms | 16 ms | 25 ms |
| ML-KEM-1024 | 22 ms | 25 ms | 27 ms |
