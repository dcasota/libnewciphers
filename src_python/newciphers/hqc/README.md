# hqc: HQC-1, HQC-3, HQC-5 (code-based KEM)

Pure-Python port of `../../../src/hqc` (C API: `include/nc_hqc.h`), that is, of the
official HQC reference implementation v5.1.1 (32-byte seed as secret key).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

In particular the samplers, the multiplication and both decoders branch on secret data
here. The C code's constant-time sampler and masked decoders are not reproduced, only
their results. (The C and Rust samplers for the secret vectors also read a fixed number of
XOF bytes; the Python sampler stops at the last accepted position. The vectors are the same.)

## What is ported

| Namespace | Public key | Secret key | Ciphertext | Shared secret |
|---|---|---|---|---|
| `hqc_1` | 2241 | 32 | 4433 | 32 |
| `hqc_3` | 4514 | 32 | 8978 | 32 |
| `hqc_5` | 7237 | 32 | 14421 | 32 |

All three parameter sets of the C header are ported. Nothing is missing.

```python
from newciphers.hqc import hqc_1

pk, sk = hqc_1.keypair()
ct, ss = hqc_1.encaps(pk)
ss2 = hqc_1.decaps(ct, sk)        # == ss
```

Size constants per namespace: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES`,
`BYTES`. `keypair` draws 32 bytes from `randombytes`; `encaps` draws the message (16,
24 or 32 bytes) and then a 16-byte salt, in two calls, as the C code does. `decaps` uses
implicit rejection: an invalid ciphertext of the right length gives a pseudorandom secret,
not an error. Inputs of the wrong type or length raise `NcError`.

## Implementation

- `core.py`: KEM and PKE. A vector of GF(2)^n is a Python integer. Every product in
  GF(2)[X] / (X^n - 1) has one factor of small fixed weight, so it is computed as the XOR
  of shifted copies of the other factor, followed by the same single fold the C code
  applies. The C code multiplies with Karatsuba; the results are identical.
- `codes.py`: GF(2^8), Reed-Solomon (encoder, Berlekamp-Massey decoder that repairs the
  message positions, as in C) and the duplicated Reed-Muller code (Hadamard decoder).
  The tables of the C headers (exp/log, generator polynomials, powers of alpha, rejection
  thresholds) are computed at import time, not copied.
- SHA3 and SHAKE256 come from `hashlib`. `hashlib` cannot squeeze incrementally, so the
  XOF stream recomputes its output with a larger length when more bytes are needed.

## Tests (`tests/test_hqc.py`): all pass

The KAT follows the C test: the NIST CTR_DRBG seeded with 00..2F yields 100 seeds; each
seed re-seeds the DRBG for keypair and encaps.

| Parameter set | Field by field against `tests/kat/hqc/PQCkemKAT_32_hqc-<n>.rsp` | SHA-256 of the regenerated 100-vector `.rsp` against upstream |
|---|---|---|
| HQC-1 | 5 of 5 (seed, pk, sk, ct, ss) | matches (100 vectors) |
| HQC-3 | 5 of 5 | matches (100 vectors) |
| HQC-5 | 5 of 5 | matches (100 vectors) |

The repository holds trimmed KAT files with 5 vectors per set. The other 95 vectors per
set are checked only through the SHA-256 of the complete upstream file. Those three
digests are taken from `tests/test_hqc.c`; the complete upstream files are not in this
repository. Decapsulation is checked for all 100 vectors.

All 100 vectors run by default in about 4 s (HQC-1), 4 s (HQC-3) and 6 s (HQC-5), so
`NC_FULL_KAT` is not used. Also tested: 5 round trips per set, implicit rejection for
tampered ciphertexts (in u, v, the salt and the unused top bits of u) and for a wrong
secret key, argument checks. A failing or short-reading RNG makes `keypair` and `encaps`
raise `NcError` (on either RNG call of `encaps`); all operations run with a recursion
limit 60 frames above the caller (the code is iterative).

Run time of the whole test file: about 11 to 14 seconds.

## Speed (one core, CPython 3.14, a loaded machine)

| Set | keypair | encaps | decaps |
|---|---|---|---|
| HQC-1 | 0.4 ms | 0.7 ms | 19 ms |
| HQC-3 | 0.7 ms | 2.5 ms | 30 ms |
| HQC-5 | 1.1 ms | 3.1 ms | 44 ms |

Decapsulation is dominated by the Reed-Muller decoder.
