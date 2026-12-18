# newciphers.mldsa: ML-DSA (FIPS 204) in pure Python

A native port of `../../../src/mldsa` (mldsa-native behind `include/nc_mldsa.h`), written from
FIPS 204 and checked against the C library's vectors. Standard library only (`hashlib` for
SHAKE128 and SHAKE256).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All three parameter sets, as the objects `mldsa_44`, `mldsa_65`, `mldsa_87`:

| Set | NIST category | pk | sk | sig |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 3 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 5 | 2592 | 4896 | 4627 |

| Python | C (`nc_mldsa_<ps>_...`) | Notes |
|---|---|---|
| `keypair() -> (pk, sk)` | `keypair` | one 32-byte RNG request (xi) |
| `sign(msg, sk) -> sig` | `sign` | pure ML-DSA, empty context, hedged (one 32-byte RNG request) |
| `verify(sig, msg, pk) -> bool` | `verify` | |
| `sign_ctx(msg, ctx, sk) -> sig` | `sign_ctx` | context of 0..255 bytes |
| `verify_ctx(sig, msg, ctx, pk) -> bool` | `verify_ctx` | |
| `keypair_internal(xi) -> (pk, sk)` | `keypair_internal` | Algorithm 6 |
| `sign_internal(mprime, rnd, sk) -> sig` | `sign_internal` | Algorithm 7 on the formatted M'; all-zero rnd = deterministic |
| `verify_internal(sig, mprime, pk) -> bool` | `verify_internal` | Algorithm 8 |
| `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES` | `NC_MLDSA_<PS>_*` | |

```python
from newciphers.mldsa import mldsa_65
pk, sk = mldsa_65.keypair()
sig = mldsa_65.sign(b"message", sk)
assert mldsa_65.verify(sig, b"message", pk)
```

The argument order follows the C functions with the output buffers and length arguments
removed. Signatures are detached and always `BYTES` long.

Differences from the C API (Python conventions of `PORTING.md`):

- `verify*` return `True` or `False`. A signature of the wrong length is an invalid signature
  and gives `False` (the C functions return the same error code for both).
- A key of the wrong length, a context longer than 255 bytes, an `xi` or `rnd` that is not 32
  bytes, a non-bytes argument and an RNG failure raise `NcError`.

Not ported, because the C header does not expose them either: HashML-DSA (pre-hash),
external-mu signing, `pk_from_sk`.

## Tests

`python -m unittest tests.test_mldsa` (from `src_python`), 8 tests, about 40 s in total.

- NIST ACVP vectors from `../tests/kat/mldsa/`, **all 84, all pass**:
  - `mldsa_keygen.txt`: 12 vectors (4 per set), xi -> pk, sk byte-exact.
  - `mldsa_siggen.txt`: 42 vectors (15 / 14 / 13 for ML-DSA-44 / 65 / 87), deterministic and
    hedged, external (pure with context) and internal interface. External vectors run through
    `sign_ctx` with the vector's rnd delivered by the `randombytes` hook, through `sign` when
    the context is empty, and through `sign_internal` on a locally formatted M'. Every
    signature is compared byte for byte and then verified.
  - `mldsa_sigver.txt`: 30 vectors (10 per set), 6 valid and 24 invalid (modified message,
    commitment, z, hint).
- The full set runs by default; nothing is cut, so `NC_FULL_KAT` has no effect here.
- Per set: round trips with contexts of 0, 85 and 255 bytes; rejection of a tampered message,
  signature (challenge, z, hint area), signature length, public key and context; hedged
  signatures differ; the deterministic variant is reproducible; `keypair` and `sign` draw
  exactly 32 bytes each; a 256-byte context, wrong key lengths and an RNG failure raise
  `NcError`.

## Speed

Measured with CPython 3.14 on a loaded desktop machine, so only a rough guide. Signing time
varies with the number of rejection-sampling rounds.

| Set | keypair | sign (mean of 10) | verify |
|---|---|---|---|
| ML-DSA-44 | 35 ms | 0.20 s | 41 ms |
| ML-DSA-65 | 48 ms | 0.27 s | 69 ms |
| ML-DSA-87 | 58 ms | 0.29 s | 81 ms |
