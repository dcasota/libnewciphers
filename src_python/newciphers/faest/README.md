# newciphers.faest: FAEST in pure Python

A port of `../../../src/faest` (the FAEST round-3 reference implementation, FAEST
specification v3.0, as wrapped by `nc_faest.c`). FAEST is a VOLE-in-the-head signature scheme
whose security rests on AES, or on Even-Mansour built from AES/Rijndael for the EM variants.
The port needs only the Python standard library (`hashlib` for SHAKE) and `newciphers.common`.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## API

One object per parameter set, named like the C functions (`nc_faest_128s_keypair` becomes
`faest_128s.keypair`):

```python
from newciphers.faest import faest_128f

pk, sk = faest_128f.keypair()
sig = faest_128f.sign(b"message", sk)      # detached, always faest_128f.BYTES long
assert faest_128f.verify(sig, b"message", pk)
```

| Object | pk | sk | signature |
|---|---|---|---|
| `faest_128s` | 32 | 32 | 4066 |
| `faest_128f` | 32 | 32 | 5170 |
| `faest_192s` | 48 | 40 | 9410 |
| `faest_192f` | 48 | 40 | 11738 |
| `faest_256s` | 48 | 48 | 16626 |
| `faest_256f` | 48 | 48 | 20856 |
| `faest_em_128s` | 32 | 32 | 3466 |
| `faest_em_128f` | 32 | 32 | 4170 |
| `faest_em_192s` | 48 | 48 | 7874 |
| `faest_em_192f` | 48 | 48 | 9818 |
| `faest_em_256s` | 64 | 64 | 14554 |
| `faest_em_256f` | 64 | 64 | 18084 |

Each object has `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`
and the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. `PARAMETER_SETS` maps the names
to the objects. Also, as in C and Rust: `sign_with_randomness(msg, sk, rho)`, FAEST.Sign with
caller-supplied randomness of any length (deterministic; `sign` calls it with `lambda/8` random
bytes), and `validate_keypair(pk, sk) -> bool`, which checks the key-generation rule and that
`pk` belongs to `sk`.

Errors and edge cases:

- A secret or public key of the wrong length, or a non-bytes argument, raises `NcError`.
- `verify` returns `False` for every invalid signature, including one of the wrong length
  (the C function returns its error code for that case too).
- RNG failure: the C wrapper turns a failing `nc_randombytes` into an error and wipes the
  output buffer. Here `randombytes` raises `NcError`, the exception leaves `keypair` / `sign`
  and no key or signature is returned.
- As in the C code (since faest-ref 3.1.0), `sign` and `sign_with_randomness` refuse a secret
  key that breaks the key-generation rule (the two lowest bits of the OWF key must not both be
  1) with `NcError`; before, both signed with such a key and the signature did not verify.
  They do not check that the public key belongs to the secret key: `validate_keypair` does;
  use it for keys that come from storage.

Random bytes are drawn in the same order as in C: in `keypair` the OWF key (`lambda/8` bytes,
drawn again while its two lowest bits are both 1), then the OWF input; in `sign` the
`lambda/8` bytes of `rho`.

## What is ported

Everything the C library uses, for all 12 parameter sets:

| File | Content | C sources |
|---|---|---|
| `__init__.py` | public API, key generation | `nc_faest.c`, `faest_<ps>.c` |
| `_core.py` | sign, verify, VOLE commit/reconstruct, BAVC (GGM tree), random oracles, VOLE hash, leaf hash | `faest_impl.c`, `vole.c`, `bavc.c`, `random_oracle.c`, `universal_hashing.c`, `utils.c` |
| `_owf.py` | one-way functions, witness extension, AES/EM constraints of prover and verifier, ZK hashes | `owf.c`, `aes.c`, `faest_aes_{128,192,256}.c`, `universal_hashing.c` |
| `_field.py` | GF(2^128/192/256) and GF(2^384/576/768) | `fields.c` |
| `_aes.py` | Rijndael with 128/192/256-bit blocks, the AES-CTR seed-expansion PRG | `aes.c` |
| `_params.py` | parameter sets, table loader | `parameters.h`, `instances.c` |
| `_tables.py` | generated: the VOLE-multiplication tables and field constants | `tables/*.h`, `fields.c`, `faest_aes_*.c` |
| `_gen_tables.py` | the converter that wrote `_tables.py` | |

Not ported, because the C library does not expose it: the unpacked-key API of the reference
code (`faest_<ps>_unpack_private_key`, `..._unpacked_sign`) and its AES-NI/AVX2 code paths.

Notes on the implementation:

- Bit strings and field elements are Python integers (bit `i` of a C byte array is bit `i` of
  the integer), GF(2) matrices are lists of such integers.
- Carry-less multiplication uses one big-integer multiplication: each bit of an operand is
  moved into a byte of its own, the two numbers are multiplied, and the parity of every byte
  of the product is a coefficient of the result.
- The PRG is called once per node of the GGM tree (up to 61440 leaves). `_aes.prg_lanes`
  encrypts many seeds at once, key schedules included, by packing all of them into one big
  integer (the same idea as `newciphers.common.aes`, extended to one key per block).
- `_tables.py` (about 450 kB) holds the tables that the reference code ships as generated
  headers. They are part of the algorithm, like an S-box, and were converted by
  `_gen_tables.py`, not typed by hand. To regenerate: `python -m newciphers.faest._gen_tables`
  from `src_python`. A test re-parses the C headers and compares.

## Tests

`python -m unittest tests.test_faest` from `src_python`.

- **Known answers.** `../tests/kat/faest/PQCsignKAT_faest_<ps>.rsp` holds the first 5 records of
  the official round-3 known-answer files. The test compares the SHA-256 of every stored file
  with the reference digest in the C test (`../tests/test_faest.c`, read at run time), checks the
  seeds and messages of all 5 records against the NIST master DRBG, and then, per record, seeds
  the NIST CTR_DRBG, generates key pair and signature and compares public key, secret key and
  signed message field by field with the file. The default run does this for the first 2 records
  of each parameter set, `NC_FULL_KAT=1` for all 5. **All 12 parameter sets match.**
- Round trip with fresh keys for every parameter set; a modified message, a modified
  signature, a modified counter, a set grinding bit, a wrong public key and wrong signature
  lengths are rejected; wrong key lengths raise `NcError`.
- RNG failure raises `NcError`; key generation redraws rejected keys; `sign` is deterministic
  for a fixed `rho`; `validate_keypair`; signing and verifying need no deep recursion; sizes equal those of `include/nc_faest.h`; parameters, tables and field
  constants equal the upstream C sources; field arithmetic and the PRG are checked against
  slow reference code.

## Speed

Measured on a heavily loaded Windows machine (Python 3.14), so read the numbers as upper
bounds. The whole test file ran in 518 s (33 tests, all passed). Per parameter set, the KAT
test is 2 key generations, 2 signatures and 2 verifications; the round-trip test is 1
signature and 5 full verifications. Key generation takes well under 10 ms.

| Parameter set | KAT test (N = 2) | Round-trip test | one sign / one verify (about) |
|---|---|---|---|
| `faest_128s` | 8.8 s | 14.6 s | 2 s / 2 s |
| `faest_128f` | 2.2 s | 2.8 s | 0.6 s / 0.4 s |
| `faest_192s` | 21.5 s | 41.6 s | 6 s / 6 s |
| `faest_192f` | 5.9 s | 10.4 s | 1.7 s / 1.3 s |
| `faest_256s` | 51.4 s | 96.2 s | 13 s / 13 s |
| `faest_256f` | 19.3 s | 32.0 s | 4 s / 3 s |
| `faest_em_128s` | 4.0 s | 8.4 s | 1.2 s / 1.1 s |
| `faest_em_128f` | 1.7 s | 2.5 s | 0.5 s / 0.3 s |
| `faest_em_192s` | 27.9 s | 32.0 s | 4 s / 3.5 s |
| `faest_em_192f` | 6.4 s | 9.7 s | 1.4 s / 1 s |
| `faest_em_256s` | 38.4 s | 45.4 s | 12 s / 9 s |
| `faest_em_256f` | 12.3 s | 18.6 s | 2.5 s / 2 s |

`faest_256s` is the only set whose two tests together (about 148 s in that run) exceed the
2-minute guideline of `PORTING.md`; the default run keeps 2 records per set (the C and Rust
tests check 5). Most of the time goes into the AES PRG for the GGM tree leaves (the "s" sets
have 22528 to 61440 leaves, each expanded to `ell + 10*k` bits).
