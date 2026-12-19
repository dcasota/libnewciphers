# newciphers.sdith: SDitH round 3 in pure Python

Port of `../../../src/sdith` (SDitH "v3", VOLE-in-the-head, upstream tag v3.0.0, the NIST
round-3 submission). Standard library only (`hashlib` for SHAKE); it does not wrap the C code.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All 12 parameter sets of `include/nc_sdith.h`, each as an object named like the C suffix:

| object | pk | sk | signature | cipher | proof of work |
|---|---|---|---|---|---|
| `cat1_short` / `cat1_short_cipherpow` | 70 | 147 | 3721 / 3721 | AES-128 | SHAKE128 / AES-128 |
| `cat1_fast` / `cat1_fast_cipherpow` | 70 | 147 | 4914 / 4643 | AES-128 | SHAKE128 / AES-128 |
| `cat3_short` / `cat3_short_cipherpow` | 98 | 208 | 8484 / 8484 | Rijndael-256 | SHAKE256 / Rijndael-256 |
| `cat3_fast` / `cat3_fast_cipherpow` | 98 | 208 | 10852 / 10452 | Rijndael-256 | SHAKE256 / Rijndael-256 |
| `cat5_short` / `cat5_short_cipherpow` | 132 | 275 | 15147 / 15147 | Rijndael-256 | SHAKE256 / Rijndael-256 |
| `cat5_fast` / `cat5_fast_cipherpow` | 132 | 275 | 19144 / 19144 | Rijndael-256 | SHAKE256 / Rijndael-256 |

```python
from newciphers.sdith import cat1_fast
pk, sk = cat1_fast.keypair()
sig = cat1_fast.sign(b"message", sk)        # detached, cat1_fast.BYTES bytes
assert cat1_fast.verify(sig, b"message", pk)
```

API per object: `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`,
constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. `sdith.PARAMETER_SETS` maps the names to
the objects. A key of the wrong length raises `NcError`; an invalid signature, including one of
the wrong length, makes `verify` return `False` (as the C functions do). A failing or short
`randombytes` hook raises `NcError` from `keypair` / `sign`.

Randomness: `keypair()` draws `2 * lambda/8` bytes in one `randombytes` call (public seed, then
secret seed), `sign()` draws `2 * lambda/8` bytes in one call (salt, then GGM root seed). This is
the draw order of `nc_sdith.c`, so the same random bytes give the same keys and signatures.

## Block ciphers

- Category 1: AES-128 (GGM tree, leaf commitments, VOLE stream, public matrix, key generation).
- Categories 3 and 5: Rijndael with a **256-bit block and a 256-bit key** (14 rounds, ShiftRows
  offsets 0/1/3/4). Category 3 pads its 192-bit seeds with 64 zero bits to make the key, pads the
  192-bit salt the same way to make the counter block, and keeps the low 192 bits of each output
  block for seeds and commitments.
- All of them run in a little-endian counter mode whose counter is OR-ed into the low bits of the
  tweaked salt.

`newciphers.common.aes` has no Rijndael-256 and takes one key per call, while the GGM tree needs
tens of thousands of different keys with two or more blocks each. `rijndael.py` therefore holds
its own "byte-sliced" AES-128 / Rijndael-256 (encryption and key schedule only): byte `j` of all
blocks of a batch is packed into one big integer, SubBytes is one `bytes.translate` per byte
position (with `common.aes.SBOX`), the other steps are a few big-integer operations per round.

## Files

- `__init__.py`  the 12 parameter sets
- `core.py`      key generation, signing, verification (GGM tree, VOLE, consistency check, PIOP
                 mux circuit, proof of work)
- `rijndael.py`  batched AES-128 / Rijndael-256
- `gf.py`        GF(2^128), GF(2^192), GF(2^256); carry-less multiplication through big-integer
                 multiplication of "spread" operands

## Differences from the C code (none of them changes an output)

- The C code processes GGM nodes and leaves in small groups with scratch buffers; the port expands
  a whole tree level per cipher batch and keeps all seeds, so the signer reads the sibling path and
  the hidden-leaf commitments from the tree it already has instead of walking it a second time.
- Bit matrices are handled as rows of Python integers; the transposition to field elements is only
  done where elements are needed.
- The public matrix times the challenge is evaluated with byte tables over all rows at once.
- The C library was hardened to be constant-time; this port is not (see above). Nothing is wiped.
- If the proof of work finds an all-zero `delta0` (probability about 2^-120) the port moves on to
  the next counter; the C loop would retry the same counter.
- Not ported: the AVX2 paths (the C library does not build them either).

## Tests

`python -m unittest tests.test_sdith` (from `src_python`):

- KAT: `../tests/kat/sdith/sdith_<set>.rsp`, seeded as in `tests/test_sdith.c` (NIST AES-256
  CTR_DRBG as randombytes hook). pk, sk and signature are compared byte for byte, the KAT signature
  is verified, and a modified message and a modified signature are rejected.
  The files hold the first 10 official records of the four category-1 sets and the first 5 of
  the eight category-3/5 sets (80 records). Default run: N = 3 records per category-1 set and
  N = 1 record per category-3/5 set (20 records, every set has a bit-exact check);
  `NC_FULL_KAT=1` runs all 80. **All 12 sets match on every record** (the full run of the 80
  records takes about 6 minutes).
- Sizes against the constants parsed from `include/nc_sdith.h`.
- Round trip with the system RNG, a flipped bit in every signature field, wrong message, wrong
  public key: by default on `cat1_fast`, `cat1_fast_cipherpow`, `cat3_fast`, `cat5_fast_cipherpow`;
  on all 12 sets with `NC_FULL_KAT=1`.
- Wrong key lengths raise `NcError` and wrong signature lengths give `False` (all sets); garbage
  signatures (constant, random, valid proof-of-work trailer with a random body) are rejected on
  one set per cipher / proof-of-work family; a failing or short RNG hook raises `NcError`.
- Batched AES-128 against `newciphers.common.aes`, batched counter mode against single blocks,
  field multiplication and inversion against a shift-and-add reference.

Rijndael-256 has no stand-alone published vector in the test; it is covered by the eight
category-3/5 known-answer tests.

## Speed

Measured with CPython 3.14 on a heavily loaded Windows machine (seconds per operation):

| set | keypair | sign | verify |
|---|---|---|---|
| cat1_fast / cat1_fast_cipherpow | 0.03 | 0.5 | 0.5 |
| cat1_short / cat1_short_cipherpow | 0.03 | 1.3 | 1.3 |
| cat3_fast / cat3_fast_cipherpow | 0.07 | 1.3 | 1.1 |
| cat3_short / cat3_short_cipherpow | 0.06 | 2.5 | 3.5 |
| cat5_fast / cat5_fast_cipherpow | 0.1 | 2.6 | 2.7 |
| cat5_short / cat5_short_cipherpow | 0.2 | 7 | 6 |

Whole test file: 23 tests, about 3 minutes by default (the 20 KAT vectors take about half of
it). `NC_FULL_KAT=1` adds the other 60 KAT vectors and the round trip of the remaining sets;
the 80 KAT vectors alone were measured at about 6 minutes.
