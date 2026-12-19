# newciphers.mqom: MQOM v3 in pure Python

Port of `../../../src/mqom` (MQOM "MQ on my Mind", upstream v3.0.0 = NIST round-3 package):
a post-quantum signature based on the multivariate quadratic problem, built with the
MPC-in-the-head / VOLE-in-the-head paradigm. Standard library only (`hashlib` for SHAKE,
`newciphers.common` for AES-128, the RNG hook and `NcError`, and the batched Rijndael-256 of
`newciphers.sdith.rijndael` for the category 3 and 5 sets).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All 18 parameter sets of `include/nc_mqom.h` (= all instances of the specification), with
the same names as the C suffixes:

| object (`_ct` / `_ot`)     | cat | field  | trade-off | cipher / XOF             | pk  | sk  | sig `_ct` / `_ot` |
|----------------------------|-----|--------|-----------|--------------------------|-----|-----|-------------------|
| `cat1_gf16_fast_{ct,ot}`   | 1   | GF(16) | fast      | AES-128 / SHAKE128       | 64  | 96  | 3316 / 3316       |
| `cat1_gf16_short_{ct,ot}`  | 1   | GF(16) | short     | AES-128 / SHAKE128       | 64  | 96  | 2932 / 2932       |
| `cat1_gf2_shorter_{ct,ot}` | 1   | GF(2)  | shorter   | AES-128 / SHAKE128       | 52  | 72  | 2492 / 2492       |
| `cat3_gf16_fast_{ct,ot}`   | 3   | GF(16) | fast      | Rijndael-256* / SHAKE256 | 96  | 144 | 7564 / 7660       |
| `cat3_gf16_short_{ct,ot}`  | 3   | GF(16) | short     | Rijndael-256* / SHAKE256 | 96  | 144 | 6556 / 6556       |
| `cat3_gf2_shorter_{ct,ot}` | 3   | GF(2)  | shorter   | Rijndael-256* / SHAKE256 | 78  | 108 | 5932 / 5890       |
| `cat5_gf16_fast_{ct,ot}`   | 5   | GF(16) | fast      | Rijndael-256 / SHAKE256  | 128 | 192 | 13540 / 13380     |
| `cat5_gf16_short_{ct,ot}`  | 5   | GF(16) | short     | Rijndael-256 / SHAKE256  | 128 | 192 | 12100 / 11716     |
| `cat5_gf2_shorter_{ct,ot}` | 5   | GF(2)  | shorter   | Rijndael-256 / SHAKE256  | 104 | 144 | 10836 / 10804     |

`_ct` = correlated trees, `_ot` = one tree. Rijndael-256 = 256-bit block and key; (*) category 3
pads its 192-bit keys and plaintexts with 64 zero bits and truncates the ciphertext.

```python
from newciphers.mqom import cat1_gf16_fast_ct as mqom

pk, sk = mqom.keypair()
sig = mqom.sign(b"message", sk)          # detached, always mqom.BYTES bytes
assert mqom.verify(sig, b"message", pk)  # True / False
```

Each object offers `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`,
`verify(sig, msg, pk) -> bool` and `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`.
`newciphers.mqom.PARAMETER_SETS` maps the names to the same objects.

Random bytes are drawn through `newciphers.common.randombytes` in the same order and sizes
as the C code (keypair: `seed_x`, then `mseed_eq`; sign: `mseed`, then `salt`), so the port
gives the same keys and signatures as the C library for the same random bytes.

### Block cipher and hash

One lambda-bit block cipher is used everywhere (the PRG of ExpandEquations, the GGM trees
(`SeedDerive`), `SeedCommit`, `SeedExpand` and the grinding), and one XOF for all hashes:

- category 1: **AES-128** (key = block = 16 bytes) and **SHAKE-128**;
- category 5: **Rijndael-256-256** (key = block = 32 bytes) and **SHAKE-256**;
- category 3: Rijndael-256-256 with the 24-byte key and the 24-byte plaintext padded with
  8 zero bytes and the ciphertext truncated to 24 bytes, and SHAKE-256.

`_sym.py` adds two things for speed: a batched AES-128 where every block has its own key (key
schedules and rounds run on big integers), because the one-tree variants derive each GGM node
under its own tweaked-salt key; and, for categories 3 and 5, the byte-sliced batched
Rijndael-256 of `newciphers.sdith.rijndael` (many blocks and / or many keys per call), checked
in the tests against `newciphers.rijndael256`.

### Files

- `_mqom.py`   key generation, signing, verification; both batch line commitment schemes
  (`_ct_*`: correlated small trees, `_ot_*`: one large tree with bounded opening), the PIOP,
  the AES grinding and the Fiat-Shamir hashes
- `_fields.py` GF(2)/GF(16) base fields, GF(256) and GF(256^2) extension fields
- `_sym.py`    per category (`Sym`): SHAKE-128 / SHAKE-256, the lambda-bit block cipher
  (single-key and multi-key batched AES-128; Rijndael-256 with padding for category 3),
  LinOrtho, TweakSalt

### Differences from the C code (none affect the outputs)

- Only the default code paths are ported (`Sign_default`, `Verify_default`, default BLC and
  PIOP). The memory-optimised paths (`*_memopt`), the streaming verifier, the pre-signature
  API (`sign_pre.c`) and the combined `crypto_sign` / `crypto_sign_open` (message || signature)
  calls are not ported; `nc_mqom.h` does not expose them either.
- The PIOP evaluates the quadratic forms through the transposed matrices
  (`x^T A y = (A^T x) . y`); the field elements are the same as in the row-by-row C code.
- The x4/x8 batching of the C code (Keccak, AES) is replaced by batching over all leaves.
- `verify` returns `False` for a signature of the wrong length, like the C function (and as
  PORTING.md requires); a public or secret key of the wrong length raises `NcError`.
- A failing or short `randombytes` hook raises `NcError` from `keypair` / `sign`.
- No secret wiping.

## Test status

`python -m unittest tests.test_mqom` (from `src_python`): 38 tests in about 3 minutes by
default, 48 tests in about 23 minutes with `NC_FULL_KAT=1`; all pass (CPython 3.14, loaded
machine).

- Known-answer test: `../tests/kat/mqom/PQCsignKAT_<set>.rsp` holds the first 10 official
  vectors of each of the 18 parameter sets. Default run: the first 3 vectors of the six
  category-1 sets and the first vector of the twelve category-3/5 sets (N = 3 / 1; every set
  has a bit-exact check, 30 vectors); `NC_FULL_KAT=1` runs all 10 vectors of every set.
  pk, sk and signature match byte for byte and the signature verifies: **180 of 180 vectors
  pass** in the full run.
- Round trip with the system RNG; tampered message, one tampered bit in every signature field
  (digest, salt, nonce, start / middle / end of the opening), a foreign public key and
  malformed signatures (wrong length, constant, random, valid header with a random opening)
  are rejected; wrong key lengths raise `NcError`. Default: the six category-1 sets,
  `cat3_gf16_fast_ot` and `cat5_gf16_fast_ct`; all 18 sets with `NC_FULL_KAT=1`.
- Wrong lengths on all 18 sets; a failing / short RNG hook raises `NcError`. Sizes are
  checked against the macros of `nc_mqom.h`.
- Internals: multi-key AES against `common.aes`, the Rijndael paths (single key, multi key,
  category-3 padding) against `newciphers.rijndael256`, LinOrtho for the three seed sizes,
  field arithmetic identities, the row combination against scalar arithmetic.

## Speed

Measured with CPython 3.14 on a loaded desktop machine (seconds per operation; signing time
varies with the grinding, the number of nonces tried is random):

| set                    | sign | verify |   | set                    | sign | verify |
|------------------------|------|--------|---|------------------------|------|--------|
| `cat1_gf16_fast_ct`    | 0.3  | 0.25   |   | `cat3_gf2_shorter_ct`  | 4.1  | 2.6    |
| `cat1_gf16_fast_ot`    | 0.35 | 0.3    |   | `cat3_gf2_shorter_ot`  | 3.1  | 2.7    |
| `cat1_gf16_short_ct`   | 1.0  | 0.9    |   | `cat5_gf16_fast_ct`    | 1.2  | 0.9    |
| `cat1_gf16_short_ot`   | 1.0  | 1.1    |   | `cat5_gf16_fast_ot`    | 1.0  | 0.9    |
| `cat1_gf2_shorter_ct`  | 2.3  | 1.7    |   | `cat5_gf16_short_ct`   | 3.7  | 3.3    |
| `cat1_gf2_shorter_ot`  | 3.6  | 4.0    |   | `cat5_gf16_short_ot`   | 3.6  | 3.3    |
| `cat3_gf16_fast_ct`    | 0.9  | 0.8    |   | `cat5_gf2_shorter_ct`  | 5.6  | 5.5    |
| `cat3_gf16_fast_ot`    | 0.6  | 0.5    |   | `cat5_gf2_shorter_ot`  | 5.0  | 5.0    |
| `cat3_gf16_short_ct`   | 2.4  | 2.2    |   |                        |      |        |
| `cat3_gf16_short_ot`   | 1.9  | 2.1    |   |                        |      |        |
