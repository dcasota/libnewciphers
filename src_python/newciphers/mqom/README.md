# newciphers.mqom: MQOM v3 in pure Python

Port of `../../../src/mqom` (MQOM "MQ on my Mind", upstream v3.0.0 = NIST round-3 package):
a post-quantum signature based on the multivariate quadratic problem, built with the
MPC-in-the-head / VOLE-in-the-head paradigm. Standard library only (`hashlib` for SHAKE-128,
`newciphers.common` for AES-128, the RNG hook and `NcError`).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

All six parameter sets of `include/nc_mqom.h` (the NIST category 1 instances), with the same
names as the C suffixes:

| object                | field  | BLC variant      | pk | sk | sig  |
|-----------------------|--------|------------------|----|----|------|
| `cat1_gf16_fast_ct`   | GF(16) | correlated trees | 64 | 96 | 3316 |
| `cat1_gf16_fast_ot`   | GF(16) | one tree         | 64 | 96 | 3316 |
| `cat1_gf16_short_ct`  | GF(16) | correlated trees | 64 | 96 | 2932 |
| `cat1_gf16_short_ot`  | GF(16) | one tree         | 64 | 96 | 2932 |
| `cat1_gf2_shorter_ct` | GF(2)  | correlated trees | 52 | 72 | 2492 |
| `cat1_gf2_shorter_ot` | GF(2)  | one tree         | 52 | 72 | 2492 |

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

Every category-1 set uses **AES-128** (key = block = 16 bytes) everywhere: the PRG of
ExpandEquations, the GGM trees (`SeedDerive`), `SeedCommit`, `SeedExpand` and the grinding.
The XOF and all hashes are **SHAKE-128**. No Rijndael with a 256-bit block occurs (upstream
needs it only for categories 3 and 5, which the C library does not ship), so nothing beyond
`common.aes` is required as a primitive. `_sym.py` adds one thing for speed: a batched
AES-128 where every block has its own key (key schedules and rounds run on big integers),
because the one-tree variants derive each GGM node under its own tweaked-salt key.

### Files

- `_mqom.py`   key generation, signing, verification; both batch line commitment schemes
  (`_ct_*`: correlated small trees, `_ot_*`: one large tree with bounded opening), the PIOP,
  the AES grinding and the Fiat-Shamir hashes
- `_fields.py` GF(2)/GF(16) base fields, GF(256) and GF(256^2) extension fields
- `_sym.py`    SHAKE-128, single-key and multi-key batched AES-128, LinOrtho, TweakSalt

### Differences from the C code (none affect the outputs)

- Only the default code paths are ported (`Sign_default`, `Verify_default`, default BLC and
  PIOP). The memory-optimised paths (`*_memopt`), the streaming verifier, the pre-signature
  API (`sign_pre.c`) and the combined `crypto_sign` / `crypto_sign_open` (message || signature)
  calls are not ported; `nc_mqom.h` does not expose them either.
- The PIOP evaluates the quadratic forms through the transposed matrices
  (`x^T A y = (A^T x) . y`); the field elements are the same as in the row-by-row C code.
- The x4/x8 batching of the C code (Keccak, AES) is replaced by batching over all leaves.
- `verify` raises `NcError` for a signature or public key of the wrong length (PORTING.md
  convention); the C function returns its error code for a wrong signature length. Any other
  invalid signature returns `False`.
- No secret wiping.

## Test status

`python -m unittest tests.test_mqom` (from `src_python`): 21 tests, all pass.

- Known-answer test: `../tests/kat/mqom/PQCsignKAT_<set>.rsp` holds 3 vectors per parameter
  set. All 3 are run by default for all six sets (N = 3 = the full set; `NC_FULL_KAT=1`
  changes nothing here). pk, sk and signature match byte for byte and the signature verifies:
  **18 of 18 vectors pass**.
- Per set: round trip with the system RNG; tampered message, four tampered signature bytes
  (digest, nonce, middle and end of the opening) and a foreign public key are rejected;
  wrong lengths raise `NcError`. Sizes are checked against the macros of `nc_mqom.h`.
- Internals: multi-key AES against `common.aes`, field arithmetic identities, the row
  combination against scalar arithmetic.

## Speed

Measured with CPython 3.14 on a loaded desktop machine; whole test file about 90 s.

| set                   | keypair | sign   | verify | KAT test (3 vectors) |
|-----------------------|---------|--------|--------|----------------------|
| `cat1_gf16_fast_ct`   | 0.02 s  | 0.3 s  | 0.25 s | 1.3 s                |
| `cat1_gf16_fast_ot`   | 0.04 s  | 0.35 s | 0.3 s  | 1.9 s                |
| `cat1_gf16_short_ct`  | 0.04 s  | 1.0 s  | 0.9 s  | 5.6 s                |
| `cat1_gf16_short_ot`  | 0.04 s  | 1.0 s  | 1.1 s  | 6.0 s                |
| `cat1_gf2_shorter_ct` | 0.10 s  | 2.3 s  | 1.7 s  | 8.5 s                |
| `cat1_gf2_shorter_ot` | 0.08 s  | 3.6 s  | 4.0 s  | 15 s                 |

Signing time varies with the grinding (the number of nonces tried is random; on average
2^17 nonces for `cat1_gf2_shorter_ct`).
