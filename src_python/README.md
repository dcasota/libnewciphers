# newciphers: the Python port of libnewciphers

A native, pure-Python port of the C library in `../src`. It does not wrap the C code and
needs nothing but the Python standard library (Python 3.11 or newer). Each scheme is a
package of its own and produces the same keys, ciphertexts and signatures as the C library
when it is given the same random bytes.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## Running the tests

From this directory (`src_python`):

```
python -m unittest discover -s tests
```

One scheme only, for example the shared code: `python -m unittest tests.test_common`

The known-answer files are read from `../tests/kat/`, so keep the repository layout intact.
Pure Python is slow, so long known-answer sets are cut to their first vectors by default.
Set the environment variable `NC_FULL_KAT=1` to run them in full.

## Layout

```
src_python/
  PORTING.md                  conventions every port follows
  pyproject.toml              package metadata (no dependencies)
  newciphers/
    common/                   shared code: RNG, NIST CTR_DRBG, AES, errors
    <scheme>/                 one package per scheme, named like ../src/<scheme>
    <scheme>/README.md        what is ported, test status, speed
  tests/
    test_common.py            tests of the shared code
    test_<scheme>.py          one test file per scheme
```

## Using it

No installation is needed: run Python from `src_python`, or add this directory to
`PYTHONPATH`. (`pip install .` also works.)

Each parameter set mirrors the C API of `../include/nc_<scheme>.h`:

- KEM: `keypair() -> (pk, sk)`, `encaps(pk) -> (ct, ss)`, `decaps(ct, sk) -> ss`
- Signature: `keypair() -> (pk, sk)`, `sign(msg, sk) -> sig`, `verify(sig, msg, pk) -> bool`

Inputs and outputs are `bytes`. Errors raise `newciphers.common.NcError`.

### Shared code (`newciphers.common`)

| Name | Purpose |
|---|---|
| `randombytes(n)` | `n` random bytes from the system RNG, or from the hook if one is set |
| `set_randombytes_hook(fn)` | install `fn(n) -> bytes` as the RNG; `None` restores the system RNG |
| `NistCtrDrbg(seed48).random_bytes(n)` | the NIST AES-256 CTR_DRBG behind the known-answer files |
| `aes.AES(key)` | AES-128/192/256: `encrypt_block`, `decrypt_block`, `encrypt_blocks` |
| `aes.ctr_keystream(key, iv16, n)` | `n` bytes of AES-CTR keystream (128-bit big-endian counter) |
| `aes.ecb_encrypt(key, data)` | AES-ECB over whole blocks |
| `ct_eq(a, b)` | byte string comparison (`hmac.compare_digest`) |
| `NcError` | the exception raised on bad input or failed verification |

A deterministic run, as the known-answer tests do it:

```python
from newciphers.common import NistCtrDrbg, set_randombytes_hook

set_randombytes_hook(NistCtrDrbg(seed).random_bytes)   # seed: 48 bytes
# ... keypair(), encaps(), sign() now draw from the DRBG ...
set_randombytes_hook(None)                              # back to the system RNG
```

## Status

| Scheme | Status |
|---|---|
| mlkem | complete: 512/768/1024, 240 ACVP vectors |
| mldsa | complete: 44/65/87, 84 ACVP vectors |
| slhdsa | complete: all 12 sets, 146 ACVP vectors (about 4 minutes) |
| ascon | complete: all official vectors |
| hqc | complete: HQC-1/3/5, 100 vectors per set (5 field by field, the rest by checksum) |
| rijndael256 | complete: 576 vectors |
| wgcm | complete: 3 profiles, 45 AEAD and 32 hash vectors |
| accordion | complete: 6 modes, 780 vectors |
| faest | complete: all 12 sets, 2 official records per set by checksum (about 4 to 9 minutes) |
| mayo | complete: 4 sets, 3 vectors per set |
| uov | complete: 6 sets, 100 vectors per set by checksum (about 5 minutes) |
| qruov | complete: 10 sets, leak-free and spec-exact signing; 100 vectors per set by checksum. The six `l10` sets are only proven with `NC_FULL_KAT=1` (about 34 minutes) |
| snova | complete: 3 sets, 3 vectors per set |
| mqom | complete: 6 sets, 3 vectors per set |
| sdith | complete: 12 sets, 20 vectors |
| sqisign | complete: levels 1/3/5 (keygen, sign, verify), 3 vectors per level |

The shared code (`newciphers.common`) is complete and tested.
