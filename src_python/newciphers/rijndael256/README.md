# rijndael256: Rijndael-256 (256-bit block, 256-bit key)

Pure-Python port of `../../../src/rijndael256` (C API: `include/nc_rijndael256.h`).
Nb = 8, Nk = 8, Nr = 14, ShiftRows offsets (0, 1, 3, 4), standard Rijndael key expansion.
Only 32-byte keys are accepted, as in the C library.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

The C code is bitsliced and constant-time. This port uses T-tables instead and is not.

## API

```python
from newciphers.rijndael256 import Rijndael256

c = Rijndael256(key)              # 32 bytes, anything else raises NcError
ct = c.encrypt_block(block)       # one 32-byte block
pt = c.decrypt_block(ct)
many = c.encrypt_blocks(data)     # any number of whole blocks (ECB), fast
c.clear()                         # drop the expanded key; later calls raise NcError
```

The C function names exist as well: `rijndael256_init(key) -> ctx`,
`rijndael256_encrypt_block(ctx, block)`, `rijndael256_decrypt_block(ctx, block)`,
`rijndael256_clear(ctx)`. Constants: `BLOCKBYTES` = 32, `KEYBYTES` = 32, `ROUNDS` = 14.

`encrypt_blocks` is an addition to the C API. It packs all blocks into one big integer,
so a round costs a few big-integer operations. `wgcm` and `accordion` use it for their
counter modes. There is no batched decryption (no mode here needs one).

`clear()` only drops the references to the round keys. Python cannot wipe memory.

## Tests (`tests/test_rijndael256.py`): all pass

| Test | Vectors |
|---|---|
| Published vector (Gladman's Rijndael set, Bouncy Castle `RijndaelTest` #21) | 1 |
| `tests/kat/rijndael256/ecb_vk.txt` | 256 of 256 |
| `tests/kat/rijndael256/ecb_vt.txt` | 256 of 256 |
| `tests/kat/rijndael256/ecb_tbl.txt` | 64 of 64 |
| 1000-fold encryption chain and back (reference value from `tests/test_rijndael256.c`) | 1 |

Each KAT vector is checked for encryption, decryption and the batched code path. Also
tested: 200 random round trips, batched against single-block encryption for 0 to 2100
blocks, rejected key and block lengths, use after `clear()`.

Run time of the whole test file: about 1 to 2 seconds. The full KAT set always runs.

## Speed (one core, CPython 3.14, a loaded machine)

About 0.18 ms per single block; about 0.5 s per MiB with `encrypt_blocks`.
