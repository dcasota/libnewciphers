# accordion: HCTR2, CHCTR2 and an experimental HCTR2 over Rijndael-256

Pure-Python port of `../../../src/accordion` (C API: `include/nc_accordion.h`).
**None of these functions is a NIST accordion.** NIST has specified none of Acc128,
Acc256 or BBBAcc. See `src/accordion/README.md` for the sources and for every design
choice; this port changes none of them.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

| Functions (`accordion_<name>_encrypt` / `_decrypt`) | Construction | Key | Minimum length | Cap (message and tweak, each) |
|---|---|---|---|---|
| `hctr2_aes128`, `hctr2_aes192`, `hctr2_aes256` | HCTR2 over AES, POLYVAL | 16 / 24 / 32 bytes | 16 bytes | 2^45 bytes (2^48 bits) |
| `chctr2_aes128`, `chctr2_aes256` | CHCTR2 = HCTR2 under K2 applied to HCTR2 under K1, same tweak | 32 / 64 bytes (K1 then K2) | 16 bytes | 2^61 bytes (2^64 bits) |
| `hctr2_r256` (**experimental, not NIST Acc256**) | HCTR2 with n = 256: Rijndael-256, POLYVAL-256 | 32 bytes | 32 bytes | 2^64 - 1 bytes |

All six modes of the C header are ported. Nothing is missing.

```python
from newciphers.accordion import accordion_hctr2_aes256_encrypt, accordion_hctr2_aes256_decrypt

ct = accordion_hctr2_aes256_encrypt(key, tweak, data)   # len(ct) == len(data)
pt = accordion_hctr2_aes256_decrypt(key, tweak, ct)
```

The arguments are `(key, tweak, data)`; `tweak` may be `b""` or `None`. Wrong key
length, data shorter than one block, and data or tweak above the cap raise `NcError`.
There is no authentication tag: decryption of any input succeeds.

Constants as in the C header without the `NC_ACCORDION_` prefix, for example
`HCTR2_MAXBYTES`, `CHCTR2_MAXBYTES`, `HCTR2_R256_MAXBYTES`, `HCTR2_R256_EXPERIMENTAL`.

## Length caps

The caps are checked on the lengths before any data is read, as in C.

- `HCTR2_R256_MAXBYTES` is `SIZE_MAX` in C. The port uses 2^64 - 1, the value of a
  64-bit build.
- In C the caps can be lowered at compile time (`NC_ACCORDION_*_MAX_BITS_LOG2`). The
  port has a run-time counterpart: `set_max_bits_log2(hctr2=48, chctr2=64, hctr2_r256=None)`
  with the same ranges ([8, 48], [8, 64], [8, 66]). Values above the defaults raise
  `NcError`. A call without arguments restores the defaults. `get_caps()` returns the
  caps in force, in bytes. The setting is process-wide.
- The per-key data limits (2^48 bits for HCTR2, 2^64 bits for CHCTR2) are not enforced,
  as in C. The caller must re-key.

## Implementation

- `hctr2.py`: one core for both block sizes. XCTR encrypts all counter blocks in one
  batched call (`AES.encrypt_blocks`, `Rijndael256.encrypt_blocks`).
- `polyval.py`: POLYVAL and POLYVAL-256 on Python integers. A step multiplies by the hash
  key through a 256-entry table of unreduced products. POLYVAL uses a Montgomery
  reduction modulo x^128 + x^127 + x^126 + x^121 + 1. POLYVAL-256 multiplies by
  H * x^-256 and folds modulo x^256 + x^10 + x^5 + x^2 + 1, as the C code does.
- CHCTR2 is the literal cascade of two HCTR2 calls.

## Tests (`tests/test_accordion.py`): all pass

| KAT file in `tests/kat/accordion/` | Source | Vectors |
|---|---|---|
| `hctr2_aes128.txt` | google/hctr2 | 200 of 200 |
| `hctr2_aes192.txt` | google/hctr2 | 150 of 150 |
| `hctr2_aes256.txt` | google/hctr2 | 350 of 350 |
| `chctr2_aes128.txt` | self-generated, non-NIST | 27 of 27 |
| `chctr2_aes256.txt` | self-generated, non-NIST | 27 of 27 |
| `hctr2_r256.txt` | self-generated, non-NIST | 26 of 26 |

Each vector is checked for encryption and decryption. The full set always runs (about
2 seconds). Also tested, as in the C test: 60 round trips per mode with lengths from one
block to 4096 bytes, diffusion after one flipped plaintext or tweak bit, CHCTR2 against the
cascade of the package's own HCTR2, bad arguments, rejection above the real caps, and the
exact cap boundaries with lowered caps (512 / 1024 / 1024 bytes, the C target
`test_accordion_caps`).

The test of the real caps cannot allocate 2^45 bytes. It passes an object that reports
such a length, which works because the caps are checked before the data is read. The C
test does the same with oversized length arguments.

Run time of the whole test file: about 10 seconds.

## Speed (one core, CPython 3.14, a loaded machine)

About 1.8 s per MiB for HCTR2-AES-256 and about 1.2 s per MiB for HCTR2-R256.

## Interface properties (audit 2026-12)
- **One-shot only, by construction.** HCTR2 is a two-pass wide-block mode: every output byte
  depends on every input byte, so there is no incremental interface and the whole message must be
  in memory. In place is supported.
- **Where the input caps come from.** They are not buffer sizes or 32-bit lengths: the code handles
  any `size_t` length (128-bit tweak-length encoding, `size_t` block counter), and HCTR2 over
  Rijndael-256 is capped by `size_t` only. The HCTR2 (2^48 bits) and CHCTR2 (2^64 bits) caps are a
  deliberate policy: the data volume NIST names for Acc128 and BBBAcc, which is also what the
  security proofs cover. The HCTR2 paper itself allows longer inputs, so the HCTR2 cap rejects
  inputs above 2^45 bytes (32 TiB in one call) that the paper would accept. Such a call cannot
  occur on current hardware.
- **Third-party vectors for CHCTR2.** `tests/kat/accordion/chctr2_aes{128,256}_hctr2rs.txt` hold the
  three known answers published in jedisct1/rust-hctr2 (`src/chctr2.rs`), copied unchanged.
- `set_max_bits_log2` changes process-wide state and is not thread-safe. It can only lower a cap
  and exists for the boundary tests; do not call it from several threads.
