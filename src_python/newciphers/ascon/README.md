# ascon: Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128 (NIST SP 800-232)

Pure-Python port of `../../../src/ascon` (C API: `include/nc_ascon.h`), which wraps the
ascon-c reference implementation. Ascon uses no randomness.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

| SP 800-232 name | Function | Result |
|---|---|---|
| Ascon-AEAD128 | `ascon_aead128_encrypt(m, ad, npub, k)` | ciphertext followed by the 16-byte tag |
| Ascon-AEAD128 | `ascon_aead128_decrypt(c, ad, npub, k)` | the plaintext; `NcError` if the tag is wrong |
| Ascon-Hash256 | `ascon_hash256(data)` | 32 bytes |
| Ascon-XOF128 | `ascon_xof128(outlen, data)` | `outlen` bytes |
| Ascon-CXOF128 | `ascon_cxof128(outlen, data, cs)` | `outlen` bytes; `cs` of at most 256 bytes |

All four algorithms of the C header are ported. Nothing is missing.

The arguments follow the C order without the output buffers. Key and nonce must be 16
bytes. `m`, `ad`, `data` and `cs` may be `None` for empty. A ciphertext shorter than
the tag, wrong key or nonce lengths, a customization string above 256 bytes and a negative
output length raise `NcError`. An output length of 0 returns `b""`.

Constants: `AEAD128_KEYBYTES`, `AEAD128_NONCEBYTES`, `AEAD128_TAGBYTES` (16 each),
`HASH256_BYTES` (32), `CXOF128_MAX_CUSTOMBYTES` (256).

A failed tag check raises `NcError` and returns nothing. C zeroes the output buffer.

## Implementation

`core.py`: the permutation on five 64-bit integers, little-endian byte order as in
ascon-c, and the four modes. The initial values are built from the parameters (variant,
rounds, rate, output bits) as in the upstream `constants.h`. The tag is compared with
`ct_eq`.

## Tests (`tests/test_ascon.py`): all pass

| KAT file in `tests/kat/ascon/` | Vectors |
|---|---|
| `LWC_AEAD_KAT_128_128.txt` | 1089 of 1089 (encrypt, decrypt, one tampered decrypt each) |
| `LWC_HASH_KAT_128_256.txt` | 1025 of 1025 |
| `LWC_XOF_KAT_128_512.txt` | 1025 of 1025 (plus a shorter output as a prefix each) |
| `LWC_CXOF_KAT_128_512.txt` | 1089 of 1089 (plus a shorter output as a prefix each) |

The Hash and XOF files are the complete upstream files (message lengths 0 to 1024 bytes).
The full set always runs. Every Hash/XOF/CXOF vector also runs through the incremental
classes with several chunk sizes, and every AEAD vector through the SP 800-232 Sec. 4.2
options (truncated tag, nonce masking). Also tested, as in
the C test: 200 AEAD round trips with changed ciphertext, AD, nonce and key; the limit of
the customization string; argument checks.

Run time of the whole test file: about one minute.

`tests/test_ascon_external.py`, the external conformance suites
(`../../../tests/kat/ascon/README.md`): all 252 tests of the Project Wycheproof AEAD128 file;
of the 420 tests of the four NIST ACVP sample sets the 17 with whole-byte lengths (AEAD128 1,
Hash256 12, XOF128 3, CXOF128 1), the other 403 counted as not applicable (lengths in bits that
are not whole bytes; the interface takes byte strings).

## Speed (one core, CPython 3.14, a loaded machine)

About 4 s per MiB for AEAD128 and about 12 s per MiB for Hash256.

## Options and incremental interface

- `ascon_aead128_encrypt_ex(m, ad, npub, k, taglen=16)` / `ascon_aead128_decrypt_ex(c, ad, npub, k, taglen=16)`:
  the implementation options of SP 800-232 Sec. 4.2. `taglen` 4..16 bytes truncates the tag
  to its leftmost bytes; a 32-byte key K1 || K2 selects nonce masking (Ascon-AEAD128 under K1
  with the nonce `npub` xor K2).
- `AsconHash256()` with `update(data)` and `final()`; `AsconXof128()` and `AsconCxof128(cs)`
  with `absorb(data)` and `squeeze(n)` (repeatable; the outputs concatenate to the one-shot
  output); `copy()` on all three. The C counterparts are `nc_ascon_hash256_init/_update/_final`
  and `nc_ascon_{xof128,cxof128}_init/_absorb/_squeeze`.
- The AEAD functions are one-shot. The caller's duties from SP 800-232 Sec. 4.3 (unique
  nonces, at most 2^54 bytes per key, tag-length rules) are listed in `src/ascon/README.md`.
