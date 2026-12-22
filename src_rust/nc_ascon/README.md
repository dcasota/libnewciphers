# nc_ascon

Native Rust port of `../../src/ascon`: Ascon as standardized in NIST SP 800-232 (August 2025).
The C library wraps the ascon-c reference ("ref") implementations; this crate ports them. No
FFI, `#![forbid(unsafe_code)]`, depends only on `nc_common`.

## Ported (everything in `include/nc_ascon.h`)

| Algorithm | C | Rust |
|---|---|---|
| Ascon-AEAD128 | `nc_ascon_aead128_encrypt` | `ascon_aead128_encrypt(m, ad, npub, k) -> Result<Vec<u8>, NcError>` (ciphertext \|\| 16-byte tag) |
| | `nc_ascon_aead128_decrypt` | `ascon_aead128_decrypt(c, ad, npub, k) -> Result<Vec<u8>, NcError>` |
| Ascon-Hash256 | `nc_ascon_hash256` | `ascon_hash256(input) -> Result<[u8; 32], NcError>` |
| Ascon-XOF128 | `nc_ascon_xof128` | `ascon_xof128(out, input) -> Result<(), NcError>` (any output length) |
| Ascon-CXOF128 | `nc_ascon_cxof128` | `ascon_cxof128(out, input, cs) -> Result<(), NcError>` |

Constants: `ASCON_AEAD128_KEYBYTES`, `ASCON_AEAD128_NONCEBYTES`, `ASCON_AEAD128_TAGBYTES` (16
each), `ASCON_HASH256_BYTES` (32), `ASCON_CXOF128_MAX_CUSTOMBYTES` (256).

Errors: a key or nonce that is not 16 bytes, a ciphertext shorter than the tag, or a
customization string longer than 256 bytes (the SP 800-232 limit of 2048 bits) gives
`NcError::InvalidLength`. A failed authentication gives `NcError::VerificationFailed`; the
decrypted bytes are wiped and never returned (C zeroes the caller's buffer). The hash and XOF
functions cannot fail; they return `Result` to mirror the C API. A (key, nonce) pair must never
be used twice.

## Constant time

Ascon uses only XOR, AND, NOT and rotations on 64-bit words: no tables, no secret-dependent
branches. The tag comparison ORs the XOR of all 16 tag bytes without an early exit, maps the
result to one bit without branching, and only that bit (accept or reject) is declassified, as in
the C wrapper. States and key words are wiped with `nc_common::ct`.

The Rust port has NOT been checked with Valgrind or dudect.

## Tests (`cargo test --release -p nc_ascon`): all pass

The upstream LWC known-answer files in `../../tests/kat/ascon/`, all vectors:

| File | Algorithm | Vectors |
|---|---|---|
| `LWC_AEAD_KAT_128_128.txt` | Ascon-AEAD128 (encrypt, decrypt, one modified byte is rejected) | 1089 of 1089 |
| `LWC_HASH_KAT_128_256.txt` | Ascon-Hash256 | 1025 of 1025 |
| `LWC_XOF_KAT_128_512.txt` | Ascon-XOF128 (64-byte output and a shorter prefix) | 1025 of 1025 |
| `LWC_CXOF_KAT_128_512.txt` | Ascon-CXOF128 (64-byte output and a shorter prefix) | 1089 of 1089 |

Also: 200 random round trips with a modified ciphertext, every tag byte, AD, nonce and key;
length checks; zero-length outputs.

`tests/external.rs`, the external conformance suites (`../../tests/kat/ascon/README.md`):

| File | Tests run / not applicable |
|---|---|
| `wycheproof_ascon_sp800_232_aead128_test.txt` (Project Wycheproof) | 252 / 0 |
| `acvp_ascon_aead128.txt` (NIST ACVP) | 1 / 239 |
| `acvp_ascon_hash256.txt` (NIST ACVP) | 12 / 48 |
| `acvp_ascon_xof128.txt` (NIST ACVP) | 3 / 57 |
| `acvp_ascon_cxof128.txt` (NIST ACVP) | 1 / 59 |

Not applicable: ACVP tests whose lengths in bits are not whole bytes (the interface takes byte
strings).

## Not ported

Nothing is missing.

## Options and incremental interface

- `ascon_aead128_encrypt_ex` / `ascon_aead128_decrypt_ex` (C: `nc_ascon_aead128_encrypt_ex` /
  `_decrypt_ex`): the implementation options of SP 800-232 Sec. 4.2. `taglen` 4..=16 truncates the
  tag to its leftmost bytes; a 32-byte key `K1 || K2` selects nonce masking (Ascon-AEAD128 under
  `K1` with the nonce `npub ^ K2`).
- `AsconHash256` (`new`, `update`, `finalize`), `AsconXof128` and `AsconCxof128` (`new`, `absorb`,
  `squeeze`, repeatable): incremental interfaces; `Clone`; wiped on drop.
- The AEAD functions are one-shot. The caller's duties from SP 800-232 Sec. 4.3 (unique nonces, at
  most 2^54 bytes per key, tag-length rules) are listed in `src/ascon/README.md`.

The KAT files are the complete upstream files. Every Hash/XOF/CXOF vector also runs through the
incremental types with several chunk sizes, and every AEAD vector through the options.
