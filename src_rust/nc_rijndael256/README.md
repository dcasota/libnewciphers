# nc_rijndael256

Native Rust port of `../../src/rijndael256`: Rijndael with a 256-bit block and a 256-bit key
(Nb = 8, Nk = 8, Nr = 14, ShiftRows offsets 0, 1, 3, 4), the "wider AES" that NIST proposes to
standardize (SP 800-197 pre-draft call for comments, December 2024). NIST has not published a
specification text or test vectors yet; the algorithm follows the Rijndael AES proposal
(Daemen and Rijmen, 1999). No FFI, `#![forbid(unsafe_code)]`, depends only on `nc_common`.

## API (mirrors `include/nc_rijndael256.h`)

| C | Rust |
|---|---|
| `nc_rijndael256_ctx`, `nc_rijndael256_init` | `Rijndael256::new(key)` / `Rijndael256::init(key)` / `rijndael256_init(key)`; a key that is not 32 bytes gives `NcError::InvalidLength` |
| `nc_rijndael256_encrypt_block` | `ctx.encrypt_block(&mut block)` (in place) / `rijndael256_encrypt_block(&ctx, &mut out, &input)` |
| `nc_rijndael256_decrypt_block` | `ctx.decrypt_block(&mut block)` / `rijndael256_decrypt_block(&ctx, &mut out, &input)` |
| `nc_rijndael256_clear` | `ctx.clear()` / `rijndael256_clear(&mut ctx)`; the round keys are also wiped on drop |
| `NC_RIJNDAEL256_BLOCKBYTES`, `_KEYBYTES`, `_ROUNDS` | `BLOCKBYTES`, `KEYBYTES`, `ROUNDS` |

Added in Rust: `encrypt_blocks` / `decrypt_blocks` process any number of 32-byte blocks
independently (ECB), four blocks per pass of the bitsliced S-box. `nc_wgcm` and `nc_accordion`
use them for their counter modes.

## Constant time

Like the C code, the implementation is table-free: SubBytes is computed bitsliced (one word per
bit plane; here 128 byte lanes in a `u128`, in C 32 lanes in a `uint32_t`), with the GF(2^8)
inversion as x^254 (13 bitsliced multiplications) and the affine map; MixColumns uses a
branch-free `xtime`. There are no lookup tables and no branches or memory indices that depend
on the key or the data. Secret temporaries are wiped with `nc_common::ct`.

The Rust port has NOT been checked with Valgrind or dudect.

## Tests (`cargo test --release -p nc_rijndael256`): all pass

- the published vector (Gladman's Rijndael set, Bouncy Castle `RijndaelTest` #21);
- `../../tests/kat/rijndael256/ecb_vk.txt` (256 vectors), `ecb_vt.txt` (256), `ecb_tbl.txt` (64),
  encryption and decryption: 576 of 576;
- the 1000-fold iterated encryption chain of the C test and the way back;
- 200 random round trips, multi-block ECB against the single-block function, rejection of every
  key length other than 32.

## Not ported / differences

Nothing is missing. The generic Rijndael core of the C code also runs AES (Nb = 4) for
`nc_accordion`; the Rust accordion uses the bitsliced AES of `nc_common` instead, so this crate
implements Nb = 8, Nk = 8 only.

## Block-length errors (audit 2026-12)
`encrypt_blocks` / `decrypt_blocks` panic if the length is not a multiple of 32 bytes (a
programming error in the caller). `try_encrypt_blocks` / `try_decrypt_blocks` return
`NcError::InvalidLength` instead and are the ones to use when the length comes from outside the
program.
