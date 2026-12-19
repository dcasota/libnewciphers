# fiat-crypto field arithmetic for P-256, P-384, P-521 (third-party code, unchanged)

Source: https://github.com/mit-plv/fiat-crypto, commit
`88d4884b1206953d47654a6d91b0fab7849a4866` (2026-12-18), directory `fiat-c/src/`.
Fetched 2026-12-19 from `raw.githubusercontent.com` at that commit. The files are byte-identical
copies; do not edit them (regenerate or re-fetch instead).

Licence (checked in the repository at that commit, file `COPYRIGHT`): "MIT OR Apache-2.0 OR
BSD-1-Clause", at the user's option. libnewciphers uses the code under the MIT licence
(`LICENSE-MIT`). Copyright: the fiat-crypto authors (`AUTHORS`). The three licence files are also
copied to `../` (`src/ecdh/LICENSE-*`).

| File | Upstream path | SHA-256 |
|---|---|---|
| `p256_64.c` | `fiat-c/src/p256_64.c` | `68cc5c4fa08de660a869a412618a30848f11d18051245013fe53fa4e313ec701` |
| `p256_32.c` | `fiat-c/src/p256_32.c` | `e0cb5e365fb1f0ed1d8c1f0c741565313c65d1dcee5baf06658ec30960e781b9` |
| `p384_64.c` | `fiat-c/src/p384_64.c` | `d3cf74220c7b4c2e33e8e225ac91abcf54616140379b3f528ae5f380c4aa5698` |
| `p384_32.c` | `fiat-c/src/p384_32.c` | `fdf06dfc9854b6b688df4c4818ddc08c38a5a6ec9220eba7ec654ae78663ce41` |
| `p521_64.c` | `fiat-c/src/p521_64.c` | `2b74f90e8bb8c476d696898731c097a83d4fdb4c61303122f86e426cad4faf5d` |
| `p521_32.c` | `fiat-c/src/p521_32.c` | `97db5bdb776b56545ff58f7c5bf97437983de0b66011ca32bfa2a8854579e800` |
| `LICENSE-MIT` | `LICENSE-MIT` | `0034712d5e97a4f5b900a160a5c19d582b740d8e0638b4e44fd07e7b492dcd13` |
| `LICENSE-APACHE` | `LICENSE-APACHE` | `9eacbcb81be660840c714a560a9d65ba07913db98dd4baf969f78dd499fdd60f` |
| `LICENSE-BSD-1` | `LICENSE-BSD-1` | `0c1240e29b4a2c528bcc3ccc38a98b1dba5e3e6b465da910208935f082e2ced6` |
| `COPYRIGHT` | `COPYRIGHT` | `6c935d087a2992d0f092665400a2fa99c98db58d96fbe29368f8f48182bed9aa` |
| `AUTHORS` | `AUTHORS` | `ad74c036a6afaedc418fed65f171c877c2f74a4c70938a03930aa11c98a20508` |

The `.c` files are not compiled on their own: `../nc_ecdh_p256.c`, `../nc_ecdh_p384.c` and
`../nc_ecdh_p521.c` each include one of theirs (`_64` where the compiler has `unsigned __int128`,
`_32` otherwise or with `NC_ECDH_FORCE_32`). All functions are `static` (generated with
`--static --inline --use-value-barrier`), so the files export no symbol and nothing has to be
renamed.

- `p256_*`, `p384_*`: word-by-word Montgomery arithmetic. Used: `mul`, `square`, `add`, `sub`,
  `to_montgomery`, `from_montgomery`, `to_bytes`, `from_bytes`, `set_one`. Contract (file header):
  inputs and outputs are `< p` in the unique saturated representation.
- `p521_*`: unsaturated Solinas arithmetic (9 limbs of 58/57 bits, or 19 limbs of 28/27 bits).
  Used: `carry_mul`, `carry_square`, `carry`, `add`, `sub`, `to_bytes`, `from_bytes`. Contract:
  "tight" and "loose" limb bounds; libnewciphers carries after every addition and subtraction, so
  every value it stores is tight.

With `-Wsign-conversion` (part of `-Wconversion`) the generated code gives one to three warnings
per file (in `addcarryx`, `subborrowx`, `cmovznz`); they are left as they are because the files
are kept unchanged.
