# fiat-crypto field arithmetic for Curve25519: licence files

`nc_ed25519` uses the fiat-crypto field arithmetic modulo 2^255 - 19 that `nc_x25519` vendors.
There is **one** copy of the two source files, in `../../x25519/fiat/`
(`curve25519_64.c`, `curve25519_32.c`; source, commit and SHA-256 values are recorded in
`../../x25519/fiat/README.md`); `../nc_ed25519.c` includes one of them, as `nc_x25519.c` does.
All their functions are `static`, so each library gets its own private copy of the functions
it uses and no symbol is exported.

Because `libnc_ed25519` therefore contains that third-party code, its licence, notice and
authors files are repeated here (byte-identical copies of the files in `../../x25519/fiat/`),
so that an installation or a source package of `nc_ed25519` alone carries them:

| File | SHA-256 |
|---|---|
| `LICENSE-MIT` | `0034712d5e97a4f5b900a160a5c19d582b740d8e0638b4e44fd07e7b492dcd13` |
| `LICENSE-APACHE` | `9eacbcb81be660840c714a560a9d65ba07913db98dd4baf969f78dd499fdd60f` |
| `LICENSE-BSD-1` | `0c1240e29b4a2c528bcc3ccc38a98b1dba5e3e6b465da910208935f082e2ced6` |
| `COPYRIGHT` | `6c935d087a2992d0f092665400a2fa99c98db58d96fbe29368f8f48182bed9aa` |
| `AUTHORS` | `ad74c036a6afaedc418fed65f171c877c2f74a4c70938a03930aa11c98a20508` |

Licence: "MIT OR Apache-2.0 OR BSD-1-Clause", at the user's option (`COPYRIGHT`). libnewciphers
uses the code under the MIT licence (`LICENSE-MIT`). Copyright: the fiat-crypto authors
(`AUTHORS`). Source: https://github.com/mit-plv/fiat-crypto, commit
`88d4884b1206953d47654a6d91b0fab7849a4866`.

Used from the generated files by `nc_ed25519.c`: `fiat_25519_carry_mul`,
`fiat_25519_carry_square`, `fiat_25519_carry`, `fiat_25519_add`, `fiat_25519_sub`,
`fiat_25519_opp`, `fiat_25519_selectznz`, `fiat_25519_from_bytes`, `fiat_25519_to_bytes`.
