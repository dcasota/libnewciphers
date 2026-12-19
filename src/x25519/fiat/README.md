# fiat-crypto field arithmetic for Curve25519 (third-party code, unchanged)

Source: https://github.com/mit-plv/fiat-crypto, commit
`88d4884b1206953d47654a6d91b0fab7849a4866` (2026-12-18), directory `fiat-c/src/`.
Fetched 2026-12-19 from `raw.githubusercontent.com` at that commit. The files are byte-identical
copies; do not edit them (regenerate or re-fetch instead).

Licence: "MIT OR Apache-2.0 OR BSD-1-Clause", at the user's option (`COPYRIGHT`). libnewciphers
uses the code under the MIT licence (`LICENSE-MIT`). Copyright: the fiat-crypto authors
(`AUTHORS`).

| File | Upstream path | SHA-256 |
|---|---|---|
| `curve25519_64.c` | `fiat-c/src/curve25519_64.c` | `645233c37707ba0580338aa84d8380357078a2c9bb2db80f0c5ff4e979650e3e` |
| `curve25519_32.c` | `fiat-c/src/curve25519_32.c` | `403a8a4431fc85adc030ee0105b694360621cd20de2ae003accafbce661bade1` |
| `LICENSE-MIT` | `LICENSE-MIT` | `0034712d5e97a4f5b900a160a5c19d582b740d8e0638b4e44fd07e7b492dcd13` |
| `LICENSE-APACHE` | `LICENSE-APACHE` | `9eacbcb81be660840c714a560a9d65ba07913db98dd4baf969f78dd499fdd60f` |
| `LICENSE-BSD-1` | `LICENSE-BSD-1` | `0c1240e29b4a2c528bcc3ccc38a98b1dba5e3e6b465da910208935f082e2ced6` |
| `COPYRIGHT` | `COPYRIGHT` | `6c935d087a2992d0f092665400a2fa99c98db58d96fbe29368f8f48182bed9aa` |
| `AUTHORS` | `AUTHORS` | `ad74c036a6afaedc418fed65f171c877c2f74a4c70938a03930aa11c98a20508` |

The two `.c` files are not compiled on their own: `../nc_x25519.c` includes one of them. All
their functions are `static` (generated with `--static --inline --use-value-barrier`), so they
export no symbol. Used from them: `fiat_25519_carry_mul`, `fiat_25519_carry_square`,
`fiat_25519_carry_scmul_121666`, `fiat_25519_add`, `fiat_25519_sub`, `fiat_25519_from_bytes`,
`fiat_25519_to_bytes`. With `-Wsign-conversion` the generated code gives three warnings per file
(in `addcarryx`, `subborrowx`, `cmovznz`, none of which libnewciphers calls); they are left as
they are because the files are kept unchanged.
