# Boundary rules

`scripts/misuse_cases.py` turns each valid baseline call of a recipe into the cases below. A
case carries its expectation and the reason for it: `reject` and `accept` only where a sentence
of the tree (header, README) or one of the general rules here says so, `any` otherwise. An
`any` case is not judged; it is only compared across C, Rust and Python.

Every case runs in each language that can express it. A language that cannot (Rust and Python
have no NULL pointer, a Rust `&[u8; 32]` has no other length) answers `na:<reason>` and is left
out of the comparison of that case.

## Lengths

| Rule | Input | Expectation |
|---|---|---|
| `exact-1`, `exact+1` | a fixed-length input (key, encapsulation, seed, digest) one byte short or long | reject (the stated length) |
| `min-1`, `min` | one byte below the stated minimum, and the minimum itself | reject; accept (compared only for an authenticated input: another length is another message) |
| `max`, `max+1` | the stated maximum and one byte more, up to 1 MiB (a larger maximum is listed in the notes, not probed) | accept (or compared only, as above); reject |
| `size-max`, `size-max+1` | a `size_t` length the caller chooses (export length) at and above the stated maximum | accept; reject |
| `longer` | one byte appended to an input without a stated limit | any |

An empty baseline value means "absent in this call" (no PSK in the Base mode); its limits are
not probed there.

## NULL and empty

| Rule | Input | Expectation |
|---|---|---|
| `empty` | a zero-length input (Rust and Python: `b""`) | reject if a minimum or exact length is stated or the input is a secret (rule c); else any |
| `null-empty` | `NULL, 0` (C) | as `empty` |
| `null-length` | `NULL` with the baseline length (C only) | reject |
| `null-struct` | a NULL structure pointer (context, suite) (C only) | reject, unless the recipe cites a "NULL is ignored" sentence (`NULL_OK`) |

**Rule (c), empty secret.** A secret input (private key, seed, PSK, ikm, encapsulation
randomness, as the module's header or README lists them; the recipe's `SECRET`) of length zero
must be refused even when no length is stated: a key derived from nothing is a known key. This
is what finds a missing minimum length in a tree that does not state one yet.

## Content

| Rule | Input | Expectation |
|---|---|---|
| `zero`, `ff` | a key or encapsulation of the right length, all 0x00 or all 0xFF | what the recipe's `content_expect` cites (point not on the curve, scalar out of range, coefficients out of range), else any |
| `flip-first`, `flip-last` | one bit of the first or last byte of an authenticated input (ciphertext, tag, signature, aad, info) | reject |
| `id` | an identifier outside the valid set: 0, -1, the largest valid + 1, the smallest - 1, the type's maximum | reject (a lookup function such as `kem_nsk` is compared only) |

**Validators.** A function whose only job is to check a value (`VALIDATORS`: deserialize a key,
`pk_from_sk`) defines what is valid. The same bytes in the same domain (the recipe's
`value_domain`, for example "public key of KEM 0x0020") refused by a validator and accepted by
another function of the same language are a `validation-inconsistent` finding: the other
function uses a key the library itself calls invalid.

## Aliasing

`alias`: the output buffer is the input buffer, where the header allows it (`ALIASES`; C only,
because the Rust and Python APIs return new buffers). The output must equal the output of the
baseline with separate buffers. A header that says "buffers must not overlap" gets no alias case.

## Reuse and state

Recipe sequences (`extra_cases`), for example: open the same ciphertext twice, open after a
failed open, seal on a receiver context, any call after `context_clear`, export from a cleared
context. Each cites the header sentence that fixes the expected verdict.

## Error paths

- **Verdicts.** A case is refused or accepted in each language; C, Rust and Python must agree
  (`verdict-differs`).
- **Error codes.** Where the module documents the same codes in all three (`ERROR_CODES =
  "exact"`: HPKE's `NC_HPKE_ERR_*`, `HpkeError::code()`, `HpkeError.code`), the codes must be
  equal (`error-code-differs`). Elsewhere only the verdict is compared.
- An exception that is not the library's own (`err:py-TypeError`, a Rust panic) is a refusal
  for the verdict and is reported: it is not the documented way to fail.

## Zeroisation on error (C)

Every C output buffer is filled with 0xA5 and followed by 64 guard bytes before the call.
After the call:

| State | Meaning | Finding |
|---|---|---|
| `overflow` | a guard byte changed, or the returned length exceeds the buffer | `out-of-bounds-write` (vulnerability) |
| `dirty` | the call failed and left a partial result | `output-not-cleared` |
| `untouched` | the call failed and did not touch the buffer | `output-not-cleared` only if the module states that every output is zeroed on failure (`ZERO_ON_ERROR`) |
| `zero` | the call failed and zeroed the output | none |

An output whose length the library computes from the input that is NULL with a non-zero length
is not expected to be wiped: that length is the caller's error and can exceed the buffer
(`sized` in the case). Rust and Python return owned buffers; on error there is no output.

## What a finding is not

A finding says that a language's behaviour contradicts a cited sentence, a rule above, or
another language. It does not say which side is wrong: the cited sentence can be the stale part.
Behaviour the tree states on purpose is listed apart when the recipe names it (`DOCUMENTED`,
with the sentence), and is reported again as a finding in a tree where the sentence is missing.
