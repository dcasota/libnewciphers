# nc_hybrid: hybrid (post-quantum / traditional) key establishment

Own code of libnewciphers (MIT, root `LICENSE`), built from `nc_mlkem`, `nc_x25519`, `nc_ecdh` and
`nc_hash`. Public header: `include/nc_hybrid.h`. One source file: `nc_hybrid.c`.

| Construction | Specification followed | Status |
|---|---|---|
| X-Wing | draft-connolly-cfrg-xwing-kem-**11** (23 September 2026), IRTF CFRG, Informational | **PROVISIONAL**: an Internet-Draft, not an RFC. Construction, label, sizes and code points may change before publication. |
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | **RFC 10024** (August 2026, Standards Track), "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3" | Published RFC. It is the former draft-ietf-tls-ecdhe-mlkem (last revision -05, May 2026); the datatracker lists the draft as "RFC Published". Share layouts, sizes, validation rules and code points of -05 and of the RFC are the same. |

Texts fetched on 2026-12-19:
`https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt`,
`https://www.rfc-editor.org/rfc/rfc10024.txt`,
`https://www.ietf.org/archive/id/draft-ietf-tls-ecdhe-mlkem-05.txt`.

## Two different things

**X-Wing is a KEM.** Its 32-byte output is a key: it comes out of a hash (SHA3-256) that binds
both component secrets, the X25519 ciphertext and the X25519 public key. Use it wherever a KEM
is needed (HPKE, key wrapping, a protocol of your own).

**The three TLS groups are key-agreement building blocks for a TLS 1.3 stack, not general
KEMs.** RFC 10024 defines no combiner: the "shared secret" is the plain concatenation of the
ECDH secret and the ML-KEM secret (64 or 80 bytes).

> The concatenated secret must ONLY be fed into the TLS 1.3 key schedule (as the (EC)DHE input
> of HKDF-Extract) or into another KDF. NEVER use it, or a part of it, as a key. The ECDH half is
> not uniformly distributed, nothing in it binds the key shares, and RFC 10024 Sec. 6 says that
> its security analysis "relies crucially on the TLS 1.3 message transcript, and one cannot
> assume a similar hybridization is secure in other protocols".
> For general use, X-Wing or HPKE is the right tool.

## API

Every construction has the library's KEM shape; all functions return 0 on success.

```
keypair(pk, sk)                    keypair_derand(pk, sk, coins)
encaps(ct, ss, pk)                 encaps_derand(ct, ss, pk, coins)
decaps(ss, ct, sk)
```

| | `nc_hybrid_xwing_*` | `nc_hybrid_x25519mlkem768_*` | `nc_hybrid_secp256r1mlkem768_*` | `nc_hybrid_secp384r1mlkem1024_*` |
|---|---|---|---|---|
| pk | encapsulation key, 1216 | client key share, 1216 | client key share, 1249 | client key share, 1665 |
| sk | decapsulation key (seed), 32 | client private state, 2432 | 2432 | 3216 |
| ct | ciphertext, 1120 | server key share, 1120 | 1153 | 1665 |
| ss | shared secret (a key), 32 | concatenated secret (KDF input only), 64 | 64 | 80 |
| keypair coins | 32 | 96 | 96 | 112 |
| encaps coins | 64 | 64 | 64 | 80 |
| code point | HPKE KEM 0x647a and TLS group 0x647a, both only *requested* by the draft | TLS group 0x11EC (4588) | 0x11EB (4587) | 0x11ED (4589) |

For the TLS groups `keypair` is the client's key generation, `encaps` the server's step (client
share in, server share and secret out), `decaps` the client's step. Also:
`nc_hybrid_xwing_derive_keypair(pk, sk, ikm, ikmlen)`, the HPKE `DeriveKeyPair` of the draft
(Sec. 5.6): `sk = SHAKE256(ikm, 32 bytes)`. `ikm` must have at least 32 bytes, the length of
the private key; a shorter one is `NC_HYBRID_ERR_FAIL` (Rust `NcError::InvalidLength`, Python
`NcError`). This minimum is a hardening of this library beyond
draft-connolly-cfrg-xwing-kem-11, which states no length for `ikm`: an empty or short `ikm`
would give a key pair that anyone can compute. The draft has no test vector for
`DeriveKeyPair`.

Return values: `NC_HYBRID_ERR_FAIL` (-1: NULL argument, invalid private key / state / coins),
`NC_HYBRID_ERR_PEER` (-2: the peer's value was rejected; in TLS an `illegal_parameter` alert),
`NC_HYBRID_ERR_RNG` (-3). On every failure all output buffers are zero: there is no partial
output. Buffers have fixed lengths; the caller checks the length of a received key share or
ciphertext (RFC 10024 Sec. 4.2 requires that check). Output buffers must not overlap inputs,
except that `sk` may be `seed` in `nc_hybrid_xwing_keypair_derand`.

## X-Wing, as implemented (draft -11)

```
expandDecapsulationKey(sk):  expanded = SHAKE256(sk, 96 bytes)
                             (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])
                             sk_X = expanded[64:96];  pk_X = X25519(sk_X, 9)
encapsulation key            pk_M (1184) || pk_X (32)
decapsulation key            the 32-byte seed sk
ciphertext                   ct_M (1088) || ct_X (32)
shared secret                SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel),
                             XWingLabel = 5c 2e 2f 2f 5e 5c  ("\./" "/^\"), 134 bytes: one block
EncapsulateDerand(pk, eseed) m = eseed[0:32] for ML-KEM, ek_X = eseed[32:64] for X25519
```

- **X25519 without the all-zero check** (`nc_x25519_shared_secret_raw`). The draft computes
  `ss_X = X25519(ek_X, pk_X)` and hashes it; it defines no rejection, and its `Decapsulate` has
  no failure case. A low-order `pk_X` or `ct_X` therefore gives `ss_X = 0` and still a valid
  (ML-KEM-protected) shared secret. Tested with all seven low-order encodings.
- **ML-KEM encapsulation-key check** of FIPS 203 Sec. 7.2 (required by the draft, Sec. 4): done
  first; failure gives `NC_HYBRID_ERR_PEER` before any randomness is drawn.
- The decapsulation-key check of FIPS 203 Sec. 7.3 (not required by the draft) runs inside
  `nc_mlkem_768_decaps` and always passes, because `sk_M` was just derived.
- `Encapsulate(pk)` is implemented as `EncapsulateDerand(pk, random(64))`, as the draft allows:
  one draw of 64 bytes. `GenerateKeyPair` draws 32 bytes once.
- The expanded key is **not cached**: every `decaps` runs SHAKE256, ML-KEM key generation and one
  extra X25519 base multiplication (Sec. 5.5.1 allows a cache; this library keeps the 32-byte key
  as the only form, which also avoids an exportable expanded key that the draft forbids to
  transmit).

Not implemented: the X.509 / PKCS#8 encodings of Sec. 5.8 and the ASN.1 module (see `nc_keys`),
HPKE itself (see `nc_hpke`), a cached / expanded decapsulation key.

## The TLS groups, as implemented (RFC 10024)

| Group | client share | server share | shared secret |
|---|---|---|---|
| X25519MLKEM768 | ML-KEM-768 ek (1184) \|\| X25519 (32) | ML-KEM ct (1088) \|\| X25519 (32) | ML-KEM (32) \|\| X25519 (32) |
| SecP256r1MLKEM768 | P-256 point (65) \|\| ML-KEM-768 ek (1184) | P-256 point (65) \|\| ML-KEM ct (1088) | ECDH x (32) \|\| ML-KEM (32) |
| SecP384r1MLKEM1024 | P-384 point (97) \|\| ML-KEM-1024 ek (1568) | P-384 point (97) \|\| ML-KEM ct (1568) | ECDH x (48) \|\| ML-KEM (32) |

The order differs: X25519MLKEM768 has the ML-KEM part first ("for historical reasons", RFC
10024 Sec. 4.1), the SecP groups have the ECDHE part first. Points are uncompressed
(`0x04 || X || Y`); the ECDH secret is the x-coordinate.

Validation (RFC 10024 Sec. 4.2 and 4.3), each failure returning `NC_HYBRID_ERR_PEER`:

| Rule of the RFC | Where |
|---|---|
| server: FIPS 203 Sec. 7.2 check of the client's encapsulation key | `encaps`, first step (`nc_mlkem_*_check_pk`) |
| both: ECDHE processing "including all validity checks" (RFC 9846 Sec. 4.3.8.2; in RFC 8446 this is Sec. 4.2.8.2) | `encaps` and `decaps`: `nc_ecdh_*_validate_public` (uncompressed form, coordinates in range, on the curve) before any secret is used |
| both: all-zero check of the X25519 result (Sec. 7.4.2 of RFC 9846 and of RFC 8446) | `encaps` and `decaps`: `nc_x25519_shared_secret`, the variant that rejects |
| client: ciphertext length matches the group | the caller (fixed-length buffers); Rust and Python check the length themselves |
| "If ML-KEM decapsulation fails for any other reason ... internal_error" | `decaps` returns `NC_HYBRID_ERR_FAIL` if the private state fails the FIPS 203 Sec. 7.3 check |

A modified ML-KEM ciphertext is not an error: ML-KEM rejects implicitly, the client simply
derives another secret and the TLS handshake fails at Finished.

Formats that belong to this library, not to the RFC:

- **Client private state** (`sk`), same component order as the shares: `dk (2400) || X25519 key
  (32)`; `P-256 scalar (32) || dk (2400)`; `P-384 scalar (48) || dk (3168)`. Ephemeral: one
  `decaps`, then `nc_memzero`.
- **Coins**: `keypair_derand`: ML-KEM `d || z` (64) then the ECDH private key; `encaps_derand`:
  ML-KEM `m` (32) then the ECDH ephemeral private key. For the SecP groups the ECDH private key
  must be a scalar in [1, n-1] (`NC_HYBRID_ERR_FAIL` otherwise). The randomised functions draw
  the ML-KEM coins first, then call the ECDH key generation (`nc_x25519_keypair`: 32 bytes;
  `nc_ecdh_*_keypair`: rejection sampling, the private key is the drawn candidate plus one).

Not implemented: a P-521 group or X448MLKEM1024 (RFC 10024 defines neither), the obsolete
Kyber draft groups, the TLS key schedule and handshake (a TLS stack's job), key-share reuse
detection.

## Relation to NIST SP 800-227 and SP 800-56C Rev. 2

Read for this: NIST SP 800-227 (September 2025), Sec. 4.2, 4.3 and 4.6 (4.6.1 "Constructing a
Composite KEM", 4.6.2 "Approved Key Combiners", 4.6.3 "Security Considerations for Composite
Schemes"), and SP 800-56C Rev. 2 (August 2020), Sec. 2 and 4. **No conformance to either
document is claimed**, and libnewciphers is not a validated cryptographic module. What the texts
say, and how the constructions here relate to it:

- SP 800-227 Sec. 4.6.2 approves key combiners of the form `K = KDM((S1, ..., St), OtherInput)`
  with a key-derivation method of SP 800-56C, "if at least one shared secret ... is generated
  from the key-establishment methods in SP 800-56A or SP 800-56B or an approved KEM". SP 800-56C
  Rev. 2 Sec. 2 itself only allows the "hybrid" shared secret `Z' = Z || T`, with the approved
  secret `Z` **first**.
- **TLS groups.** The library only concatenates; the combiner is TLS 1.3's HKDF, outside this
  library. RFC 10024 Sec. 5 ("Regulatory Context", informal) states that the order was chosen
  for this: ML-KEM first in X25519MLKEM768 (the ML-KEM secret is the approved one; X25519 is not
  a method of SP 800-56A), ECDH first in SecP256r1MLKEM768 and SecP384r1MLKEM1024 (P-256 / P-384
  ECDH is an SP 800-56A method). In NIST's terms these are the candidates for an *approved*
  combination, when an approved KDF processes the result and the approved component runs in a
  validated module. SP 800-227 Sec. 4.6.2 adds: "Any protocol using multi-algorithm KEMs with a
  concatenation key combiner should ensure that the final shared secret key from the key
  combiner is passed through a KDF before use" - the rule in the box above.
  Note also Sec. 4.6.3: a combiner over the two secrets alone, `KDF(K1, K2)`, "does not preserve
  IND-CCA security" in general; TLS 1.3 gets its binding from the handshake transcript, which is
  why these groups must not be reused as a stand-alone KEM.
- **X-Wing** is an IETF/CFRG construction **outside** the approved set as far as the fetched
  texts show. SP 800-227 names it once, as an example of a hybrid PQ/T KEM (Sec. 4.6), without
  approving it. Compared with the texts: (1) the combiner `SHA3-256(ss_M || ss_X || ct_X || pk_X
  || label)` has the shape of the example combiner (15) / KeyCombine^CCA of Sec. 4.6.3
  (`H(K1, K2, c1, c2, ek1, ek2, domain_sep)` with a SHA-3 function), but it leaves out the
  ML-KEM ciphertext and encapsulation key - the draft argues from the properties of ML-KEM's
  Fujisaki-Okamoto transform (Sec. 6) - and it is not literally the one-step KDF of SP 800-56C,
  which is `H(counter || Z || FixedInfo)` with a 32-bit counter; (2) X25519 is not an SP 800-56A
  method, ML-KEM-768 is the approved component; (3) the ML-KEM seeds `d` and `z` come out of
  SHAKE256 applied to the 32-byte key instead of directly out of a random bit generator as FIPS
  203 Sec. 3.3 describes. Whether a validation would accept any of this is not something this
  library can state.
- SP 800-227 Sec. 4.2 asks that ephemeral key pairs be used for one key establishment and
  destroyed, and that shared secrets be destroyed when no longer needed: the caller's duty
  (`nc_memzero`); this library wipes its own intermediates.

## Constant time and wiping

Secret: private keys, the X-Wing seed and everything expanded from it, the coins of the
derandomised functions, RNG output, both component secrets, the concatenation buffer of the
X-Wing combiner, the combined secret. Public: encapsulation keys, key shares, ciphertexts and
every verdict about them; RNG failure; the verdict "private state / coins invalid".

- The checks of the peer's public values (ML-KEM encapsulation key, P-256 / P-384 point) come
  first and return early. They depend on public data only.
- After that both component operations always run, whatever the other returned. Their return
  codes are combined arithmetically; the outputs are ANDed with a mask (0xFF / 0x00, passed
  through an optimisation barrier) and the return value is computed from the same bits. There is
  no branch on a component result. The all-zero verdict of X25519 is a function of the peer's
  public value (a low-order point gives zero for every clamped scalar), but it is computed from
  the secret product, so it is handled without a branch; only the return value reveals it.
- No declassification (`NC_CT_DECLASSIFY`) in this file. The component libraries have their own
  (see their READMEs).
- All intermediates are wiped with `nc_memzero`: the SHAKE256 output, the expanded ML-KEM key
  and X25519 key of X-Wing, the two component secrets, the 134-byte combiner input, the ML-KEM
  coins and ECDH private keys of the TLS functions.
- The time of X-Wing `decaps` does not depend on whether the ciphertext is valid (ML-KEM implicit
  rejection, no X25519 check).

Verification status:

- `tests/ct/ct_check.c`, targets `hybrid_xwing`, `hybrid_x25519mlkem768`,
  `hybrid_secp256r1mlkem768`, `hybrid_secp384r1mlkem1024` (keypair, encaps, decaps valid /
  modified ML-KEM part / rejected ECDH part, derandomised functions with secret coins, rejected
  encapsulation key). Run on 2026-12-19 under Valgrind 3.20 on Linux x86-64 (WSL), library built
  with gcc 12.5 and with clang 22.1 (`-O2`, `NC_CT_TESTING`, normal mode): no finding in any of
  the four targets. That first run was a partial build (only nc_hybrid and its components, other
  schemes stubbed out at link time). `nc_hybrid` is in the link list of the root `CMakeLists.txt`
  now, and the four targets were run again in the complete `ct_check` program on 2026-12-19, with
  the same tools and compilers: 0 contexts each. Strict and audit modes were not run. Negative control: a copy of `nc_hybrid.c` whose exit path calls `nc_memzero` under `if (bad)` is reported by the same harness for `hybrid_x25519mlkem768` ("Conditional jump or move depends on uninitialised value(s)" in `hybrid_finish`), so the all-zero verdict of X25519 is tracked as secret there and the clean result is meaningful.
- `tests/ct/dudect.c`, targets `hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`,
  `hybrid_x25519mlkem768_decaps_valid`. A short run (1,000 measurements each, MinGW gcc 13.2, a
  loaded machine) showed max|t| < 3; that is a smoke test, not a measurement. Not measured:
  key generation, encapsulation, the SecP groups (their components have their own targets).
- Stack: all operations run on a 128 KB thread stack (test); the largest automatic buffers are
  the 2400-byte ML-KEM key and the 1216-byte encapsulation key in X-Wing `decaps`.

## Tests (`tests/test_hybrid.c`, 1820 checks)

- `tests/kat/hybrid/xwing_draft11.txt`: the three vectors of the draft's Appendix C, bit for
  bit (key generation, encapsulation, decapsulation).
- `tests/kat/hybrid/acvp_xwing_keygen.txt`: the 25 tests of the NIST ACVP set
  `X-WING-keyGen-1.0` (ACVP-Server commit `c719d09b`): `keypair_derand(seed)` gives `pk` and
  `sk`. The set `X-WING-encapDecap-1.0` of that commit is not used: its expected values
  contradict FIPS 203 and the draft because of a defect in the ACVP test generator
  (`tests/kat/hybrid/README.md` lists every case and the evidence).
- `tests/kat/hybrid/openssl_interop.txt`: RFC 10024 has no test vectors, and none were found in
  the working group's repository, in Project Wycheproof or in NIST ACVP. 36 samples created with OpenSSL
  3.5.8 and 3.5.9, all three groups, both directions (OpenSSL encapsulates to our key share;
  OpenSSL decapsulates our server share). This is the independent confirmation of the share
  layouts and of the order of the concatenated secret.
- Every construction rebuilt from the component functions with the same coins.
- Randomised against derandomised functions (number, size and order of the RNG draws).
- Tampering with each half of ciphertexts and key shares (implicit rejection gives a different
  secret; an invalid point, a low-order X25519 point in a TLS group or an invalid ML-KEM key
  gives `NC_HYBRID_ERR_PEER` and zeroed outputs; X-Wing accepts low-order points).
- Damaged private state, invalid scalars in coins, NULL arguments, RNG failure on every draw,
  no draw for a rejected peer value, small stack.

## Limits

- X-Wing is provisional (see the top). Do not store long-lived data under an X-Wing key
  without a plan for a changed final specification.
- One X-Wing / ML-KEM key pair may be used for many encapsulations; the TLS private state is for
  a single handshake.
- The derandomised functions are for tests and for callers with their own approved RBG: coins
  must be fresh, uniform and secret for every call.
- Authentication is not part of any of these constructions (none is an authenticated KEM).
