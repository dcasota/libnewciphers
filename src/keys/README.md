# nc_keys: key encodings (encoding layer)

Standard serialisation of the library's public and private keys, so that keys can be stored and
exchanged with other software. Written for libnewciphers (MIT licence of the library); no
third-party code. Public header: `include/nc_keys.h`.

This is the foundation of `nc_keys`. Envelope encryption, the library's own wrapped-key format
and the key hierarchy are built on it and are described in part 2 of this file.

## What is implemented

| Part | Standard |
|---|---|
| DER reader / writer for SEQUENCE, INTEGER, OCTET STRING, BIT STRING, OBJECT IDENTIFIER, NULL and context tags | ITU-T X.690 (DER subset) |
| SubjectPublicKeyInfo | RFC 5280, section 4.1 |
| PKCS#8 PrivateKeyInfo / OneAsymmetricKey (v1 and v2) | RFC 5958 |
| PEM, labels `PUBLIC KEY` and `PRIVATE KEY` | RFC 7468 |
| ML-KEM-512/768/1024 identifiers and key formats | RFC 9935 (March 2026) |
| ML-DSA-44/65/87 identifiers and key formats | RFC 9881 |
| SLH-DSA (all 12 parameter sets) identifiers and key formats | RFC 9909 |
| X25519 identifier and key formats | RFC 8410 |
| algorithm identifier `nc_keys_alg` with name, OID, key lengths | library-specific |
| raw container for keys without a standard encoding | library-specific, **not a standard** |

All object identifiers and structures were taken from the RFC texts (fetched from
rfc-editor.org) and are checked against the example keys of those RFCs and against keys written
by OpenSSL 3.5.

### Object identifiers

| Algorithm | OID | Source |
|---|---|---|
| ML-KEM-512 / 768 / 1024 | 2.16.840.1.101.3.4.4.1 / .2 / .3 | RFC 9935 section 3 |
| ML-DSA-44 / 65 / 87 | 2.16.840.1.101.3.4.3.17 / .18 / .19 | RFC 9881 section 2 |
| SLH-DSA-SHA2-128s, -128f, -192s, -192f, -256s, -256f | 2.16.840.1.101.3.4.3.20 ... .25 | RFC 9909 section 3 |
| SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f | 2.16.840.1.101.3.4.3.26 ... .31 | RFC 9909 section 3 |
| X25519 | 1.3.101.110 | RFC 8410 section 3 |

For all of them the AlgorithmIdentifier parameters MUST be absent; the encoder writes none and
the decoder rejects any (also NULL).

### What has no standard encoding

HQC and the round-3 signature candidates (FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH,
SQIsign) have **no** IETF object identifier and no standard key format. This library does not
invent any: `nc_keys_spki_*` and `nc_keys_pkcs8_*` return `NC_KEYS_ERR_UNSUPPORTED` for them.
The symmetric schemes (Ascon, Rijndael-256, wGCM, Accordion) have no entry at all: this layer
is about asymmetric keys.

For keys without a standard there is only the **raw container** `nc_keys_raw_encode` /
`nc_keys_raw_decode`:

    "NCRK" | version 0x01 | type (0x01 public, 0x02 private) | nc_keys_alg (2 octets, big endian)
           | key length (4 octets, big endian) | key

with the PEM labels `NEWCIPHERS RAW PUBLIC KEY` and `NEWCIPHERS RAW PRIVATE KEY`. It is a
labelled byte string and nothing more: no other software reads it, it is not encrypted and not
authenticated. It works for every algorithm of the table.

## Private-key formats, exactly

`OneAsymmetricKey ::= SEQUENCE { version, privateKeyAlgorithm, privateKey OCTET STRING,
attributes [0] OPTIONAL, publicKey [1] OPTIONAL }`. The content of `privateKey` is:

- **ML-KEM and ML-DSA** (RFC 9935 section 6, RFC 9881 section 6): one DER element of

      CHOICE { seed [0] OCTET STRING (SIZE (64 | 32)),          -- tag 0x80 (IMPLICIT, primitive)
               expandedKey OCTET STRING (SIZE (sk)),            -- tag 0x04
               both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING } }   -- tag 0x30

  ML-KEM seed: 64 octets `d || z`; ML-DSA seed: 32 octets `xi`; expandedKey: the FIPS 203
  decapsulation key / FIPS 204 private key, i.e. the library's `..._SECRETKEYBYTES` format.
  The decoder selects the alternative by the tag, as the RFCs ask, never by length; the element
  must fill the OCTET STRING exactly and every length must be exact. The encoder writes the
  form the caller asks for (`NC_KEYS_FORM_SEED`, `_EXPANDED`, `_BOTH`); the RFCs recommend the
  seed form.
- **SLH-DSA** (RFC 9909 section 7): the 4n octets `SK.seed || SK.prf || PK.seed || PK.root`
  directly, no further wrapping.
- **X25519** (RFC 8410 section 7): `CurvePrivateKey ::= OCTET STRING`, i.e. a nested OCTET
  STRING with the 32 octets.
- **Ed25519 is not an algorithm of this library** (it has no classical signature scheme). A
  key with the identifier 1.3.101.112 of RFC 8410 is well-formed for the generic parsers
  (`nc_keys_spki_parse`, `nc_keys_pkcs8_parse`); the typed decoders `nc_keys_spki_decode` and
  `nc_keys_pkcs8_decode` refuse it with `NC_KEYS_ERR_UNSUPPORTED` (Rust:
  `NcError::Unsupported`, Python: `KeysError` with the code `"unsupported"`).

Version and public key: the encoder writes version 0 without `publicKey` and version 1 with it.
The decoder accepts version 0 or 1 and enforces "version 1 if and only if publicKey is present"
(RFC 5958 section 2; RFC 8410 appendix A). `attributes` are accepted, checked to be well-formed
DER and otherwise ignored (`has_attributes` is set); the encoder never writes attributes.

**Stricter than OpenSSL, on purpose.** A file with version 1 (v2) and no `publicKey` is refused
(`NC_KEYS_ERR_FORMAT`; Rust `NcError::InvalidInput`, Python `KeysError("format")`), in all three
languages. RFC 5958 section 2 says: "If publicKey is present, then version is set to v2 else
version is set to v1." OpenSSL 3.5 and later read such a file all the same, so a key written
that way by another tool loads in OpenSSL and not here. To convert it, let OpenSSL write it
again, which sets version 0: `openssl pkey -in key.pem -out key-v1.pem` (checked with OpenSSL
3.5.8; for ML-KEM and ML-DSA the result holds seed and expanded key, which this decoder
reads). The opposite case, version 0 with a `publicKey`, is refused here and by OpenSSL.

### What is checked, and where

The core decoder (`nc_keys_pkcs8_decode`, `nc_keys_spki_decode`) checks **encoding only**:
canonical DER, known OID, absent parameters, exact lengths, no unused bits. It does not look at
key octets and cannot tell whether seed, expanded key and public key belong together.

The checks that need the scheme are in three optional libraries, one per scheme:

| Function (library) | seed | both | expanded only | publicKey present |
|---|---|---|---|---|
| `nc_keys_mlkem_import` (`nc_keys_mlkem`) | ML-KEM.KeyGen_internal(d, z) | the same, and the result must equal `expandedKey` bytewise (RFC 9935 section 8), constant-time comparison | FIPS 203 section 7.3 hash check, then a pairwise consistency test (encapsulate to the embedded `ek`, decapsulate, compare) | must equal the derived / embedded `ek` |
| `nc_keys_mldsa_import` (`nc_keys_mldsa`) | ML-DSA.KeyGen_internal(xi) | the same, bytewise equal (RFC 9881 section 8.2) | `nc_mldsa_*_pk_from_sk`: ranges of s1/s2, t0 and tr recomputed | must equal the derived key |
| `nc_keys_slhdsa_import` (`nc_keys_slhdsa`) | - | - | PK.root recomputed from the seeds (a full key generation; slow for the "s" sets) | must equal `PK.seed || PK.root` |

Each returns the public key and the private key in the library's format, or
`NC_KEYS_ERR_MISMATCH` (outputs wiped). All inconsistent example keys of RFC 9935 appendix
C.4.1 (four) and RFC 9881 appendix C.4 (three) are rejected, including the ML-KEM key that only
a pairwise test can catch. The pairwise test draws 32 random bytes; an RNG failure is returned
as `NC_KEYS_ERR_RNG`.

Not checked anywhere: X25519 keys (this layer does no arithmetic; RFC 8410's clamping is done
by the X25519 function itself), and the FIPS 203 section 7.2 modulus check of an ML-KEM
*public* key from a SubjectPublicKeyInfo (call `nc_mlkem_*_check_pk`; encapsulation runs it
anyway).

## Build design: core and optional per-scheme libraries

The encoding layer treats a key as a byte string plus an algorithm identifier:

- `nc_keys` (always): `nc_keys_alg.c`, `nc_keys_der.c`, `nc_keys_pem.c`, `nc_keys_pkix.c`.
  Links `nc_common` only. It reads the scheme *headers* for compile-time size checks
  (`_Static_assert` of the table against `NC_<SCHEME>_<PS>_PUBLICKEYBYTES` etc.), but links no
  scheme: an application that only stores HQC keys, or only parses a public key, does not pull
  in ML-DSA.
- `nc_keys_mlkem`, `nc_keys_mldsa`, `nc_keys_slhdsa` (optional): one source file each
  (`nc_keys_check_<scheme>.c`), linking `nc_keys` and exactly that scheme. `CMakeLists.txt`
  creates each one only `if(TARGET nc_<scheme>)`, i.e. when that scheme is part of the build
  (`keys` is the last entry of `NC_SCHEMES`). `-DNC_ONLY=keys` builds the core alone;
  `-DNC_ONLY="mlkem;mldsa;slhdsa;keys"` builds everything of this directory.

The algorithm table (`nc_keys_alg_table.inc`, the enum in `nc_keys.h`, and the Rust and Python
tables) is generated from the scheme headers by `tools/gen_algs.py`. Identifiers are
`family * 0x100 + index` and must never change (later layers store them); the generator refuses
to run if an existing identifier would get another name. `0x05xx`-`0x0fxx` are reserved for
further standardised algorithms and for the hybrid KEMs.

### Extending (envelope encryption, key hierarchy)

New code goes into new source files of the core library `nc_keys` (add them to
`add_library(nc_keys ...)` and link the libraries they need, the way `src/wgcm/CMakeLists.txt`
pulls in `rijndael256`). What this layer offers for it: `nc_keys_alg` as the stored algorithm
identifier, the DER reader / writer (`nc_keys_der_*`, public), the PEM functions (any label that
satisfies the RFC 7468 grammar) and the raw container. Nothing here keeps state.

## Strictness of the DER reader

The reader parses untrusted input. It accepts DER only:

- single-octet tags only; definite lengths only (0x80 is rejected); the length must be in its
  shortest form; at most 4 length octets; every length is compared with the remaining input
  before use, with subtractions that cannot wrap;
- no data after the outer structure, no unknown fields inside;
- INTEGER minimal and non-negative; OID subidentifiers minimal and complete; BIT STRING with
  0..7 unused bits that are zero; NULL empty;
- no recursion: nested structures are walked with an explicit stack of
  `NC_KEYS_DER_MAX_DEPTH` = 16 levels; every loop consumes input.

BER is **not** accepted, although RFC 5958 asks acceptors of OneAsymmetricKey to take BER (the
BER example of RFC 8410 appendix A is a negative test here). The ordering rule for SET OF is
not checked (attributes are ignored anyway).

Property tested by the fuzzer: whatever the decoder accepts (without attributes) re-encodes to
exactly the input octets.

## PEM

Encoder: the strict form of RFC 7468 figure 3 (64-character lines, LF, no other white space).
Decoder: exactly one block with exactly the expected label; white space (SP, HT, CR, LF) before
the BEGIN line, after the END line and between base64 characters; any line length; CRLF, LF or
CR. Rejected: explanatory text or a second block, RFC 1421 headers, characters outside the
base64 alphabet (also the URL-safe one), missing, misplaced or excess padding, non-zero unused
bits in the last group, empty content. Use the output of the decoder (DER) with the typed
decoders; the two steps are separate because the caller owns and wipes the buffers.

## Constant time and secrets

Secret: the octets of seeds and private keys, and therefore the content octets of the DER
structure and the base64 characters that encode them. Public: algorithm, form, all lengths (they
are fixed by algorithm and form), every tag and length octet, the layout of the PEM text, and
whether an input is accepted.

- DER: `nc_keys_der_read` looks at tag and length octets only. Key octets are copied or pointed
  at, never compared, used as a branch condition or as an index.
- base64: characters are mapped by range comparisons with arithmetic and masks
  (`nc_keys_pem.c`); there is no table indexed by secret data. Control flow depends on the
  *class* of each character (alphabet / white space / `=` / `-` / other), which is computed
  without branches and then declassified.
- Consistency checks compare in constant time (`nc_keys_differ`); the verdict is public.
- Every function that writes private-key material wipes its output buffer on failure; local
  secrets are wiped with `nc_memzero`. The library never allocates. The caller owns the DER and
  PEM buffers of a private key and must wipe them: they are as secret as the key.

Declassifications (`NC_CT_DECLASSIFY`): the character class and the "unused bits are zero"
verdict in `nc_keys_pem.c`, and the verdict of the consistency comparison in
`nc_keys_check_util.h`.

Verification: target `keys` in `tests/ct/ct_check.c` (PKCS#8 encode / decode, PEM encode /
decode and raw container for ML-KEM and ML-DSA in all three forms, SLH-DSA and X25519,
with and without public key; key octets marked secret). During development the body of that target was
run under Valgrind memcheck in a stand-alone harness on Linux (WSL), gcc 12 and clang at -O2,
-O3 and -Os: no finding; with `NC_CT_STRICT` (declassifications ignored) the only findings are
at the two documented sites in `nc_keys_pem.c`. The complete `ct_check` program was run on
2026-12-19 (Valgrind 3.20, Linux, `-O2 -g`, normal mode): target `keys` shows 0 contexts with
GCC 12.5 and with clang 22.1. Strict and audit modes were not run on the complete program. The
import checks (`nc_keys_<scheme>_import`) have no target of
their own: their secret-dependent work is done by the scheme functions, which have their
targets. No dudect target (timing of a byte copy and of branch-free character mapping).

## Not implemented (possible later additions)

- X.509 certificates, certification requests, CRLs
- CMS (RFC 5652) and KEMRecipientInfo
- JOSE / COSE key formats (JWK, COSE_Key)
- encrypted PKCS#8: EncryptedPrivateKeyInfo with PBES2 and the label `ENCRYPTED PRIVATE KEY`
  (the key management layer of part 2 has the library's own wrapped-key format instead)
- BER input; legacy PEM with RFC 1421 headers; several blocks in one file
- X448, Ed25519, Ed448 (not algorithms of this library); HashML-DSA / HashSLH-DSA identifiers
  (signature algorithm identifiers, not needed for keys of the pure schemes)
- an import check for X25519 keys (public key recomputed from the private key)
- identifiers for the hybrid KEMs (X-Wing, X25519MLKEM768): identifier range reserved, no entry

## Tests and vectors

`tests/test_keys.c` (ctest `keys`), vectors in `tests/kat/keys/` (sources and the commands that
made them: `tests/kat/keys/README.md`):

- 41 files extracted from RFC 9935, RFC 9881, RFC 9909 and RFC 8410: seed / expanded / both
  private keys and public keys, the inconsistent keys of the appendices, the invalid encodings
  of RFC 8410 appendix A;
- 34 interoperability samples written by OpenSSL 3.5.8: accepted, and reproduced byte for byte
  (DER and PEM text);
- 97 self-made files: malformed DER and PEM that must be rejected with the stated error,
  unusual PEM layouts that must be accepted;
- unit tests (lengths at every boundary, the RFC 4648 base64 vectors, all 256 octet values as
  base64 character, nesting bound), round trips for every algorithm and form, wrong lengths,
  NULL arguments, small buffers and wiping on failure, RNG failure in the import check;
- a mutation fuzzer (every truncation, extensions, every structural octet with a set of values,
  random insertions / deletions / bit flips of DER and PEM text, random input): about 155 000
  inputs per run. Also run once under AddressSanitizer + UBSan (gcc, Linux) without finding.

With `-DNC_ONLY=keys` the scheme checks are not built and the test skips them; build with
`-DNC_ONLY="mlkem;mldsa;slhdsa;keys"` to run all 57 private keys through the import checks.

---

# Part 2 - key management layer: envelope encryption, key hierarchy, re-wrap

Library `nc_keys_envelope` (`nc_keys_envelope.c`, `nc_keys_hierarchy.c`), declared in the second
half of `include/nc_keys.h`. It links `nc_keys`, `nc_hpke`, `nc_aead`, `nc_kdf` and `nc_hash`;
the encoding core of part 1 does not depend on it. It is a library layer, not a key server:
it keeps no state, stores nothing, and enforces no policy.

**Read this first**

- The wrapped-key container is **a format of this library. No independent implementation reads
  it**, and its test vectors are self-generated (cross-language agreement, not outside proof).
- Public-key wrapping uses HPKE. **Every post-quantum or hybrid HPKE suite is PROVISIONAL**: ML-KEM
  and the hybrid KEMs inside HPKE are specified by Internet-Drafts (draft-ietf-hpke-pq-05 and the
  documents listed in `src/hpke/README.md`), not by an RFC. Code points and encodings may change;
  a container written today with such a suite may not be readable by a later version of this
  library. Only the DHKEM suites are final (RFC 9180), and those are not post-quantum.
  Symmetric wrapping with AES-256-KWP (NIST SP 800-38F, RFC 5649) is final.
- An HPKE Base-mode container proves nothing about who made it (anybody can wrap a key to a
  public key). Use the PSK mode, the KWP method, or sign the container if the origin matters.

## What is implemented

| Function | What it does |
|---|---|
| `nc_keys_wrap` | wrap a key under a 256-bit KEK (AES-256-KWP) or to a KEM public key (HPKE Base or PSK mode) into a container |
| `nc_keys_unwrap` | verify and unwrap a container |
| `nc_keys_rewrap`, `nc_keys_rewrap_bufsize` | move a wrapped key to a new KEK or recipient without handing the key to the caller |
| `nc_keys_wrapped_parse`, `nc_keys_wrapped_len` | strict parser of the container (no key needed), size of a container |
| `nc_keys_kwp_wrap`, `nc_keys_kwp_unwrap` | plain AES-256-KWP without container: the interoperable primitive |
| `nc_keys_derive`, `nc_keys_derive_info` | key hierarchy: purpose-bound subkeys from a master key with HKDF |

What can be wrapped (`key_form`): `NC_KEYS_KEYFORM_PKCS8` - a private key of any algorithm with
a standard encoding, as the OneAsymmetricKey DER of part 1; `NC_KEYS_KEYFORM_RAW` - a private
key of any algorithm of the table in the raw container of part 1 (the only form for HQC and the
round-3 candidates); `NC_KEYS_KEYFORM_OPAQUE` - any octets, i.e. a symmetric data key. Wrap and
unwrap check (on tags and lengths only) that the octets are what the header says.

## Which wrapping method: KWP first, then the HPKE suites

**For data that must stay secret for a long time, wrap with AES-256-KWP** (`NC_KEYS_WRAP_KWP`,
a 256-bit key-encryption key) wherever both sides can hold a shared key. It is the only
wrapping method here that is **both a final standard** (NIST SP 800-38F, RFC 5649) **and
quantum-safe** (a 256-bit symmetric key; no public-key assumption at all). Every public-key
choice below gives up one of the two: the post-quantum and hybrid suites follow
Internet-Drafts, and the suites that are final standards are not post-quantum.

Public-key wrapping (a recipient key pair instead of a shared KEK) uses HPKE. Any suite of
`nc_hpke` with a real AEAD is accepted and recorded in the container. Named choices, strongest
first:

| Constant | Suite | Status | Why |
|---|---|---|---|
| `NC_KEYS_SUITE_DEFAULT` | at present the same as `NC_KEYS_SUITE_MLKEM1024_P384` | **PROVISIONAL** | the strongest named suite, whatever that is in this revision of the library. "Default" may name another suite later: a stored configuration that must not move with it names its suite |
| `NC_KEYS_SUITE_MLKEM1024_P384` | MLKEM1024-P384 (0x0051) + HKDF-SHA384 (0x0002) + AES-256-GCM (0x0002) | **PROVISIONAL** | hybrid at the highest level offered: stays secure if either ML-KEM-1024 (FIPS 203, security category 5) or ECDH over P-384 holds; 256-bit AEAD and a 384-bit KDF so that the symmetric part is not the weakest link. Costs 1665 octets of `enc` per container and a 1665-octet public key |
| `NC_KEYS_SUITE_XWING` | MLKEM768-X25519 (X-Wing, 0x647a) + HKDF-SHA384 + AES-256-GCM | **PROVISIONAL** | hybrid of ML-KEM-768 (category 3) and X25519; smaller (1120 octets of `enc`, 1216-octet public key) and faster. The default of earlier revisions of this library |
| `NC_KEYS_SUITE_MLKEM1024` | ML-KEM-1024 (0x0042) + HKDF-SHA384 + AES-256-GCM | **PROVISIONAL** | highest security category of FIPS 203, pure post-quantum (relies on ML-KEM alone) |
| `NC_KEYS_SUITE_CLASSICAL_P384` | DHKEM(P-384, HKDF-SHA384) (0x0011) + HKDF-SHA384 + AES-256-GCM | RFC 9180, **not post-quantum** | final standards only |
| `NC_KEYS_SUITE_CLASSICAL_X25519` | DHKEM(X25519, HKDF-SHA256) (0x0020) + HKDF-SHA256 (0x0001) + AES-256-GCM | RFC 9180, **not post-quantum** | final standards only, the widely deployed KEM |

Among the public-key suites there is no choice that is both final and post-quantum: none
exists yet. A key that must stay secret against a future quantum computer and must also be
readable for decades should be wrapped symmetrically (KWP under a KEK that is itself
protected), or wrapped with the default suite by a system that can re-wrap (`nc_keys_rewrap`)
when the drafts are final. No claim about CNSA 2.0 or any other profile is made (see
`src/hpke/README.md`).

**What the default suite follows.** KEM 0x0051 is not in an RFC. It is the HPKE KEM
"MLKEM1024-P384" of draft-ietf-hpke-pq-05 (code point, `DeriveKeyPair`, use inside HPKE), built
with the hybrid framework of draft-irtf-cfrg-hybrid-kems-12 from the concrete instance of
draft-irtf-cfrg-concrete-hybrid-kems-04 (ML-KEM-1024 with P-384: group, RandomScalar, label,
sizes); `src/hpke/README.md` lists the documents and what each is used for. HKDF-SHA384 and
AES-256-GCM are RFC 9180 identifiers. **The container records the three suite identifiers but
not the draft revision** they were implemented from: if a later draft changes how 0x0051 is
computed without changing the code point, a container written by this revision carries no
mark that tells the two apart, and a later library would fail to unwrap it (with
`NC_KEYS_ERR_AUTH`, as for a wrong key) rather than read it wrongly. Keep the library revision
with data that must be read later, or re-wrap when the drafts are final. The same holds for
`NC_KEYS_SUITE_XWING` and `NC_KEYS_SUITE_MLKEM1024`.

**Compatibility: the default changed from X-Wing to MLKEM1024-P384.**

- Containers written with the former default still unwrap. The suite is read from the
  container header, where it is stored and authenticated; unwrapping never consults
  `NC_KEYS_SUITE_DEFAULT`. The three X-Wing containers of `tests/kat/keys/envelope/vectors.txt`
  are octet for octet the ones generated when X-Wing was the default.
- A caller that wraps with `NC_KEYS_SUITE_DEFAULT` to an **X-Wing recipient key** now gets an
  error, not a container: the public key (1216 octets) is not a public key of the default KEM
  (1665 octets). C: `NC_KEYS_ERR_ARG`, nothing written, length 0; Rust: `InvalidInput`;
  Python: `KeysError` with code `"arg"`. Such a caller names `NC_KEYS_SUITE_XWING`
  (`SUITE_XWING`; `--suite xwing` in the key tool), or creates a recipient key pair for the new
  default and moves existing containers to it with `nc_keys_rewrap`.
- Nothing is converted silently, and an X-Wing container cannot be relabelled as a container
  of the default suite: the header is authenticated.

HPKE key formats are those of `nc_hpke.h`: an ML-KEM private key is the 64-byte seed `d || z`
(exactly the seed of an RFC 9935 PKCS#8 key in seed form, `nc_keys_private.seed`), a hybrid KEM
private key is its 32-byte seed. The PSK of the PSK mode needs at least 32 octets of full
entropy (a password is not a PSK); its identifier `psk_id` is supplied by the caller on both
sides and is not stored in the container.

## The container (format version 1)

Integers big endian.

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | magic `"NCWK"` |
| 4 | 1 | format version = 1 |
| 5 | 1 | method: 1 = AES-256-KWP, 2 = HPKE Base, 3 = HPKE PSK |
| 6 | 2 | HPKE KEM id (0 for KWP) |
| 8 | 2 | HPKE KDF id (0 for KWP) |
| 10 | 2 | HPKE AEAD id (0 for KWP) |
| 12 | 2 | `nc_keys_alg` of the wrapped key (0 for an opaque key) |
| 14 | 1 | key form: 0 opaque, 1 PKCS#8, 2 raw container |
| 15 | 1 | reserved = 0 |
| 16 | 1 | length of `key_id` (0..255) |
| 17 | 1 | length of `kek_id` (0..255) |
| 18 | 2 | length of `enc` (Nenc of the KEM; 0 for KWP) |
| 20 | 4 | length of `ct` |
| 24 | | `key_id`, `kek_id`, `enc`, `ct` |

`key_id` names the wrapped key, `kek_id` the KEK or recipient key; both are chosen by the caller,
public, and optional. PEM armour: label `NEWCIPHERS WRAPPED KEY` (`NC_KEYS_PEM_WRAPPED`), with
the PEM functions of part 1; the label is not a standard one. A key of at most 2^24 octets fits.

`header` = octets 0 up to the end of `kek_id`. **Everything that is not secret is
authenticated**, in both methods:

- **HPKE**: `info = header` and `aad = header`. `info` enters the key schedule, so a container
  with any header field changed derives a different key and nonce; `aad` binds the header a
  second time in the AEAD. `enc` is bound by the KEM (it determines the shared secret). The
  HPKE mode (Base / PSK) is part of the key schedule itself, and is in the header as `method`.
- **AES-256-KWP**: KWP has no associated data. Three designs were considered:
  1. derive a per-container KEK with HKDF(KEK, header) and wrap with that - binds the header,
     but the KEK must then be usable for HKDF, which a KEK inside an HSM or KMS that offers
     only AES key wrap is not, and a wrong header is caught only by the 64-bit KWP check;
  2. AES-256-GCM with a random nonce and the header as AAD - a real AEAD, but no longer the
     key-wrap mechanism of SP 800-38F, with a 2^32-messages-per-KEK limit for random nonces and
     catastrophic failure on a repeated nonce, where KWP is deterministic and misuse-resistant;
  3. **chosen**: wrap `SHA-384(header) || key` with plain AES-256-KWP under the KEK itself, and
     after unwrapping compare the first 48 octets, in constant time, with the SHA-384 of the
     header that was received.

  Security argument for 3: (a) a changed header with an unchanged ciphertext is rejected with
  certainty, because accepting it would need a SHA-384 collision between two headers; (b) a
  changed ciphertext must pass the KWP integrity check (initial value, length field, padding:
  about 2^-61 for a random plaintext) and in addition reproduce a 384-bit value - KW/KWP is a
  wide-block construction in which every output octet depends on every input octet, so the
  redundancy adds to the authenticity ("encode-then-encipher"); (c) confidentiality is that of
  KWP; (d) the operation on the KEK is exactly `CKM_AES_KEY_WRAP_KWP` / RFC 5649, so the KEK
  can live in a device that offers nothing else (see "Storage back ends"). What it does not
  give: KWP is deterministic, so wrapping the same key with the same header under the same KEK
  twice gives the same container (equality of wrapped keys is visible). The security of KW /
  KWP rests on the analysis in SP 800-38F and the literature it cites, not on a reduction as
  tight as that of GCM; this library follows the standard here.
- A PKCS#8 or raw-container payload is checked after authentication against the authenticated
  `key_alg` / `key_form` (`NC_KEYS_ERR_FORMAT` if a wrapper put something else inside).

Unwrapping takes the method from the container but **the caller's keys decide what is
acceptable**: `nc_keys_unwrap_with` with a KEK accepts only KWP containers, with an HPKE private
key only HPKE Base containers, with a private key and a PSK only HPKE PSK containers; anything
else is `NC_KEYS_ERR_AUTH`. So a recipient that expects PSK-authenticated containers cannot be
handed a Base container that anybody could have made. The HPKE suite is taken from the
(authenticated) header; a recipient that wants to refuse a weaker suite compares
`nc_keys_wrapped_info.suite` with its policy - the library does not enforce one.

Tested downgrade and substitution attempts (all rejected): changed version, method, KEM, KDF,
AEAD, algorithm, key form, key id, KEK id; key id / KEK id boundary moved; `enc` or `ct`
modified; truncated and extended containers, also with a consistently reduced length field;
header of one container with the ciphertext of another under the same KEK or recipient; a
container of another recipient or KEK; PSK container relabelled Base and the reverse; a PKCS#8
payload relabelled as another algorithm; every single octet of a container modified.

Errors: `NC_KEYS_ERR_AUTH` (wrong key, modified container, or a method that does not fit the
keys supplied), `NC_KEYS_ERR_FORMAT` (malformed container), `NC_KEYS_ERR_UNSUPPORTED` (unknown
version, suite or algorithm), `NC_KEYS_ERR_BUFFER`, `NC_KEYS_ERR_LENGTH`, `NC_KEYS_ERR_ARG`,
`NC_KEYS_ERR_RNG`. Nothing is released before it is authenticated; every failure wipes the
output buffer.

## Plain AES-256-KWP

`nc_keys_kwp_wrap` / `nc_keys_kwp_unwrap` are NIST SP 800-38F KWP-AE / KWP-AD (RFC 5649) with a
256-bit KEK and nothing else: no header, no identifiers, no binding of what the key is. Use
them to exchange a wrapped key (for example a PKCS#8 DER) with software that speaks RFC 5649
(PKCS#11 `CKM_AES_KEY_WRAP_KWP`, OpenSSL `aes-256-wrap-pad`). Checked against the NIST CAVP
vectors (KWP_AE_256, KWP_AD_256). Not checked against another program in this work.

## Key hierarchy

`nc_keys_derive(hash, master, purpose, key_id, epoch, out, outlen)` is HKDF (RFC 5869, the
HMAC option of the two-step key derivation of NIST SP 800-56C Rev. 2) with no salt and

    info = len(label) (1) | "newciphers key hierarchy" | version 1 (1) | len(purpose) (2) | purpose
         | len(key_id) (2) | key_id | epoch (8) | outlen (4)                     (big endian)

Every variable field carries its length, so two different tuples (purpose, key_id, epoch,
outlen) never encode to the same `info` (`"ab"`,`"c"` and `"a"`,`"bc"` differ), and because the
output length is part of `info` a 16-byte subkey is not the prefix of the 32-byte one. Hash:
SHA-384 by default, SHA-256 or SHA-512 selectable. The output is wiped on error.

Intended use: one master key per trust domain; subkeys named by purpose ("aead-key", "kek",
"mac-key"), by identifier (tenant, device, file) and by epoch (rotation: raise the epoch,
re-wrap or re-encrypt, forget the old epoch). A derived KEK wraps data keys with `nc_keys_wrap`.

What it is not:

- **not a password hash**: the master key must have full entropy (32..1024 random octets; the
  output of a KEM, of an RNG, or of another `nc_keys_derive`). HKDF does nothing against
  guessing a password or a PIN. Password-based derivation is not implemented.
- not forward secure: who holds the master key derives every subkey of every epoch.
- not a registry: the library does not remember which purposes, identifiers or epochs exist,
  and does not prevent using a subkey for something else than its purpose string says.

## Re-wrap / rotation

`nc_keys_rewrap(with, to, in, out)` unwraps `in` and wraps the key again for `to` (another KEK,
another recipient, another suite or method). Algorithm, form and `key_id` are taken over
unchanged; `kek_id` becomes the one of `to`; nothing is counted, dated or bumped. The key
exists only inside the caller's output buffer, which is also the working memory (hence
`nc_keys_rewrap_bufsize`: about twice the container), and is wiped before the function returns,
on success and on failure. The container itself has no epoch field: put the epoch into `kek_id`
or `key_id` if you need it there. Re-wrapping does not make the old container unreadable: who
kept it and the old KEK can still unwrap it. Rotation is complete only when the old KEK is
destroyed (or the wrapped key itself is replaced).

## Command-line tool

`tools/keys/nc_keytool.py` (Python standard library + `newciphers`; works with the pure backend;
starts no other program): `inspect` (header only, no key needed, no secrets shown), `wrap`,
`unwrap`, `rewrap`, `derive`. Files are confined to one directory tree (`--base-dir`, default
the working directory; resolved paths are checked), outputs are never overwritten without
`--force`, key files are created with mode 0600 where the system honours it. With `--force`
an existing file is truncated and would keep its old mode; a file that receives a secret
(`unwrap`, `derive`) is therefore set to 0600 on the open descriptor before anything is
written (`os.fchmod`; tested on Linux). On Windows the mode has no effect: the file gets the
access control list its directory hands down. `--suite` / `--to-suite` take `default` (follows
`SUITE_DEFAULT`, at present `mlkem1024-p384`), `mlkem1024-p384`, `xwing` (a suite of its own,
not a synonym of `default`), `mlkem1024`, `p384`, `x25519`, or three hexadecimal identifiers;
scripts that must keep working when the default moves name the suite. It is a convenience for
tests, migrations and inspection: keys pass through process memory and files, and in the pure
backend nothing is constant time.

## Storage back ends: where the KEK lives

Nothing in the library talks to an HSM, a TPM, an OS key store or a cloud KMS; no such access
is implemented here. The layer is built so that the *one* operation on the long-term key can be
done by such a device while everything else stays in this library. For the TPM 2.0 row there
is an optional, separately built program, [`tools/tpm-seal`](../../tools/tpm-seal/README.md)
(tpm2-tss; Linux, Windows untested): it seals a KEK from `nc_randombytes` under an ECC P-384
storage key with AES-256-CFB and a PCR policy, unseals it through a salted, parameter-encrypted
session and hands it to `nc_keys_wrap` / `nc_keys_unwrap`; the library does not link it.

| KEK held in | Operation inside the device | What leaves the device | What this library does |
|---|---|---|---|
| **PKCS#11 token / HSM**, AES-256 key with `CKA_WRAP` / `CKA_UNWRAP` | `C_WrapKey` / `C_UnwrapKey` or `C_Encrypt` / `C_Decrypt` with `CKM_AES_KEY_WRAP_KWP` (PKCS#11 v3.0 and later; RFC 5649) on `SHA-384(header) \|\| key` | wrap: the KWP ciphertext; unwrap with `C_Decrypt`: `SHA-384(header) \|\| key` in host memory (then compare the hash and use the key); unwrap with `C_UnwrapKey`: nothing - but the token then holds an object whose value is hash plus key, which only a token-side convention can use | builds and parses the header (`nc_keys_wrapped_parse`), computes `SHA-384(header)`, compares it. The KWP container method is exactly this split: `ct` = token output. |
| **PKCS#11 token**, the *master key* of the hierarchy | `C_DeriveKey` with `CKM_HKDF_DERIVE` (PKCS#11 v3.0) and `info` from `nc_keys_derive_info` | the derived subkey (if extractable), or a handle to it | `nc_keys_derive_info` produces the public `info` octets; the subkey equals `nc_keys_derive` |
| **PKCS#11 token**, ML-KEM private key | KEM decapsulation | the KEM shared secret | *not usable as is*: `nc_hpke` takes the private key itself, not a decapsulation callback, so an HPKE recipient key must be in process memory. PKCS#11 v3.2 defines `C_EncapsulateKey` / `C_DecapsulateKey` and ML-KEM mechanisms; the latest stage of v3.2 that could be confirmed for this text (web search, 19 December 2026) is Committee Specification Draft 01 of 16 April 2025, and no notice that v3.2 has become an OASIS Standard was found - check the OASIS site before relying on it. |
| **TPM 2.0** | `TPM2_Unseal` / `TPM2_Load` of a sealed 32-byte KEK under the storage root key, optionally bound to PCR policy; or `TPM2_EncryptDecrypt` where the TPM offers AES | the KEK itself (unseal), for the lifetime of the process | wraps and unwraps with the unsealed KEK and wipes it. The TPM protects the KEK at rest and gates its release; it does not keep it out of process memory. (TPM 2.0 has no AES-KWP command.) Implemented outside the library by `tools/tpm-seal`; its session salt is ECDH / RSA, classical, for transport of the KEK only (its README, "What is protected by what"). |
| **Windows DPAPI / CNG** | `CryptProtectData` / `NCryptProtectSecret` over the 32-byte KEK (bound to the user or machine); or a CNG key store provider key used with `NCryptEncrypt` | the KEK itself after unprotecting | as for the TPM: the OS protects the KEK at rest. For a KEK that never leaves a CNG provider, use the provider's own AES key wrap if it has one (`BCRYPT_KEY_WRAP` family) on `SHA-384(header) \|\| key`; whether a given provider's wrap format is RFC 5649 must be checked per provider - not verified here. |
| **Cloud KMS** | the service's `Encrypt` / `Decrypt` (or wrap / unwrap) under a customer master key | the plaintext KEK or data key returned over TLS to the caller | classic envelope encryption with one more level: the KMS encrypts a 32-byte KEK (stored next to the data as the KMS's own ciphertext blob), this library wraps the data keys under that KEK in its container. Put the KMS key identifier or the blob's reference into `kek_id`. KMS ciphertext formats are proprietary and are not produced or parsed here. |

Rules that hold for all of them: the container header is public and authenticated but **not
confidential** - do not put secrets into `key_id` / `kek_id`; the device must return its
verdict before the host uses anything (this library compares the header hash before it releases
the key); and a KEK that is released into process memory is only as safe as that process -
unwrap, use, wipe (`nc_memzero`), and prefer short-lived KEKs derived per purpose and epoch
with `nc_keys_derive` over one KEK for everything.

## Constant time and secrets (part 2)

Secret: the wrapped key, the KEK, HPKE private keys, the PSK, the master key and derived keys.
Public: the container, public keys, all identifiers and lengths, every verdict. The code of
this layer copies secrets and passes them to `nc_aead`, `nc_hpke` and `nc_kdf`; its own
decisions depend on header fields, lengths and verdicts only. One `NC_CT_DECLASSIFY`: the
verdict of the constant-time comparison of the header hash (`nc_keys_envelope.c`, `differ`).
For a PKCS#8 or raw-container payload the tag and length octets are read after authentication;
they are public by design (fixed by algorithm and form).

Target `keys_env` in `tests/ct/ct_check.c`: wrap, unwrap, re-wrap in both directions and
rejected containers for KWP and for the HPKE suites MLKEM1024-P384 (the default), X-Wing,
ML-KEM-1024, P-384 and X25519 in Base and PSK mode, and the key hierarchy for the three
hashes. The target names the suites itself and refuses to run if `NC_KEYS_SUITE_DEFAULT` is
not among them. Run on 2026-12-19, after the change of the default suite, under Valgrind 3.20
on Linux (`-O2 -g`, `NC_CT_TESTING`, normal mode): `keys_env` (12 steps) shows 0 contexts and
exit code 0 with GCC 12.5 and with clang 22.1, and so do `keys` and the two HPKE targets with
the KEMs of the default and of the former default, `hpke_mlkem1024_p384` (new) and
`hpke_xwing`. Only these four targets were repeated then, not the whole program. Strict and
audit modes were not run.

`NC_KEYS_SUITE_CLASSICAL_X25519` was left out of the target during development: with it memcheck
reported a secret-dependent branch inside `nc_hpke` (`dhkem_encap`, `nc_hpke_kem_decap`: the
verdict of the X25519 all-zero check), which is not code of this layer. That verdict depends only
on the peer's public value and is now marked public in `nc_hpke.c` (`grp_dh`, with the argument
in the comment there), and the suite is part of the target.

dudect (`tests/ct/dudect.c`) has no target for this layer itself. For the KEM of the default
suite inside HPKE it has `hpke_mlkem1024_p384_open` (receiver side with fresh key pairs) and
`hpke_mlkem1024_p384_open_secret` (the same steps behind the expansion of the private key,
with every public value fixed and only s, z and the P-384 scalar varying). MinGW GCC 13.2,
one pinned performance core, 50,000 measurements, two runs on 2026-12-19: max|t| 19.0 and
30.7 for the first, 2.0 and 1.1 for the second. The first is flagged because every key pair
has its own public seed and the expansion of the ML-KEM matrix from it takes a time that
depends on that public seed; with the public values fixed nothing is measured. What dudect
cannot measure here: the expansion of the 32-byte private seed with fixed public values (all
of it comes out of the one seed). The Rust and Python ports are unmeasured.

## Not implemented (part 2)

- access to HSMs, TPMs, OS key stores or cloud KMS (see the integration table above)
- encrypted PKCS#8 (EncryptedPrivateKeyInfo, PBES2) and password-based key derivation
  (PBKDF2, scrypt, Argon2)
- key escrow and key splitting (secret sharing), multi-recipient containers
- certificates, signatures over containers, sender authentication beyond the HPKE PSK mode
  (HPKE Auth mode is not offered here: it exists only for the DHKEMs and was removed from the
  revised HPKE base document)
- key-usage policy enforcement, access control, audit logging, key life-cycle state, a key server
- CMS KEMRecipientInfo / KeyAgreeRecipientInfo, JOSE / COSE key wrapping, PKCS#12
- AES-KW without padding (RFC 3394) and KEKs other than 256 bits in this layer (both are in
  `nc_aead`)

## Tests and vectors (part 2)

`tests/test_keys_env.c` (ctest `keys_env`). There are no external vectors for the container, so:

- plain AES-256-KWP against NIST CAVP (`tests/kat/aead/KWP_AE_256.txt`, `KWP_AD_256.txt`: 180
  valid, 20 invalid vectors);
- by construction: a KWP container against `nc_aead_aes_kwp_wrap` on a header written out by
  hand; HPKE containers (eight entries: the default, MLKEM1024-P384 and X-Wing by name,
  ML-KEM-1024, P-384, X25519 and two more; Base and PSK) against `nc_hpke_setup_sender_derand` +
  `nc_hpke_context_seal` with the same randomness; the hierarchy against `nc_kdf_hkdf` with a
  hand-written `info`. The primitives have their own standard vectors in their own tests;
- `tests/kat/keys/envelope/vectors.txt`, **self-generated** by the Python port
  (`tools/gen_envelope_vectors.py`, fixed seeds): 22 containers (each unwrapped, and reproduced
  octet for octet from the recorded RNG output, in C, Rust and Python), 67 negative containers
  with the expected error, 11 derivations. Three containers and the negative ones derived from
  them use the default suite (MLKEM1024-P384), two more pin that suite by name, and three
  containers and twelve negative ones are X-Wing under its own name;
- the change of the default suite: wrapping with the default to an X-Wing recipient key is
  refused, the same call with the X-Wing suite named works, that container unwraps, cannot be
  relabelled as the default suite, and re-wraps to it (C `t_tamper`, Rust
  `default_suite_change`, Python `test_default_suite_change`; the key tool in
  `test_suite_names`);
- every octet of a container modified, every truncation, wrong keys, method mismatches,
  substitution under the same key, wrong payload labels, buffer sizes, wiping on failure, RNG
  failure; re-wrap between all pairs of four destinations, with a search of the working buffer
  for left-over key octets;
- a mutation fuzzer for the parser (about 112 000 inputs: whatever unwraps is octet-identical
  to the original container).
