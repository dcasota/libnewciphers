# RFC 9180 conformance matrix of nc_hpke

<!-- conformance-matrix v1 module=hpke spec=RFC9180 sha256=f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6 sections=4,5,6,7,8,9,10 -->

Every normative statement of RFC 9180 that a conformance audit has to account for, mapped to the
code and the tests of the C library (`include/nc_hpke.h`, `src/hpke/nc_hpke.c`), the Rust port
(`src_rust/nc_hpke`) and the pure-Python port (`src_python/newciphers/hpke`). Built and checked
with the project skill `spec-conformance-audit` (`.claude/skills/spec-conformance-audit/SKILL.md`);
the format is `.claude/skills/spec-conformance-audit/reference/matrix-template.md`.

- **Specification text:** `https://www.rfc-editor.org/rfc/rfc9180.txt`, fetched 2026-12-22,
  4,810 lines, SHA-256 `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`.
  Sections in scope: 4 to 10 (1 to 3 are introduction and notation, 11 IANA, 12 references,
  Appendix A the test vectors that the tests read). Section 6 has no candidate.
- **Candidates:** `extract_requirements.py` pre-selects 105 statements of sections 4 to 10
  (BCP 14 keywords, length and range rules, lower-case "must" and "should", pseudocode that
  raises, the limits table). Each one is either a row of the requirements table (45) or a row of
  the table of candidates that are not requirements on the library (60), with the reason.
- **Code:** origin/main at `92137a1` (2026-12-22). Every `path:line` below has a fingerprint in
  the comment at the end of this file; `check_matrix.py` fails when a cited line changes.
- **Not implemented:** DHKEM(P-521) and DHKEM(X448) (`include/nc_hpke.h:9-11`). Rows about them
  are limited to the three DHKEMs the library has.
- **Python column:** the pure port (`NEWCIPHERS_BACKEND=pure`). With the default native backend
  every call goes to the C library (`src_python/newciphers/hpke/README.md:59-61`), so the C
  column is the verdict of the native backend.
- **Post-quantum part:** the ML-KEM and hybrid KEMs and the one-stage KDFs follow
  draft-ietf-hpke-pq-05 and draft-ietf-hpke-hpke-05, which are not audited here. Where an RFC
  9180 rule applies to every KEM (ikm length), the rows say what the library does for them.

**Stable columns.** The requirements table has the columns `ID | Section | Level | Party |
Requirement | Limit | C | Rust | Python | Verdict` in this order, and `check_matrix.py` refuses
any other layout. Other tools may parse it:

- `ID` is `RFC9180-<section>-<letter>`, the candidate number of `extract_requirements.py` for the
  text with the SHA-256 above; `Requirement` is the exact candidate text in quotes.
- `Limit` states the bound in the library's terms (`len(ikm) >= Nsk`, `L <= 255 * Nh`), or `-`.
- A language cell is `<status>; code <refs>; test <refs>; doc <refs>; note <text>` (the parts
  after the status are optional and in this order); status is one of `enforced`, `holds` (true
  by construction, shown by vectors), `not enforced`, `deviates`, `caller` (a duty of the
  application), `n/a`; refs are `` `path:line` `` or `` `path:first-last` ``.
- `Verdict` is `conformant`, `deviation recorded`, `caller documented`, `n/a` or
  `finding: <classes> (F<n>)`.

**Summary.** 45 requirement rows: 29 conformant, 1 deviation recorded (X25519 private keys are
stored unclamped), 8 caller documented, 7 findings in 4 groups (F1 to F4). One more finding (F5)
concerns the post-quantum part and is outside the table. No MUST of RFC 9180 is violated.

## Requirements

| ID | Section | Level | Party | Requirement | Limit | C | Rust | Python | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| RFC9180-4-a | 4 | SHOULD | caller, implementation | "- DeriveKeyPair(ikm): Deterministic algorithm to derive a key pair (skX, pkX) from the byte string ikm, where ikm SHOULD have at least Nsk bytes of entropy (see Section 7.1.3 for discussion)." | len(ikm) >= Nsk: 32 (P-256, X25519), 48 (P-384); the library also 64 (ML-KEM) and 32 (hybrid KEMs) | enforced; code `src/hpke/nc_hpke.c:525`, `src/hpke/nc_hpke.c:643`; test `tests/test_hpke.c:1005`, `tests/test_hpke.c:1019`, `tests/test_hpke.c:1043`; note entropy cannot be checked; the caller rule is at `src/hpke/README.md:204-205` | enforced; code `src_rust/nc_hpke/src/lib.rs:938`, `src_rust/nc_hpke/src/lib.rs:1069`; test `src_rust/nc_hpke/tests/kat.rs:1030`; note entropy cannot be checked; `src_rust/nc_hpke/README.md:44` | enforced; code `src_python/newciphers/hpke/core.py:403`, `src_python/newciphers/hpke/core.py:476`; test `src_python/tests/test_hpke.py:347`; note entropy cannot be checked; `src_python/newciphers/hpke/README.md:33` | conformant |
| RFC9180-4-d | 4 | MUST | implementation | "If used inside a KEM algorithm, suite_id MUST start with "KEM" and identify this KEM algorithm; if used in the remainder of HPKE, it MUST start with "HPKE" and identify the entire ciphersuite in use." | suite_id = "KEM" \|\| I2OSP(kem_id, 2) inside the KEM, "HPKE" \|\| kem_id \|\| kdf_id \|\| aead_id elsewhere | holds; code `src/hpke/nc_hpke.c:146-160`; test `tests/test_hpke.c:1505` | holds; code `src_rust/nc_hpke/src/lib.rs:511-520`; test `src_rust/nc_hpke/tests/kat.rs:236` | holds; code `src_python/newciphers/hpke/core.py:92`, `src_python/newciphers/hpke/core.py:763-764`; test `src_python/tests/test_hpke.py:199` | conformant |
| RFC9180-4.1-a | 4.1 | MUST | implementation | "Implementations MUST make sure to use the constants (Nh) and function calls (LabeledExtract and LabeledExpand) of the appropriate KDF when implementing DHKEM." | the DHKEM uses the hash of its own KDF (P-256, X25519: SHA-256; P-384: SHA-384) | holds; code `src/hpke/nc_hpke.c:37-39`, `src/hpke/nc_hpke.c:521`; test `tests/test_hpke.c:1505`; note the RFC vectors combine every DHKEM with all three KDFs | holds; code `src_rust/nc_hpke/src/lib.rs:946`; test `src_rust/nc_hpke/tests/kat.rs:236` | holds; code `src_python/newciphers/hpke/core.py:407`; test `src_python/tests/test_hpke.py:199` | conformant |
| RFC9180-4.1-b | 4.1 | MUST | sender, recipient | "Senders and recipients MUST validate KEM inputs and outputs as described in Section 7.1." | see RFC9180-7.1.4-a to -e | enforced; code `src/hpke/nc_hpke.c:1088`, `src/hpke/nc_hpke.c:592`, `src/hpke/nc_hpke.c:611`, `src/hpke/nc_hpke.c:614`; test `tests/test_hpke.c:903-905`, `tests/test_hpke.c:886-892` | enforced; code `src_rust/nc_hpke/src/lib.rs:1720`, `src_rust/nc_hpke/src/lib.rs:1024`, `src_rust/nc_hpke/src/lib.rs:1044`, `src_rust/nc_hpke/src/lib.rs:1049`; test `src_rust/nc_hpke/tests/kat.rs:877-882`, `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:823`, `src_python/newciphers/hpke/core.py:428`, `src_python/newciphers/hpke/core.py:437`, `src_python/newciphers/hpke/core.py:440`; test `src_python/tests/test_hpke.py:579-581`, `src_python/tests/test_hpke.py:571-575` | conformant |
| RFC9180-5.1-a | 5.1 | MUST | sender, recipient | "Senders and recipients MUST validate KEM inputs and outputs as described in Section 7.1." | see RFC9180-7.1.4-a to -e | enforced; code `src/hpke/nc_hpke.c:1088`, `src/hpke/nc_hpke.c:592`, `src/hpke/nc_hpke.c:611`, `src/hpke/nc_hpke.c:614`; test `tests/test_hpke.c:903-905`, `tests/test_hpke.c:886-892` | enforced; code `src_rust/nc_hpke/src/lib.rs:1720`, `src_rust/nc_hpke/src/lib.rs:1024`, `src_rust/nc_hpke/src/lib.rs:1044`, `src_rust/nc_hpke/src/lib.rs:1049`; test `src_rust/nc_hpke/tests/kat.rs:877-882`, `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:823`, `src_python/newciphers/hpke/core.py:428`, `src_python/newciphers/hpke/core.py:437`, `src_python/newciphers/hpke/core.py:440`; test `src_python/tests/test_hpke.py:579-581`, `src_python/tests/test_hpke.py:571-575` | conformant |
| RFC9180-5.1-b | 5.1 | MUST | implementation | "The psk and psk_id fields MUST appear together or not at all." | psklen = 0 if and only if psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:946`; test `tests/test_hpke.c:763`, `tests/test_hpke.c:765`, `tests/test_hpke.c:768` | enforced; code `src_rust/nc_hpke/src/lib.rs:1342`; test `src_rust/nc_hpke/tests/kat.rs:703-714` | enforced; code `src_python/newciphers/hpke/core.py:646-647`; test `src_python/tests/test_hpke.py:500-502` | conformant |
| RFC9180-5.1-c | 5.1 | MUST | implementation | "That is, if a non-default value is provided for one of them, then the other MUST be set to a non-default value." | psklen = 0 if and only if psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:946`; test `tests/test_hpke.c:763`, `tests/test_hpke.c:765`, `tests/test_hpke.c:768` | enforced; code `src_rust/nc_hpke/src/lib.rs:1342`; test `src_rust/nc_hpke/tests/kat.rs:703-714` | enforced; code `src_python/newciphers/hpke/core.py:646-647`; test `src_python/tests/test_hpke.py:500-502` | conformant |
| RFC9180-5.1-i | 5.1 | - | implementation | "VerifyPSKInputs: if got_psk != got_psk_id: raise Exception("Inconsistent PSK inputs")" | psklen = 0 if and only if psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:946`; test `tests/test_hpke.c:763`, `tests/test_hpke.c:765`, `tests/test_hpke.c:768` | enforced; code `src_rust/nc_hpke/src/lib.rs:1342`; test `src_rust/nc_hpke/tests/kat.rs:703-714` | enforced; code `src_python/newciphers/hpke/core.py:646-647`; test `src_python/tests/test_hpke.py:500-502` | conformant |
| RFC9180-5.1-j | 5.1 | - | implementation | "VerifyPSKInputs: if got_psk and (mode in [mode_base, mode_auth]): raise Exception("PSK input provided when not needed")" | Base and Auth mode: psklen = psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:947`; test `tests/test_hpke.c:759` | enforced; code `src_rust/nc_hpke/src/lib.rs:1342`; test `src_rust/nc_hpke/tests/kat.rs:693-697` | enforced; code `src_python/newciphers/hpke/core.py:648-649`; test `src_python/tests/test_hpke.py:498` | conformant |
| RFC9180-5.1-k | 5.1 | - | implementation | "VerifyPSKInputs: if (not got_psk) and (mode in [mode_psk, mode_auth_psk]): raise Exception("Missing required PSK input")" | PSK and AuthPSK mode: psklen > 0 | enforced; code `src/hpke/nc_hpke.c:948`; test `tests/test_hpke.c:761` | enforced; code `src_rust/nc_hpke/src/lib.rs:1342`; test `src_rust/nc_hpke/tests/kat.rs:698-702` | enforced; code `src_python/newciphers/hpke/core.py:648-649`; test `src_python/tests/test_hpke.py:499` | conformant |
| RFC9180-5.1.2-b | 5.1.2 | MUST | caller, implementation | "The PSK MUST have at least 32 bytes of entropy and SHOULD be of length Nh bytes or longer." | psklen >= 32 (MUST, entropy); psklen >= Nh (SHOULD) | enforced; code `src/hpke/nc_hpke.c:949`; test `tests/test_hpke.c:770`; doc `include/nc_hpke.h:122-124`, `src/hpke/README.md:185-189`; note the MUST (32 bytes of entropy) is enforced as psklen >= 32; the SHOULD (Nh bytes: 48 for HKDF-SHA384, 64 for HKDF-SHA512 and SHAKE256, TurboSHAKE256) is not | enforced; code `src_rust/nc_hpke/src/lib.rs:1345`; test `src_rust/nc_hpke/tests/kat.rs:716-720`; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:185-189`; note as in C: 32 bytes enforced, Nh not | enforced; code `src_python/newciphers/hpke/core.py:650-651`; test `src_python/tests/test_hpke.py:503`; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:185-189`; note as in C: 32 bytes enforced, Nh not | finding: misuse resistance (F1) |
| RFC9180-5.1.4-a | 5.1.4 | MUST | caller, implementation | "The PSK MUST have at least 32 bytes of entropy and SHOULD be of length Nh bytes or longer." | psklen >= 32 (MUST, entropy); psklen >= Nh (SHOULD) | enforced; code `src/hpke/nc_hpke.c:949`; test `tests/test_hpke.c:770`; doc `include/nc_hpke.h:122-124`, `src/hpke/README.md:185-189`; note the MUST (32 bytes of entropy) is enforced as psklen >= 32; the SHOULD (Nh bytes: 48 for HKDF-SHA384, 64 for HKDF-SHA512 and SHAKE256, TurboSHAKE256) is not | enforced; code `src_rust/nc_hpke/src/lib.rs:1345`; test `src_rust/nc_hpke/tests/kat.rs:716-720`; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:185-189`; note as in C: 32 bytes enforced, Nh not | enforced; code `src_python/newciphers/hpke/core.py:650-651`; test `src_python/tests/test_hpke.py:503`; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:185-189`; note as in C: 32 bytes enforced, Nh not | finding: misuse resistance (F1) |
| RFC9180-5.2-b | 5.2 | MUST | implementation | "Implementations MAY use a sequence number that is shorter than the nonce length (padding on the left with zero), but MUST raise an error if the sequence number overflows." | seq <= 2^64 - 2 before a Seal or Open (the library keeps seq in 64 bits, as the MAY allows) | enforced; code `src/hpke/nc_hpke.c:1189`, `src/hpke/nc_hpke.c:1219`; test `tests/test_hpke.c:827-833`; note 64-bit sequence number, refused at 2^64 - 1 (`include/nc_hpke.h:248-249`) | enforced; code `src_rust/nc_hpke/src/lib.rs:1577`, `src_rust/nc_hpke/src/lib.rs:1603`; test `src_rust/nc_hpke/src/lib.rs:1991`, `src_rust/nc_hpke/src/lib.rs:1993` | enforced; code `src_python/newciphers/hpke/core.py:709-710`; test `src_python/tests/test_hpke.py:544-546` | conformant |
| RFC9180-5.2-c | 5.2 | - | recipient | "ContextR.Open: if pt == OpenError: raise OpenError" | a failed Open raises OpenError and does not advance seq; ctlen < Nt is a failed Open | enforced; code `src/hpke/nc_hpke.c:1220`, `src/hpke/nc_hpke.c:1234`; test `tests/test_hpke.c:812-814`, `tests/test_hpke.c:575-576` | enforced; code `src_rust/nc_hpke/src/lib.rs:1606`, `src_rust/nc_hpke/src/lib.rs:1617-1618`; test `src_rust/nc_hpke/tests/kat.rs:778-781` | enforced; code `src_python/newciphers/hpke/core.py:737-738`; test `src_python/tests/test_hpke.py:532-534` | conformant |
| RFC9180-5.2-d | 5.2 | - | implementation | "Context<ROLE>.IncrementSeq: if self.seq >= (1 << (8*Nn)) - 1: raise MessageLimitReachedError" | seq <= 2^64 - 2 before a Seal or Open (the library keeps seq in 64 bits, as the MAY allows) | enforced; code `src/hpke/nc_hpke.c:1189`, `src/hpke/nc_hpke.c:1219`; test `tests/test_hpke.c:827-833`; note 64-bit sequence number, refused at 2^64 - 1 (`include/nc_hpke.h:248-249`) | enforced; code `src_rust/nc_hpke/src/lib.rs:1577`, `src_rust/nc_hpke/src/lib.rs:1603`; test `src_rust/nc_hpke/src/lib.rs:1991`, `src_rust/nc_hpke/src/lib.rs:1993` | enforced; code `src_python/newciphers/hpke/core.py:709-710`; test `src_python/tests/test_hpke.py:544-546` | conformant |
| RFC9180-5.2-e | 5.2 | MUST NOT | implementation | "The sender's context MUST NOT be used for decryption." | Open on a sender context is refused | enforced; code `src/hpke/nc_hpke.c:1217`; test `tests/test_hpke.c:806` | enforced; code `src_rust/nc_hpke/src/lib.rs:1597`; test `src_rust/nc_hpke/tests/kat.rs:774` | enforced; code `src_python/newciphers/hpke/core.py:705-706`; test `src_python/tests/test_hpke.py:528` | conformant |
| RFC9180-5.2-f | 5.2 | MUST NOT | implementation | "Similarly, the recipient's context MUST NOT be used for encryption." | Seal on a receiver context is refused | enforced; code `src/hpke/nc_hpke.c:1187`; test `tests/test_hpke.c:804` | enforced; code `src_rust/nc_hpke/src/lib.rs:1571`; test `src_rust/nc_hpke/tests/kat.rs:772` | enforced; code `src_python/newciphers/hpke/core.py:705-706`; test `src_python/tests/test_hpke.py:526` | conformant |
| RFC9180-5.2-h | 5.2 | MUST | implementation | "If ContextS.Seal() or ContextR.Open() would cause the seq field to overflow, then the implementation MUST fail with an error." | seq <= 2^64 - 2 before a Seal or Open (the library keeps seq in 64 bits, as the MAY allows) | enforced; code `src/hpke/nc_hpke.c:1189`, `src/hpke/nc_hpke.c:1219`; test `tests/test_hpke.c:827-833`; note 64-bit sequence number, refused at 2^64 - 1 (`include/nc_hpke.h:248-249`) | enforced; code `src_rust/nc_hpke/src/lib.rs:1577`, `src_rust/nc_hpke/src/lib.rs:1603`; test `src_rust/nc_hpke/src/lib.rs:1991`, `src_rust/nc_hpke/src/lib.rs:1993` | enforced; code `src_python/newciphers/hpke/core.py:709-710`; test `src_python/tests/test_hpke.py:544-546` | conformant |
| RFC9180-5.3-a | 5.3 | - | implementation | "For the KDFs defined in this specification, L has a maximum value of 255*Nh." | Export: L <= 255 * Nh (HKDF); the one-stage KDFs of the drafts: L <= 65535 | enforced; code `src/hpke/nc_hpke.c:1258`, `src/hpke/nc_hpke.c:197`; test `tests/test_hpke.c:795`, `tests/test_hpke.c:798` | enforced; code `src_rust/nc_hpke/src/lib.rs:1631`, `src_rust/nc_hpke/src/lib.rs:572`; test `src_rust/nc_hpke/tests/kat.rs:764-768` | enforced; code `src_python/newciphers/hpke/core.py:751`, `src_python/newciphers/hpke/core.py:281`; test `src_python/tests/test_hpke.py:522-523` | conformant |
| RFC9180-7.1.1-a | 7.1.1 | MUST | implementation | "Some deserialized public keys MUST be validated before they can be used." | DeserializePublicKey validates (see RFC9180-7.1.4-b, -d) | enforced; code `src/hpke/nc_hpke.c:808-809`; test `tests/test_hpke.c:903` | enforced; code `src_rust/nc_hpke/src/lib.rs:1226`; test `src_rust/nc_hpke/tests/kat.rs:877` | enforced; code `src_python/newciphers/hpke/core.py:559`; test `src_python/tests/test_hpke.py:579` | conformant |
| RFC9180-7.1.2-b | 7.1.2 | MUST | implementation | "If the private key is an integer outside the range [0, order-1], where order is the order of the curve being used, the private key MUST be reduced to its representative in [0, order-1] before being serialized." | P-256, P-384: private key in [1, n-1] | holds; code `src/hpke/nc_hpke.c:824-825`, `src/hpke/nc_hpke.c:547`; test `tests/test_hpke.c:915`, `tests/test_hpke.c:918`; note every private key the library makes or accepts is in [1, n-1]; SerializePrivateKey is the identity | holds; code `src_rust/nc_hpke/src/lib.rs:1233-1235`, `src_rust/nc_hpke/src/lib.rs:962`; test `src_rust/nc_hpke/tests/kat.rs:893-901` | holds; code `src_python/newciphers/hpke/core.py:564-567`, `src_python/newciphers/hpke/core.py:415`; test `src_python/tests/test_hpke.py:586-588` | conformant |
| RFC9180-7.1.2-d | 7.1.2 | MUST | implementation | "The SerializePrivateKey() function MUST clamp its output and the DeserializePrivateKey() function MUST clamp its input, where _clamping_ refers to the bitwise operations performed on k in the decodeScalar25519() and decodeScalar448() functions defined in Section 5 of [RFC7748]." | X25519: serialised private key clamped | deviates; code `src/hpke/nc_hpke.c:533`; test `tests/test_hpke.c:1505`; doc `include/nc_hpke.h:34-37`, `src/hpke/README.md:35-38`; note the 32 bytes are kept as derived and clamped inside every scalar multiplication; the RFC vectors print unclamped skRm, skEm | deviates; code `src_rust/nc_hpke/src/lib.rs:948`; test `src_rust/nc_hpke/tests/kat.rs:236`; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:35-38` | deviates; code `src_python/newciphers/hpke/core.py:409`; test `src_python/tests/test_hpke.py:199`; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:35-38` | deviation recorded |
| RFC9180-7.1.2-e | 7.1.2 | SHOULD | implementation | "To catch invalid keys early on, implementors of DHKEMs SHOULD check that deserialized private keys are not equivalent to 0 (mod order), where order is the order of the DH group." | P-256, P-384: deserialized private key != 0 mod n (the library: in [1, n-1]) | enforced; code `src/hpke/nc_hpke.c:824-825`, `src/ecdh/ecdh_curve.inc:340`; test `tests/test_hpke.c:915`, `tests/test_hpke.c:918` | enforced; code `src_rust/nc_hpke/src/lib.rs:1233-1235`; test `src_rust/nc_hpke/tests/kat.rs:893-901` | enforced; code `src_python/newciphers/hpke/core.py:564-567`; test `src_python/tests/test_hpke.py:586-588` | conformant |
| RFC9180-7.1.3-a | 7.1.3 | SHOULD | caller, implementation | "For a given KEM, the ikm parameter given to DeriveKeyPair() SHOULD have length at least Nsk, and SHOULD have at least Nsk bytes of entropy." | len(ikm) >= Nsk: 32 (P-256, X25519), 48 (P-384); the library also 64 (ML-KEM) and 32 (hybrid KEMs) | enforced; code `src/hpke/nc_hpke.c:525`, `src/hpke/nc_hpke.c:643`; test `tests/test_hpke.c:1005`, `tests/test_hpke.c:1019`, `tests/test_hpke.c:1043`; note entropy cannot be checked; the caller rule is at `src/hpke/README.md:204-205` | enforced; code `src_rust/nc_hpke/src/lib.rs:938`, `src_rust/nc_hpke/src/lib.rs:1069`; test `src_rust/nc_hpke/tests/kat.rs:1030`; note entropy cannot be checked; `src_rust/nc_hpke/README.md:44` | enforced; code `src_python/newciphers/hpke/core.py:403`, `src_python/newciphers/hpke/core.py:476`; test `src_python/tests/test_hpke.py:347`; note entropy cannot be checked; `src_python/newciphers/hpke/README.md:33` | conformant |
| RFC9180-7.1.3-b | 7.1.3 | - | implementation | "For P-256, P-384, and P-521, the DeriveKeyPair() function of the KEM performs rejection sampling over field elements:" | P-256, P-384: candidates LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), Nsk), bitmask 0xFF | holds; code `src/hpke/nc_hpke.c:537-551`; test `tests/test_hpke.c:1505` | holds; code `src_rust/nc_hpke/src/lib.rs:952-966`; test `src_rust/nc_hpke/tests/kat.rs:236` | holds; code `src_python/newciphers/hpke/core.py:411-418`; test `src_python/tests/test_hpke.py:199` | conformant |
| RFC9180-7.1.3-c | 7.1.3 | - | implementation | "DeriveKeyPair: if counter > 255: raise DeriveKeyPairError" | at most 256 candidates (counter 0 to 255), then DeriveKeyPairError | enforced; code `src/hpke/nc_hpke.c:537-538`; note no test: no ikm is known whose 256 candidates are all >= n (probability below 2^-8000) | enforced; code `src_rust/nc_hpke/src/lib.rs:952`, `src_rust/nc_hpke/src/lib.rs:966`; note no test: as in C | enforced; code `src_python/newciphers/hpke/core.py:411`, `src_python/newciphers/hpke/core.py:418`; note no test: as in C | conformant |
| RFC9180-7.1.4-a | 7.1.4 | MUST | sender, recipient | "The following public keys are subject to validation if the group requires public key validation: the sender MUST validate the recipient's public key pkR; the recipient MUST validate the ephemeral public key pkE; in authenticated modes, the recipient MUST validate the sender's static public key pkS." | pkR validated by the sender, pkE (enc) and pkS by the recipient | enforced; code `src/hpke/nc_hpke.c:1088`, `src/hpke/nc_hpke.c:592`, `src/hpke/nc_hpke.c:611`, `src/hpke/nc_hpke.c:614`; test `tests/test_hpke.c:903-905`, `tests/test_hpke.c:886-892` | enforced; code `src_rust/nc_hpke/src/lib.rs:1720`, `src_rust/nc_hpke/src/lib.rs:1024`, `src_rust/nc_hpke/src/lib.rs:1044`, `src_rust/nc_hpke/src/lib.rs:1049`; test `src_rust/nc_hpke/tests/kat.rs:877-882`, `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:823`, `src_python/newciphers/hpke/core.py:428`, `src_python/newciphers/hpke/core.py:437`, `src_python/newciphers/hpke/core.py:440`; test `src_python/tests/test_hpke.py:579-581`, `src_python/tests/test_hpke.py:571-575` | conformant |
| RFC9180-7.1.4-b | 7.1.4 | MUST | sender, recipient | "For P-256, P-384, and P-521, senders and recipients MUST perform partial public key validation on all public key inputs, as defined in Section 5.6.2.3.4 of [keyagreement]." | P-256, P-384: uncompressed format byte, coordinates < p, point on the curve, not infinity | enforced; code `src/hpke/nc_hpke.c:420-421`, `src/ecdh/ecdh_curve.inc:413`; test `tests/test_hpke.c:903-913` | enforced; code `src_rust/nc_hpke/src/lib.rs:828-829`, `src_rust/nc_ecdh/src/curve.rs:268`; test `src_rust/nc_hpke/tests/kat.rs:877-891` | enforced; code `src_python/newciphers/hpke/core.py:541`, `src_python/newciphers/ecdh/core.py:59`; test `src_python/tests/test_hpke.py:579-584` | conformant |
| RFC9180-7.1.4-c | 7.1.4 | MUST | sender, recipient | "Additionally, senders and recipients MUST ensure the Diffie-Hellman shared secret is not the point at infinity." | P-256, P-384: the shared point is not infinity | enforced; code `src/ecdh/ecdh_curve.inc:437-440`; note no test: unreachable after the validation of RFC9180-7.1.4-b (prime order, 0 < d < n; `src/ecdh/ecdh_curve.inc:430-433`) | enforced; code `src_rust/nc_ecdh/src/curve.rs:394-398`; note no test: as in C | enforced; code `src_python/newciphers/ecdh/core.py:231`; note no test: as in C | conformant |
| RFC9180-7.1.4-d | 7.1.4 | MUST | sender, recipient | "For X25519 and X448, public keys and Diffie-Hellman outputs MUST be validated as described in [RFC7748]." | X25519: all-zero DH output refused (low-order pkR, pkE, pkS) | enforced; code `src/hpke/nc_hpke.c:438`; test `tests/test_hpke.c:886-892`; note every 32-byte public key is accepted, as RFC 7748 specifies; the all-zero result is refused | enforced; code `src_rust/nc_hpke/src/lib.rs:843-844`; test `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:110-111`; test `src_python/tests/test_hpke.py:571-575` | conformant |
| RFC9180-7.1.4-e | 7.1.4 | MUST | recipient | "In particular, recipients MUST check whether the Diffie-Hellman shared secret is the all-zero value and abort if so." | X25519: all-zero DH output refused (low-order pkE, pkS) | enforced; code `src/hpke/nc_hpke.c:438`; test `tests/test_hpke.c:886-892`; note every 32-byte public key is accepted, as RFC 7748 specifies; the all-zero result is refused | enforced; code `src_rust/nc_hpke/src/lib.rs:843-844`; test `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:110-111`; test `src_python/tests/test_hpke.py:571-575` | conformant |
| RFC9180-7.1.5-a | 7.1.5 | OPTIONAL | implementation | "The AuthEncap() and AuthDecap() functions are OPTIONAL." | Auth and AuthPSK only for KEMs with AuthEncap (the three DHKEMs) | enforced; code `src/hpke/nc_hpke.c:100`, `src/hpke/nc_hpke.c:1077-1078`; test `tests/test_hpke.c:491`, `tests/test_hpke.c:496` | enforced; code `src_rust/nc_hpke/src/lib.rs:476-477`, `src_rust/nc_hpke/src/lib.rs:1685-1687`; test `src_rust/nc_hpke/tests/kat.rs:355`, `src_rust/nc_hpke/tests/kat.rs:361` | enforced; code `src_python/newciphers/hpke/core.py:233-234`, `src_python/newciphers/hpke/core.py:808-810`; test `src_python/tests/test_hpke.py:244-246` | conformant |
| RFC9180-7.2.1-c | 7.2.1 | - | implementation | "Table: Application Input Limits (lines 1129-1142)" | HKDF-SHA256: psk <= 2^61 - 88, psk_id <= 2^61 - 93, info <= 2^61 - 91, exporter_context <= 2^61 - 120, ikm <= 2^61 - 84; SHA-384/512 limits exceed 2^64 | enforced; code `src/hpke/nc_hpke.c:127-131`, `src/hpke/nc_hpke.c:953-955`, `src/hpke/nc_hpke.c:1259`, `src/hpke/nc_hpke.c:844`, `src/hpke/nc_hpke.c:1085`, `src/hpke/nc_hpke.c:882-896`; doc `src/hpke/README.md:23`; note the building block nc_hpke_kem_encap_derand does not check ikmE against 2^61 - 84 (only setup_sender_derand does); no negative test, although C can test these limits without memory (the length is checked before any byte is read) | enforced; code `src_rust/nc_hpke/src/lib.rs:531-535`, `src_rust/nc_hpke/src/lib.rs:1355-1359`, `src_rust/nc_hpke/src/lib.rs:1632`, `src_rust/nc_hpke/src/lib.rs:1245`, `src_rust/nc_hpke/src/lib.rs:1713`, `src_rust/nc_hpke/src/lib.rs:1283-1305`; doc `src_rust/nc_hpke/README.md:19`; note as in C: kem_encap_derand has no ikmE upper limit; no negative test (a slice of 2^61 bytes cannot be made) | enforced; code `src_python/newciphers/hpke/core.py:171-175`, `src_python/newciphers/hpke/core.py:656-658`, `src_python/newciphers/hpke/core.py:751`, `src_python/newciphers/hpke/core.py:405`; doc `src_python/newciphers/hpke/README.md:19`; note the limit for ikmE sits in _dhkem_derive and therefore also covers hpke_kem_encap_derand; no negative test | finding: parity, coverage (F3) |
| RFC9180-7.2.1-g | 7.2.1 | RECOMMENDED | implementation, application | "The RECOMMENDED limit for these values is 64 bytes." | psk, psk_id, info, exporter_context, ikm: 64 bytes (RECOMMENDED) | not enforced; code `src/hpke/nc_hpke.c:953-955`; doc `src/hpke/README.md:23`; note no length below the hash limits is applied, and no decision is recorded | not enforced; code `src_rust/nc_hpke/src/lib.rs:1355-1359`; doc `src_rust/nc_hpke/README.md:19` | not enforced; code `src_python/newciphers/hpke/core.py:656-658`; doc `src_python/newciphers/hpke/README.md:19` | finding: interoperability (F2) |
| RFC9180-9.1.1-b | 9.1.1 | SHOULD | application | "Applications that require resistance against key-compromise impersonation SHOULD take extra steps to prevent this attack." | - | caller; doc `include/nc_hpke.h:307-309`, `src/hpke/README.md:166-170` | caller; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:166-170` | caller; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:166-170` | caller documented |
| RFC9180-9.2.3-a | 9.2.3 | MUST NOT | caller | "An ikm input to DeriveKeyPair() (Section 7.1.3) MUST NOT be reused elsewhere, in particular not with DeriveKeyPair() of a different KEM." | an ikm is used once, with one KEM | caller; doc `include/nc_hpke.h:155-158`, `src/hpke/README.md:204-205`; note the header and README say where ikm must come from, not that it must not be reused | caller; doc `src_rust/nc_hpke/src/lib.rs:1239-1243`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:570-576`, `src_python/newciphers/hpke/README.md:33-37` | finding: documentation (F4) |
| RFC9180-9.2.3-b | 9.2.3 | MUST NOT | caller | "The randomness used in Encap() and AuthEncap() to generate the KEM shared secret or its encapsulation MUST NOT be reused elsewhere." | ikmE of the deterministic encapsulation is fresh for every call | caller; doc `include/nc_hpke.h:216-219`, `src/hpke/README.md:231-233` | caller; doc `src_rust/nc_hpke/src/lib.rs:1750-1751` | caller; doc `src_python/newciphers/hpke/core.py:837-838` | caller documented |
| RFC9180-9.3-a | 9.3 | SHOULD | application | "The choice of the KDF for HPKE SHOULD be made based on the security level provided by the KEM and, if applicable, by the PSK." | - | caller; doc `src/hpke/README.md:126-140` | caller; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:126-140` | caller; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:126-140` | caller documented |
| RFC9180-9.3-b | 9.3 | SHOULD | application | "The KDF SHOULD at least have the security level of the KEM and SHOULD at least have the security level provided by the PSK." | - | caller; doc `src/hpke/README.md:126-140` | caller; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:126-140` | caller; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:126-140` | caller documented |
| RFC9180-9.5-a | 9.5 | MUST | caller, implementation | "In the PSK and AuthPSK modes, the PSK MUST have at least 32 bytes of entropy and SHOULD be of length Nh bytes or longer." | psklen >= 32 (MUST, entropy); psklen >= Nh (SHOULD) | enforced; code `src/hpke/nc_hpke.c:949`; test `tests/test_hpke.c:770`; doc `include/nc_hpke.h:122-124`, `src/hpke/README.md:185-189`; note the MUST (32 bytes of entropy) is enforced as psklen >= 32; the SHOULD (Nh bytes: 48 for HKDF-SHA384, 64 for HKDF-SHA512 and SHAKE256, TurboSHAKE256) is not | enforced; code `src_rust/nc_hpke/src/lib.rs:1345`; test `src_rust/nc_hpke/tests/kat.rs:716-720`; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:185-189`; note as in C: 32 bytes enforced, Nh not | enforced; code `src_python/newciphers/hpke/core.py:650-651`; test `src_python/tests/test_hpke.py:503`; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:185-189`; note as in C: 32 bytes enforced, Nh not | finding: misuse resistance (F1) |
| RFC9180-9.7.1-a | 9.7.1 | MUST | application | "The primary requirement that HPKE imposes on applications is the requirement that ciphertexts MUST be presented to ContextR.Open() in the same order in which they were generated by ContextS.Seal()." | - | caller; doc `include/nc_hpke.h:259-261`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1593-1595`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:727-728`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-b | 9.7.1 | MUST | application | "Applications that allow for multiple invocations of Open() / Seal() on the same context MUST enforce the ordering property described above." | - | caller; doc `include/nc_hpke.h:259-261`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1593-1595`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:727-728`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-c | 9.7.1 | SHOULD | application | "Whatever information is used to determine the ordering of HPKE- encrypted messages SHOULD be included in the associated data passed to ContextS.Seal() and ContextR.Open()." | - | caller; doc `include/nc_hpke.h:259-261`, `src/hpke/README.md:177-178`; note the ordering rule is documented; the advice to bind the ordering information in aad is not | caller; doc `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/README.md:19` | finding: documentation (F4) |
| RFC9180-9.7.1-e | 9.7.1 | MUST | application | "Applications MUST be able to detect when a message has been lost." | - | caller; doc `include/nc_hpke.h:259-261`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1593-1595`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:727-728`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-f | 9.7.1 | MUST | application | "When an unrecoverable loss is detected, the application MUST discard any associated HPKE context." | - | caller; doc `include/nc_hpke.h:259-261`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1593-1595`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:727-728`, `src_python/newciphers/hpke/README.md:19` | caller documented |

## Candidates that are not requirements on the library

Each row says why the statement asks nothing of the library, or which row covers it.

| ID | Section | Kind | Reason |
|---|---|---|---|
| RFC9180-4-b | 4 | MAY | optional KEM interface; the library has it: nc_hpke_deserialize_private_key (include/nc_hpke.h, DeserializePrivateKey) |
| RFC9180-4-c | 4 | limit | explanation: suite_id is implicit (the requirement is RFC9180-4-d) |
| RFC9180-5-a | 5 | limit | description of Open; covered by RFC9180-5.2-c |
| RFC9180-5-b | 5 | limit | concerns applications with several key pairs; nothing for the library to do |
| RFC9180-5-c | 5 | MUST | addressed to authors of future KEM specifications |
| RFC9180-5.1-d | 5.1 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-5.1-e | 5.1 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-5.1-f | 5.1 | limit | security property (key-compromise impersonation); the caller rule is RFC9180-9.1.1-b |
| RFC9180-5.1-g | 5.1 | advice | security property of the PSK modes; no requirement |
| RFC9180-5.1-h | 5.1 | limit | explanation: algorithm identifiers are implicit |
| RFC9180-5.1.2-a | 5.1.2 | advice | assumption about provisioning of psk and psk_id; no requirement |
| RFC9180-5.1.3-a | 5.1.3 | limit | security property of the Auth mode; no requirement |
| RFC9180-5.1.3-b | 5.1.3 | advice | advice to applications on the content of info; info is passed through unchanged |
| RFC9180-5.2-a | 5.2 | advice | motivation for the context state; covered by RFC9180-5.2-b and -5.2-h |
| RFC9180-5.2-g | 5.2 | limit | the ordering duty of applications; covered by RFC9180-9.7.1-a |
| RFC9180-5.2-i | 5.2 | limit | explains the pseudocode; covered by RFC9180-5.2-h |
| RFC9180-5.3-b | 5.3 | MUST | addressed to authors of future KDF specifications |
| RFC9180-5.3-c | 5.3 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-5.3-d | 5.3 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-7.1.2-a | 7.1.2 | limit | assumption about the integer representation of private keys; no requirement |
| RFC9180-7.1.2-c | 7.1.2 | advice | explanation for X25519 and X448; the requirement is RFC9180-7.1.2-d |
| RFC9180-7.1.2-f | 7.1.2 | limit | explanation (clamped values are never 0 mod order); the requirement is RFC9180-7.1.2-e |
| RFC9180-7.1.5-b | 7.1.5 | MUST | addressed to authors of future KEM specifications |
| RFC9180-7.1.5-c | 7.1.5 | MUST | addressed to authors of future KEM specifications |
| RFC9180-7.2.1-a | 7.2.1 | limit | explanation of table 4; covered by RFC9180-7.2.1-c |
| RFC9180-7.2.1-b | 7.2.1 | limit | introduces table 4; covered by RFC9180-7.2.1-c |
| RFC9180-7.2.1-d | 7.2.1 | limit | caption of table 4 (RFC9180-7.2.1-c) |
| RFC9180-7.2.1-e | 7.2.1 | limit | comment on table 4; no requirement |
| RFC9180-7.2.1-f | 7.2.1 | MUST | addressed to authors of future KDF specifications |
| RFC9180-7.2.1-h | 7.2.1 | limit | derivation of table 4; no requirement |
| RFC9180-8.1-a | 8.1 | advice | advice to applications on info versus aad |
| RFC9180-8.1-b | 8.1 | advice | advice to applications on info versus aad |
| RFC9180-8.1-c | 8.1 | advice | advice to applications on info versus aad |
| RFC9180-8.1-d | 8.1 | advice | concerns implementations that expose only single-shot APIs; this library also has the context API (include/nc_hpke.h, Setup functions) |
| RFC9180-8.2-a | 8.2 | limit | description of fallible APIs; every function returns an error code |
| RFC9180-8.2-b | 8.2 | limit | list of errors; MessageLimitReachedError is RFC9180-5.2-d |
| RFC9180-8.2-c | 8.2 | limit | description of implicit errors; no requirement |
| RFC9180-8.2-d | 8.2 | limit | leaves the handling of DeriveKeyPairError to the implementation; the library returns NC_HPKE_ERR_KEY (RFC9180-7.1.3-c) |
| RFC9180-8.2-e | 8.2 | advice | advice to applications on error handling |
| RFC9180-9.1.1-a | 9.1.1 | limit | security analysis; the caller rule is RFC9180-9.1.1-b |
| RFC9180-9.1.2-a | 9.1.2 | limit | security analysis; no requirement |
| RFC9180-9.1.2-b | 9.1.2 | limit | security analysis; no requirement |
| RFC9180-9.1.3-a | 9.1.3 | advice | security analysis; no requirement |
| RFC9180-9.1.3-b | 9.1.3 | limit | security analysis; no requirement |
| RFC9180-9.2-a | 9.2 | MUST | requirement on KEM designs; the three DHKEMs are those of the RFC |
| RFC9180-9.2-b | 9.2 | MUST | requirement on KEM designs; met by the DHKEMs of the RFC (vectors, RFC9180-4-d) |
| RFC9180-9.4-a | 9.4 | MUST | requirement on AEAD designs; the three AEADs are those of the RFC |
| RFC9180-9.5-b | 9.5 | limit | security analysis of the PSK modes; the rule is RFC9180-9.5-a |
| RFC9180-9.5-c | 9.5 | advice | consequence for the choice of a PSK; covered by RFC9180-9.5-a |
| RFC9180-9.6-a | 9.6 | MUST | addressed to future KEM instantiations |
| RFC9180-9.6-b | 9.6 | advice | advice to KEM designers |
| RFC9180-9.6-c | 9.6 | MUST | requirement on KEM designs (domain separation inside the KEM); the DHKEMs use the labels of section 4 (RFC9180-4-d) |
| RFC9180-9.6-d | 9.6 | limit | explanation of the label "HPKE-v1" |
| RFC9180-9.7.1-d | 9.7.1 | limit | leaves the ordering scheme to the application |
| RFC9180-9.7.5-a | 9.7.5 | limit | security consequence of bad ephemeral randomness; the library draws it from nc_randombytes |
| RFC9180-9.7.6-a | 9.7.6 | advice | advice to applications (padding); documented in src/hpke/README.md, section What HPKE does not provide |
| RFC9180-9.8-a | 9.8 | limit | security property of bidirectional use; no requirement |
| RFC9180-10-a | 10 | advice | message encoding is the application's; the library returns enc and ciphertext separately |
| RFC9180-10-b | 10 | limit | example for RFC9180-10-a |
| RFC9180-10-c | 10 | advice | concerns AEAD APIs with separate tags; nc_aead returns ciphertext \|\| tag (include/nc_hpke.h, ContextS.Seal) |

## Findings

Findings outside the table: F5

### F1 The PSK length of Nh bytes is recommended, not enforced, and no decision is recorded

- **Rows:** RFC9180-5.1.2-b, RFC9180-5.1.4-a, RFC9180-9.5-a. Class: misuse resistance.
  Owner decision needed: yes.
- **Evidence:** RFC 9180 says three times "The PSK MUST have at least 32 bytes of entropy and
  SHOULD be of length Nh bytes or longer." All three languages enforce 32 bytes
  (`src/hpke/nc_hpke.c:949`, `src_rust/nc_hpke/src/lib.rs:1345`,
  `src_python/newciphers/hpke/core.py:650-651`, constant `include/nc_hpke.h:125`) and nothing
  more, so a 32-byte PSK is accepted with HKDF-SHA384 (Nh = 48), HKDF-SHA512 (Nh = 64) and the
  64-byte one-stage KDFs. The header and README mention the recommendation
  (`include/nc_hpke.h:122-124`, `src/hpke/README.md:185-189`) but do not say that the library
  deliberately does not enforce it, or why.
- **Fact for the decision:** the official RFC 9180 vectors use a 32-byte PSK with HKDF-SHA512
  (16 of the 32 PSK-mode vectors in `tests/kat/hpke/rfc9180_cfrg.txt` have `kdf_id = 3` and a
  32-byte `psk`). Enforcing Nh would therefore make the library refuse the RFC's own vectors.
- **Proposed action:** record the decision "Nh is not enforced: the RFC vectors use 32-byte PSKs
  with every KDF" in `src/hpke/README.md` ("Rules the library enforces") and the header comment,
  then change the three rows to `deviation recorded` with that reference.

### F2 The RECOMMENDED 64-byte limit of section 7.2.1 is neither applied nor recorded

- **Row:** RFC9180-7.2.1-g. Class: interoperability. Owner decision needed: yes.
- **Evidence:** "The RECOMMENDED limit for these values is 64 bytes. This would enable
  interoperability with implementations that statically allocate memory for these inputs"
  (psk, psk_id, info, exporter_context, ikm). The library applies only the hash input limits
  (`src/hpke/nc_hpke.c:953-955`, `src_rust/nc_hpke/src/lib.rs:1355-1359`,
  `src_python/newciphers/hpke/core.py:656-658`; one-stage KDFs 65535 bytes) and its tests
  accept `info` of 70000 bytes (`tests/test_hpke.c:793`). No document mentions the 64-byte
  recommendation.
- **Proposed action:** record the decision in `src/hpke/README.md`: longer values are accepted
  because the recommendation concerns interoperability with constrained peers, which is the
  application's choice of values; or enforce 64 bytes, which would refuse inputs other RFC 9180
  implementations accept. The first is the smaller change.

### F3 The SHA-256 input limits differ between the ports and have no negative test

- **Row:** RFC9180-7.2.1-c. Classes: parity, coverage. Owner decision needed: no (a fix is
  proposed).
- **Parity:** the limit for `ikm` (2^61 - 84 bytes for the SHA-256 DHKEMs) is checked in C in
  `nc_hpke_derive_key_pair` (`src/hpke/nc_hpke.c:844`) and `nc_hpke_setup_sender_derand`
  (`:1085`), not in `dhkem_derive`, so the building block `nc_hpke_kem_encap_derand`
  (`src/hpke/nc_hpke.c:882-896`) accepts a longer `ikmE`; `nc_hash` does not refuse it either
  (`src/hash/nc_hash.c:331-334` only counts the length). Rust has the same shape
  (`src_rust/nc_hpke/src/lib.rs:1245`, `:1713`, `kem_encap_derand` at `:1283-1305`). Python
  checks the limit in `_dhkem_derive` (`src_python/newciphers/hpke/core.py:405`), so
  `hpke_kem_encap_derand` refuses. A caller would need an `ikmE` of more than 2 EiB, so the
  difference cannot be reached on real machines; it is listed because the three ports should
  give the same verdict for the same input.
- **Coverage:** no test in any language passes a length above a table 4 limit. In C this is
  testable without memory: every limit is compared before a byte of the input is read
  (`src/hpke/nc_hpke.c:843-844`, `:953-955`, `:1085`, `:1259`), so a call with a short buffer and
  a length of 2^61 is refused before the buffer is touched. In Rust and Python a slice or
  `bytes` object of that size cannot be made, so there is nothing to test there.
- **Proposed action:** move the C and Rust checks of `ikm` into `dhkem_derive` (one line each,
  as in Python) and add C tests for psk, psk_id, info, exporter_context and ikm at limit and
  limit + 1 for HKDF-SHA256 on 64-bit targets. Not done in this pull request (library code).

### F4 Two duties of the caller are not documented

- **Rows:** RFC9180-9.2.3-a, RFC9180-9.7.1-c. Class: documentation. Owner decision needed: no.
- **Evidence:** section 9.2.3: "An ikm input to DeriveKeyPair() (Section 7.1.3) MUST NOT be reused
  elsewhere, in particular not with DeriveKeyPair() of a different KEM." The header, the README
  and the two port docstrings say where `ikm` must come from (`include/nc_hpke.h:155-158`,
  `src/hpke/README.md:204-205`, `src_rust/nc_hpke/src/lib.rs:1239-1243`,
  `src_python/newciphers/hpke/core.py:570-576`), not that it must not be reused. Section 9.7.1:
  "Whatever information is used to determine the ordering of HPKE-encrypted messages SHOULD be
  included in the associated data"; the ordering rule is documented
  (`include/nc_hpke.h:259-261`, `src/hpke/README.md:177-178`), this advice is not.
- **Proposed action:** one sentence each in `include/nc_hpke.h` (DeriveKeyPair and
  context_open comments) and `src/hpke/README.md`, which the port READMEs refer to
  (`src_rust/nc_hpke/README.md:19`, `src_python/newciphers/hpke/README.md:19`).

### F5 Rust applies the SHA-256 ikm limit also to the ML-KEM and hybrid KEMs

- **Outside the table:** the rule comes from RFC 9180 table 4, which concerns the DHKEMs with
  HKDF-SHA256; the ML-KEM and hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05, not
  audited here). Class: parity. Owner decision needed: no.
- **Evidence:** `derive_key_pair` refuses `ikm` longer than 2^61 - 84 bytes when `k.hash` is
  SHA-256 (`src_rust/nc_hpke/src/lib.rs:1245`), and the KEM table gives SHA-256 also to the six
  post-quantum KEMs (`src_rust/nc_hpke/src/lib.rs:308`, `:321`, `:334`, `:348`, `:361`,
  `:374`). In C those entries have no hash (`src/hpke/nc_hpke.c:40-46`, hash 0) and the check at
  `src/hpke/nc_hpke.c:844` does not apply; Python checks only in `_dhkem_derive`
  (`src_python/newciphers/hpke/core.py:405`). Unreachable (2 EiB), a parity difference only.
- **Proposed action:** restrict the Rust check to `Kind::Dh`, as `setup_sender_inner` already
  does (`src_rust/nc_hpke/src/lib.rs:1713`), when F3 is fixed.

## Not checked

- Nothing was built or run for this matrix; every verdict is by reading the cited lines. The
  tests cited were not run for it (they are part of the normal C, Rust and Python suites).
- The post-quantum specifications (draft-ietf-hpke-pq-05, draft-ietf-hpke-hpke-05, RFC 9861) and
  the requirements they add or change for the ML-KEM and hybrid KEMs and the one-stage KDFs.
- RFC 7748, SP 800-56A and SEC 1, to which section 7.1.4 delegates the details of validation:
  the rows cite the validation code of `nc_x25519` and `nc_ecdh` and its tests, not an audit of
  those modules against their own specifications.
- The OpenSSL provider and the rustls provider, which use `nc_hpke` only indirectly.
- Whether the reading of a sentence is the one the authors meant: the matrix makes the reading
  visible (Party, Limit, notes), it does not validate it.

<!-- anchors v1
include/nc_hpke.h:122-124 9cb7fd6ee4d38898 8ea6473ab16f484f
include/nc_hpke.h:125 cb2adf0d83d86e21 32191137f936c410
include/nc_hpke.h:155-158 52c9c7af735e2424 ba084592fc129fd4
include/nc_hpke.h:216-219 068b786216e35a09 931fefede31d176f
include/nc_hpke.h:248-249 117fee001d2f1ced 7d17391ad4e55cea
include/nc_hpke.h:259-261 199c83d83ba5a25f bb15306f9a3249fe
include/nc_hpke.h:307-309 2e3c0b7cab1832b6 7d5a355c29a6ca2b
include/nc_hpke.h:34-37 de1e959dc1256ada c93f70f5ce534a78
include/nc_hpke.h:9-11 e6284c16893ea28e c55d923e812f208b
src/ecdh/ecdh_curve.inc:340 1a6c2b2f5123f4c0 c173f569d6757e34
src/ecdh/ecdh_curve.inc:413 314dcd7c6ce8bcb8 4f0eabfb48db8fe1
src/ecdh/ecdh_curve.inc:430-433 50f34ed8ed54814b 4ddc9c9f33a2d2f4
src/ecdh/ecdh_curve.inc:437-440 919cdc943bb9b48f 29c2e8691b14907f
src/hash/nc_hash.c:331-334 d3a377ed4f1c7b77 8511aac2a807d77f
src/hpke/README.md:126-140 00e20580ce88a816 178cbe7076a160d0
src/hpke/README.md:166-170 d571e4493cbedb4c 77974adfbbc34037
src/hpke/README.md:177-178 7a1bb5e7053dd5ae a530c0157d1cb3a7
src/hpke/README.md:185-189 9d0d10377273da09 7429f90e3cdc5097
src/hpke/README.md:204-205 02b8d46e9900e767 c4ac5bb1fe48a407
src/hpke/README.md:23 df8d759fc6fee962 96f4fba6fb7220ee
src/hpke/README.md:231-233 75a1b6e7d034e24a f1782d6e96b98377
src/hpke/README.md:35-38 4b7c7413db9e92f7 ebddbc5f4e904936
src/hpke/nc_hpke.c:100 04c313e0f459d9ec 1ceb8ab2ea1d619f
src/hpke/nc_hpke.c:1077-1078 aaee92ef095fb33e f1083f5feaaa5556
src/hpke/nc_hpke.c:1085 df5a8a04289f4bdb e6fe12045f569b48
src/hpke/nc_hpke.c:1088 750c03c94a576f0d 838a216be3286b03
src/hpke/nc_hpke.c:1187 6b666074b6bdb71b 470fcd8306260191
src/hpke/nc_hpke.c:1189 bb96065d7e5999bd d6958eaca9343dee
src/hpke/nc_hpke.c:1217 af6357f7780d335f baa945e61a6f9043
src/hpke/nc_hpke.c:1219 bb96065d7e5999bd f917a3f7b915347d
src/hpke/nc_hpke.c:1220 ea8406b62d002ace 5661d2521111a40a
src/hpke/nc_hpke.c:1234 4704a0cab7779019 2b775be78fb771f5
src/hpke/nc_hpke.c:1258 812e2ac804ce0aa3 24f3fa26891aa344
src/hpke/nc_hpke.c:1259 65052e0090ea2370 df1594ae9fbf1fa3
src/hpke/nc_hpke.c:127-131 a5e1f2342af01ae3 52b8b1e91b2ace84
src/hpke/nc_hpke.c:146-160 fab25ab45561044b eb9c60e7c6d19f1e
src/hpke/nc_hpke.c:197 61d23dafbd10e10f 8f3e323645e51a3a
src/hpke/nc_hpke.c:37-39 44e3b783e48ee350 b89128ff0588f7c7
src/hpke/nc_hpke.c:40-46 33c3800ca0b21dc2 2837873059b9e1c5
src/hpke/nc_hpke.c:420-421 2de9cf12e8bb2433 5be46e6c6cf5fd0e
src/hpke/nc_hpke.c:438 d819e0019b9147ce 171e45d4e8505df7
src/hpke/nc_hpke.c:521 06ea4f954db5b66b fda4a0f88db78f07
src/hpke/nc_hpke.c:525 f1058daaadcc8074 d385abdc1feedd25
src/hpke/nc_hpke.c:533 be5b0f34b7efe841 adb511606ff75e06
src/hpke/nc_hpke.c:537-538 8b0ff4ed46d663c1 5531d4b2bceb514b
src/hpke/nc_hpke.c:537-551 644b92595f0073d9 6bd4d10d95e8d595
src/hpke/nc_hpke.c:547 2a7bb64340285b84 54a3e42e90abcc5c
src/hpke/nc_hpke.c:592 48d958d70a15c9d7 bbb986e9d7363622
src/hpke/nc_hpke.c:611 428a9891e9a210f8 b08fafdd7e70ef86
src/hpke/nc_hpke.c:614 ab6daab2ce9b017a 87c971909b9d6bf6
src/hpke/nc_hpke.c:643 f1058daaadcc8074 c3fcdb9e12933f14
src/hpke/nc_hpke.c:808-809 0161900485660bae c3d2efbf18fa673e
src/hpke/nc_hpke.c:824-825 2f4446aa17cb9049 63221f5c0a23c968
src/hpke/nc_hpke.c:843-844 274216a9cd6b5a76 0e0abeb058e12107
src/hpke/nc_hpke.c:844 b1322290e80896c3 073e1fcc6662cc10
src/hpke/nc_hpke.c:882-896 636e429585bc28b2 0a6e4d5924ce4703
src/hpke/nc_hpke.c:946 7db060ac4dd9110c 045ed584d08a9acb
src/hpke/nc_hpke.c:947 a8d6854a10ef090d 33c622b3e1490087
src/hpke/nc_hpke.c:948 4cd156b7fc4b5931 bf97e121f3058bbf
src/hpke/nc_hpke.c:949 7e40e52a51d21c5e 60e6295ee620936b
src/hpke/nc_hpke.c:953-955 102d2754c6e87d50 4431f3182266dcf4
src_python/newciphers/ecdh/core.py:231 b2fca13a2358d457 51cd9934cdccf477
src_python/newciphers/ecdh/core.py:59 ec4a1b8c152343fc 3996862342b8ba73
src_python/newciphers/hpke/README.md:19 4944e9e3191c0c67 3bf3a43613130fb9
src_python/newciphers/hpke/README.md:33 3411da2edee665c4 b519a989b067805c
src_python/newciphers/hpke/README.md:33-37 0f8b6d2758bb6a71 3a5fdb266f19ac5d
src_python/newciphers/hpke/README.md:59-61 a19de60bf9ecf7e4 197e34a4871cb3e2
src_python/newciphers/hpke/core.py:110-111 8fdcf86c12b768dd 00eb02a00364a0bc
src_python/newciphers/hpke/core.py:171-175 05ddb073f8a63b95 8b734a944364040d
src_python/newciphers/hpke/core.py:233-234 7bdf88ed5d8af2bc d7d77a52fbb5e6d8
src_python/newciphers/hpke/core.py:281 4ad3197192f65bf8 56e4755f637c360e
src_python/newciphers/hpke/core.py:403 d7423c6fed38fe8e d54eb3ff4ddd1767
src_python/newciphers/hpke/core.py:405 015a4ccb8e5bc629 fee86be3f2d54fed
src_python/newciphers/hpke/core.py:407 83a92155f61e3971 d51785d494ae7582
src_python/newciphers/hpke/core.py:409 d324ec2de8f613b5 84c6309d0df2877b
src_python/newciphers/hpke/core.py:411 6c1577cebd9dc828 32c1fa91551f55fc
src_python/newciphers/hpke/core.py:411-418 c92917e81b5e2687 9c1eb5fd630d569c
src_python/newciphers/hpke/core.py:415 6f19c3e5c30e7e6f ad35f1c44b9ca834
src_python/newciphers/hpke/core.py:418 7c69dcd96661f9b5 6b9e5e86b369a37b
src_python/newciphers/hpke/core.py:428 db75971ab39bf57b 0f6e924fb8d0db9a
src_python/newciphers/hpke/core.py:437 15cdcc7d1f74abe2 552ccf8162c250b6
src_python/newciphers/hpke/core.py:440 77aef7122673bd9d 12069f59f4d72e8d
src_python/newciphers/hpke/core.py:476 d7423c6fed38fe8e 3b1f080dd05e323b
src_python/newciphers/hpke/core.py:541 5400ca3aa94711a3 eb3cfde3d6e2e4c9
src_python/newciphers/hpke/core.py:559 da40397cf633df7d 6cfffcc4cb218f72
src_python/newciphers/hpke/core.py:564-567 86cb0b09f4c5ab81 9089cf68897571e3
src_python/newciphers/hpke/core.py:570-576 4228fcf281bae375 f070795c275b5fe6
src_python/newciphers/hpke/core.py:646-647 260d1f40541f109b 4c4ba662f9398a5c
src_python/newciphers/hpke/core.py:648-649 cd3a4134ff7de333 068036a76c50f8d1
src_python/newciphers/hpke/core.py:650-651 b5824f569f437b8b 00bac91f35bbb099
src_python/newciphers/hpke/core.py:656-658 80a4b288f04b5ca3 5e135d684b4a6c43
src_python/newciphers/hpke/core.py:705-706 ac9ca8413b0e1c0e 6e9f7c10dc0a6907
src_python/newciphers/hpke/core.py:709-710 550a87b235ee96f7 a389db66eac19897
src_python/newciphers/hpke/core.py:727-728 95f1abb66781d56f a8fdb4db7d260b63
src_python/newciphers/hpke/core.py:737-738 4d0081562bfee7b0 3081eee04b54ddc8
src_python/newciphers/hpke/core.py:751 d8d0a4b80e35edd9 c7dcb5e119274bc2
src_python/newciphers/hpke/core.py:763-764 af3a4537465a4a07 590da57d25b3f7d3
src_python/newciphers/hpke/core.py:808-810 bed7c1fae012129a bed52190fb50c733
src_python/newciphers/hpke/core.py:823 95ab525e06d9c095 7a47dc7da3cc7b27
src_python/newciphers/hpke/core.py:837-838 ecbbdd3c2b6d29af 78ef84a0e0c5dfda
src_python/newciphers/hpke/core.py:92 3325c896da62be10 1e0df88530e423ca
src_python/tests/test_hpke.py:199 b46ffdd28b0fd31f 3b783fd998710308
src_python/tests/test_hpke.py:244-246 1b8816bb4da44131 f0e29ef65b113216
src_python/tests/test_hpke.py:347 75f57aa0279be04c 2db3d2d691db9455
src_python/tests/test_hpke.py:498 eaf8dcc7bb86cc10 98cb7d71a0a4135c
src_python/tests/test_hpke.py:499 a72176af0b1762da 6eb12b77a438e16c
src_python/tests/test_hpke.py:500-502 d29cb86580c9e48e 8f95b5736267cbea
src_python/tests/test_hpke.py:503 6ab1293c4b65d1d9 588696c11e8691f5
src_python/tests/test_hpke.py:522-523 af984de5a392bf3b c70eb81b6f94a517
src_python/tests/test_hpke.py:526 ced4db492c50f646 5cc7f5b958d1bf15
src_python/tests/test_hpke.py:528 fd356c38baf5e463 74cf189f830caf3e
src_python/tests/test_hpke.py:532-534 3e9bc7517dd76a17 2886b53d0dd901d4
src_python/tests/test_hpke.py:544-546 fe4e0f5efb3d82ba bdd59546aa60f883
src_python/tests/test_hpke.py:571-575 17ac4b41738bbd09 1cb308680cc91978
src_python/tests/test_hpke.py:579 9bfc608f0aae4b64 e067f63b990811fa
src_python/tests/test_hpke.py:579-581 68d6563f2c65c9ee c435f21f061872a5
src_python/tests/test_hpke.py:579-584 5ecd92182104909b c82aece7ec40642c
src_python/tests/test_hpke.py:586-588 46a1bffff8d656e8 242479ba10f98650
src_rust/nc_ecdh/src/curve.rs:268 f357ab4a83444d68 125face432748f0f
src_rust/nc_ecdh/src/curve.rs:394-398 fe4e7564caf3eb85 b2826ca61acfef42
src_rust/nc_hpke/README.md:19 2cde4d0007ae6b8e 524fb8966366eb0d
src_rust/nc_hpke/README.md:44 023a86cc3100747e 5e05a722208a7953
src_rust/nc_hpke/src/lib.rs:1024 afe989b59ada2597 a01712f6aa60728f
src_rust/nc_hpke/src/lib.rs:1044 da663454107ad2b3 de6c7c47ec4abd2e
src_rust/nc_hpke/src/lib.rs:1049 6486c8e999a9febb d16fdff0b77d04f4
src_rust/nc_hpke/src/lib.rs:1069 7e160c018ddf60fb 9fd7869a3628aabf
src_rust/nc_hpke/src/lib.rs:1226 268b77b55b060b80 76949df96ea00930
src_rust/nc_hpke/src/lib.rs:1233-1235 b26c1feb9df41378 4942098a68da5252
src_rust/nc_hpke/src/lib.rs:1239-1243 2155b951d53f4217 b4fc466d9fb47a6e
src_rust/nc_hpke/src/lib.rs:1245 e7e7ff4dd2e637f0 b4105553896f7999
src_rust/nc_hpke/src/lib.rs:1283-1305 73c0a851166ce127 b658cb3bf89f0b30
src_rust/nc_hpke/src/lib.rs:1342 a916fe47bd9842ce a752cab6212e662b
src_rust/nc_hpke/src/lib.rs:1345 520e28d8f35c380d f8e21e97038adf22
src_rust/nc_hpke/src/lib.rs:1355-1359 66767baa7128d5d1 c6d8470cbaea7e18
src_rust/nc_hpke/src/lib.rs:1571 f3d535972ec73c71 86688ed1adb81dfa
src_rust/nc_hpke/src/lib.rs:1577 c12d2f5e131fb5ef 708f1af50204c6aa
src_rust/nc_hpke/src/lib.rs:1593-1595 2cf09c2ebec8c95b f72cba7d4f727fcd
src_rust/nc_hpke/src/lib.rs:1597 3f7f6fa17fc1c263 4473c5b524a8ce88
src_rust/nc_hpke/src/lib.rs:1603 c12d2f5e131fb5ef 708f1af50204c6aa
src_rust/nc_hpke/src/lib.rs:1606 31979890f57d8834 94a616662c6357fa
src_rust/nc_hpke/src/lib.rs:1617-1618 ab3b700d7299dc44 a0faba18552809b5
src_rust/nc_hpke/src/lib.rs:1631 4a05155648c231bb ca100399c58d52f1
src_rust/nc_hpke/src/lib.rs:1632 8be73ccda496cb03 bea851f945cad433
src_rust/nc_hpke/src/lib.rs:1685-1687 89f78a2b5aba13ce 17ed9f9928402c89
src_rust/nc_hpke/src/lib.rs:1713 4bcb1df37f6b6919 bc85170c930d96f9
src_rust/nc_hpke/src/lib.rs:1720 9850c94ca246b9c7 f83a480b898e09a5
src_rust/nc_hpke/src/lib.rs:1750-1751 5649b004c3125581 01709840a940307c
src_rust/nc_hpke/src/lib.rs:1991 d1bbe37ebf042d8b eb4181cffbebc46f
src_rust/nc_hpke/src/lib.rs:1993 cdeab2ffdb4a27db 884bcdae3ca32fa0
src_rust/nc_hpke/src/lib.rs:308 8def622396eb50f9 815cb1e96c8e503f
src_rust/nc_hpke/src/lib.rs:476-477 a3d97010073e8932 4b9a4e0b33469494
src_rust/nc_hpke/src/lib.rs:511-520 46712b2a490b4ea5 7ad183a57a1e0899
src_rust/nc_hpke/src/lib.rs:531-535 6f0b302736433dd3 9e946935f0d41cd3
src_rust/nc_hpke/src/lib.rs:572 f03bc6bc459b4f9e 4fb6867fc50a3aef
src_rust/nc_hpke/src/lib.rs:828-829 c6f940b3c73f1446 fff94c22da2ed1f2
src_rust/nc_hpke/src/lib.rs:843-844 7331e9e7727695c2 0cf807a11ae4ec75
src_rust/nc_hpke/src/lib.rs:938 7e160c018ddf60fb 5ffa15746f660315
src_rust/nc_hpke/src/lib.rs:946 efefc1f5ba76af66 1b2fb291d65be044
src_rust/nc_hpke/src/lib.rs:948 35c98484a85962cb 3d7c5614b98a1930
src_rust/nc_hpke/src/lib.rs:952 8a55e6aa3b873d0f ecf87e46c4273c4a
src_rust/nc_hpke/src/lib.rs:952-966 32b365b9a54451f6 26fe1f3ee607515f
src_rust/nc_hpke/src/lib.rs:962 6191060027f7dcf5 038102891f0fb9ca
src_rust/nc_hpke/src/lib.rs:966 78c9fe0a659f2386 422468f7c0d09ca5
src_rust/nc_hpke/tests/kat.rs:1030 61f79fad6f41ab18 2402a0b3d466aa79
src_rust/nc_hpke/tests/kat.rs:236 f03367118be9c481 975906e2d1206b0a
src_rust/nc_hpke/tests/kat.rs:355 d8b32e7573fc530f c74e5d304026137c
src_rust/nc_hpke/tests/kat.rs:361 d8b32e7573fc530f 34f65a4ecff5d9d4
src_rust/nc_hpke/tests/kat.rs:693-697 bbe345b2b850c1f0 a98b314ab14cbd78
src_rust/nc_hpke/tests/kat.rs:698-702 f3d537e5364de466 39c9d043e081c7fb
src_rust/nc_hpke/tests/kat.rs:703-714 85e3d9088e5d8ecb 36b8c8cfb66b448a
src_rust/nc_hpke/tests/kat.rs:716-720 49b932602ece7ad0 f12c588f9d6f9864
src_rust/nc_hpke/tests/kat.rs:764-768 e7dbd884b67453e1 ed99212447883382
src_rust/nc_hpke/tests/kat.rs:772 f1736dae7fa963d5 8dc6ec9c46d05048
src_rust/nc_hpke/tests/kat.rs:774 e4106b80206a0976 88d6459b61af1024
src_rust/nc_hpke/tests/kat.rs:778-781 1be7474a96dc00e8 ce63463b70ea0464
src_rust/nc_hpke/tests/kat.rs:859-869 2de47d993cdca06c b21836b9f17d3757
src_rust/nc_hpke/tests/kat.rs:877 8b1276e4431a6021 7b71d617ae42cb13
src_rust/nc_hpke/tests/kat.rs:877-882 aaddd6e83e8badf7 c2c24a2d40b51825
src_rust/nc_hpke/tests/kat.rs:877-891 5428d3379c8ea04d 95659c1ec4f40792
src_rust/nc_hpke/tests/kat.rs:893-901 9111827f39f1698c 8b6880d8f2a234a2
tests/test_hpke.c:1005 6114f03eb213d6f0 9075c4f1f2fa79ce
tests/test_hpke.c:1019 ad466e268634ac6a 44c94dbaf6e85153
tests/test_hpke.c:1043 6114f03eb213d6f0 5345dbce637d32a9
tests/test_hpke.c:1505 2e14e15e8aa28e1e 5fc8642b35001ecc
tests/test_hpke.c:491 74cdb241165f4a3b 1ffae82eb49450b9
tests/test_hpke.c:496 daa148be41cfcaee 240c99665687ead2
tests/test_hpke.c:575-576 a0edc4cb420969c7 08e7e884dc3bf76f
tests/test_hpke.c:759 7850296e2870c7ef 15ac2464b3d14a39
tests/test_hpke.c:761 4d44065fae4bad6f f53addfa9a1cedcd
tests/test_hpke.c:763 fe330e2a1290c6c8 735cb1942b7b6b59
tests/test_hpke.c:765 d109dfb2a189e1ec 0f07a3cdc6d0d8bf
tests/test_hpke.c:768 cf833dff2641bbc8 13338e5eb1f225bc
tests/test_hpke.c:770 5e19b9a04f0fd217 a1307e1f87365ca0
tests/test_hpke.c:793 d8779218f5991712 5cdcdf061b612ec6
tests/test_hpke.c:795 ef858f1b98687cdf b1446103e2022684
tests/test_hpke.c:798 cc1bae22848d288a 128590b1d01afec3
tests/test_hpke.c:804 cbb8b4b9aa7bb362 ba8dab74873c2c7d
tests/test_hpke.c:806 f4cf90e922399fc4 3a75fbb748fa5f12
tests/test_hpke.c:812-814 c1a345e5e6bcbe55 6be05f601c7e9fcb
tests/test_hpke.c:827-833 c2a117bd28d3ba30 da9c12016262fa09
tests/test_hpke.c:886-892 e1f05e577a61469e 55e7e7f3ea258178
tests/test_hpke.c:903 de27040d7d1d681f 50b855a6787d200a
tests/test_hpke.c:903-905 747f15396a24c17f 8acc25a08836ca6e
tests/test_hpke.c:903-913 588950359f8a6d9a cd94a3fbb4a80b98
tests/test_hpke.c:915 beaae4c0ab1011f6 809cbbedd373b977
tests/test_hpke.c:918 c1b8bb7129831431 6d696391c21210f2
-->
