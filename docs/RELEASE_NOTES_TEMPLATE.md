> [!WARNING]
> **Pre-release. Know what you are deploying.**
> Of the post-quantum and new symmetric schemes in this library, only four are final NIST
> standards: **ML-KEM** (FIPS 203), **ML-DSA** (FIPS 204), **SLH-DSA** (FIPS 205) and
> **Ascon** (SP 800-232). The other schemes of that kind are candidates or follow pre-drafts,
> and can still change or be broken.
> The classical primitives (SHA-2, SHA-3, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305, AES key
> wrap, X25519, ECDH on P-256 and P-384) follow final standards and RFCs; X25519 and ECDH are
> not post-quantum and are in the library as the classical halves of the hybrids. There is no
> classical signature scheme (no RSA, ECDSA or Ed25519).
> X-Wing and HPKE with post-quantum KEMs follow Internet-Drafts and are provisional.
> The code has had no independent external security audit.
>
> What is verified, what is not, and what cannot be fixed:
> [`LIMITATIONS.md`](https://github.com/{{REPO}}/blob/{{TAG}}/LIMITATIONS.md)

## Status of the schemes in {{TAG}}

| Status | Schemes |
|---|---|
| Final standard | ML-KEM, ML-DSA, SLH-DSA, Ascon |
| Selected by NIST, standard not published | HQC |
| Round-3 signature candidates | FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH, SQIsign |
| Pre-drafts and experiments | Rijndael-256, wGCM, Accordion (HCTR2, CHCTR2, HCTR2 over Rijndael-256) |
| Classical primitives, final standards and RFCs | SHA-2 and SHA-3 with SHAKE (FIPS 180-4, FIPS 202), HMAC (FIPS 198-1), HKDF (RFC 5869), AES-GCM (SP 800-38D), ChaCha20-Poly1305 (RFC 8439), AES key wrap KW and KWP (SP 800-38F), X25519 (RFC 7748), ECDH on P-256 and P-384 (SP 800-56A Rev. 3). X25519 and ECDH are **not post-quantum**; they are the classical halves of the hybrids and the DHKEMs of plain HPKE |
| Published RFCs built on the above | HPKE in its base form with the DHKEMs over P-256, P-384 and X25519 (RFC 9180, without DHKEM(P-521) and DHKEM(X448); not post-quantum); the hybrid TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (RFC 10024; building blocks for a TLS stack, not general KEMs); key encodings for ML-KEM, ML-DSA, SLH-DSA and X25519 (RFC 9935, RFC 9881, RFC 9909, RFC 8410) |
| Follows an Internet-Draft (**provisional**) | X-Wing (draft-connolly-cfrg-xwing-kem-11); HPKE with ML-KEM, with the hybrid KEMs and with the one-stage KDFs (draft-ietf-hpke-pq-05 and the drafts it builds on); ML-DSA in the TLS 1.3 handshake as used by the rustls integration (draft-ietf-tls-mldsa-06) |
| Formats of this library, no standard | The raw key container and the wrapped-key container of `nc_keys`, the key hierarchy labels. No other software reads them |

The TLS integrations (`integrations/openssl-provider`, `integrations/rustls`) are used from the
source code of this tag; they are not part of the archives.

## Downloads

| File | Content |
|---|---|
| `libnewciphers-{{VERSION}}-<platform>.zip` / `.tar.gz` | C libraries: one static library per scheme, the shared library with all schemes, the headers, the CMake package (`find_package(newciphers)`) |
| `newciphers_native-{{VERSION}}-<platform>.zip` | The shared library of the Python native backend. Set `NEWCIPHERS_NATIVE_LIB` to the library file, or copy it into `src_python/newciphers/_native/lib/` |
| `libnewciphers-{{VERSION}}-<platform>.buildinfo.txt` | Build record of the platform: compiler, target, and which tests ran on its binaries |
| `SHA256SUMS.txt` | SHA-256 checksums of all files above |

Platforms: `linux-x86_64`, `linux-arm64` (glibc 2.28 or newer), `windows-x86_64`,
`windows-arm64` (Windows 10 or newer, Universal C run time), `macos-x86_64`, `macos-arm64`
(macOS 11 or newer). All six are built by `tools/release/build.sh` with the same pinned
compiler, zig 0.17.1 (clang 22.1.8), with the default options. The Windows libraries follow the
MinGW conventions (`libnc_*.a`, `libnewciphers.dll`, `libnewciphers.dll.a`); MSVC is not supported.

Were the binaries of a platform executed before publication? A platform whose line says
"not run" was built and checked statically only (file format, architecture, exported symbols,
dependencies), and nothing in it has ever been executed:

| Platform | C test suite | Python native-backend tests |
|---|---|---|
{{TESTED_TABLE}}

The constant-time evidence in `docs/CT_EVIDENCE.md` was gathered with other compilers than the
one that built these binaries; see "Release binaries" in `LIMITATIONS.md`.

Check a download before using it:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
```

The Rust port and the pure-Python port are used from the source code of this tag.

## Licences

The code written for libnewciphers is under the MIT licence. The scheme implementations keep
the licence of the code they are based on. Every archive contains all of them: `LICENSE`,
`THIRD_PARTY_LICENSES.txt` and one directory per scheme, under `share/licenses/newciphers/`
in the C archives and under `licenses/` in the Python archives.

## Behaviour changes since v0.1.0

Remove an entry once a release that contains it is published.

- **HPKE, DeriveKeyPair of the DHKEMs (P-256, P-384, X25519):** an `ikm` shorter than Nsk (32,
  48, 32 bytes) is now refused with `NC_HPKE_ERR_FAIL` (`HpkeError::Fail`, `ERR_FAIL`), in C,
  Rust and Python. The same applies to `ikmE` of `nc_hpke_setup_sender_derand` and
  `nc_hpke_kem_encap_derand`. Before, every length was accepted, also zero. RFC 9180 section
  7.1.3 recommends this length; the library now enforces it. Callers that derive keys from a
  shorter input get an error; keys derived from Nsk bytes or more are unchanged.

## Changes
