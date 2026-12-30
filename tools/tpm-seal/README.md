# tpm-seal: a TPM 2.0 holds the key-encryption key of `nc_keys`

`tpm-seal` seals a 32-byte key-encryption key (KEK) in a TPM 2.0 under a storage key and a
PCR policy, unseals it when needed, and uses it with the AES-256-KWP container of `nc_keys`
(`nc_keys_wrap` / `nc_keys_unwrap`). It is the TPM row of the table "Storage back ends" in
[`src/keys/README.md`](../../src/keys/README.md), as a separate program.

**It is optional and not part of the library.** The library has no TPM access, and that stays
so (README, "What the library covers"): `tpm-seal` is its own CMake project, it is not built
by default, and nothing of the library, the OpenSSL provider or the Rust and Python ports
links tpm2-tss. It uses the tpm2-tss Enhanced System API (ESAPI).

| | |
|---|---|
| Linux | built and tested in CI against swtpm (workflow `tpm-seal`); the device `/dev/tpmrm0` (the kernel's resource manager) is the default interface |
| Windows | **untested.** The code has the TBS interface (`--tcti tbs`, the default there), but no build was made: see [Windows](#windows) |
| real TPMs | not tested by this project; no test uses the TPM of a build machine |

## Contents

- [Build](#build)
- [Use](#use)
- [What is protected by what](#what-is-protected-by-what)
- [Design](#design)
- [Limits](#limits)
- [File format](#file-format)
- [Tests](#tests)
- [Pinned upstreams](#pinned-upstreams)
- [Windows](#windows)

## Build

Needs tpm2-tss (libraries `tss2-esys`, `tss2-mu`, `tss2-rc`, `tss2-tcti-device`,
`tss2-tcti-swtpm`, `tss2-tcti-mssim`; tested with 4.2.3, built with its OpenSSL backend),
pkg-config, CMake 3.16 and a C11 compiler. The libnewciphers part (`nc_keys`, its envelope
layer and `nc_hash`) is built from the source tree the tool lives in.

```sh
cmake -S tools/tpm-seal -B build-tpm-seal          # PKG_CONFIG_PATH=<prefix>/lib/pkgconfig for another tpm2-tss
cmake --build build-tpm-seal -j 2
```

`-DTPMSEAL_BUILD_TESTS=ON` also builds `tpm-seal-testhelper`, which only talks to simulators.

## Use

```sh
# Seal a new KEK to the current values of PCRs 0, 2, 4 and 7 of the SHA-256 bank.
tpm-seal seal --pcrs sha256:0,2,4,7 --out kek.tpm [--auth-file auth.txt]

# Is it still unsealable (same PCR values, same TPM)? Prints nothing secret.
tpm-seal check --sealed kek.tpm [--auth-file auth.txt]

# Wrap a PKCS#8 private key (DER) or any octets (--form opaque) into an nc_keys container.
tpm-seal wrap --sealed kek.tpm --in key.der --out key.wrapped [--form pkcs8|opaque] \
              [--key-id <text>] [--kek-id <text>] [--auth-file auth.txt]

# And back.
tpm-seal unwrap --sealed kek.tpm --in key.wrapped --out key.der [--auth-file auth.txt]
```

Common options: `--tcti device[:<path>]` (Linux; default `device:/dev/tpmrm0`), `tbs`
(Windows; default there), `swtpm[:<conf>]` and `mssim[:<conf>]` (simulators; a warning is
printed); `--owner-auth-file <f>` if the owner hierarchy has an authorization value;
`seal --parent 0x81xxxxxx` to use a persistent storage key instead of the primary key of
template v1 (it must meet the [parent rules](#storage-parent), and its own authorization value
must be empty).

- **The PCR selection is required**; there is no default. Which PCRs make sense depends on the
  platform and on what must invalidate the KEK (PCR 7, Secure Boot policy, changes with a
  `db`/`dbx` update; PCRs 0 and 2, firmware and option ROMs, change with a firmware update;
  PCR 4, the boot manager, changes with a boot loader update). Every such change makes the
  KEK unsealable until it is sealed again: see [Limits](#limits). Banks: `sha256` (default
  choice in the examples), `sha384`, `sha512`; SHA-1 is refused (Not Allowed in the PC Client
  TPM Profile v1.06, Table 3). PCRs 0 .. 23.
- **Secrets are never taken from the command line.** Authorization values come from files,
  or standard input with `-`: the octets of the file, with one trailing `\n` or `\r\n`
  removed, 1 to 32 octets (the digest size of SHA-256, the name algorithm of the sealed
  object; a longer value is refused, it is not hashed or cut).
- **The KEK is never written and never printed**: not by `seal`, not by `check`. The tool
  writes nothing to standard output except for `--version` and `--help`.
- **Output files must not exist** (`O_CREAT | O_EXCL`, also `O_NOFOLLOW` on Linux) and are
  created with mode 0600, set on the descriptor before anything is written. On Windows the
  mode has no effect: the file gets the access control list its directory hands down. The
  unwrapped key is a secret in a file: that is the purpose of `unwrap`; put it where only the
  user can read it.
- `wrap --form pkcs8` (default) requires a PKCS#8 private key of an algorithm `nc_keys` knows
  (`nc_keys_pkcs8_decode`) and records the algorithm in the container; `--form opaque` takes
  any 1 octet to 16 MiB. The output is the binary `nc_keys` container, the same that
  `tools/keys/nc_keytool.py` reads (`inspect` shows its header without any key).
- Exit status 0 on success, 1 on any failure (message on standard error), 2 on a bad command
  line.

## What is protected by what

Read this before relying on the tool for data that must stay secret for decades.

- **The data's post-quantum protection comes from `nc_keys`, not from the TPM.** The data
  keys are wrapped with AES-256-KWP (SP 800-38F) under the 256-bit KEK; AES-256 is
  considered secure against a quantum computer. A container from `tpm-seal wrap` is an
  ordinary `nc_keys` KWP container.
- **The sealed blob at rest is protected by AES-256.** The TPM encrypts the private area of the
  sealed object with the symmetric key of its parent (AES-256-CFB, required here) and
  protects its integrity with an HMAC; the parent's seed never leaves the TPM. Whoever copies
  `kek.tpm` cannot read the KEK without that TPM.
- **The release path is classical (RSA/ECC), on today's TPMs.** The session that carries the
  KEK between the TPM and the program is salted with ECDH on the parent's P-384 key (or RSA
  OAEP for an RSA parent), and the session key protects the parameter encryption (AES-256-CFB)
  of the KEK. A future quantum computer that breaks P-384 could recover the session key, and
  with it the KEK, from a recording of that traffic: "harvest now, decrypt later" needs a
  capture of the bus between CPU and TPM (for a discrete TPM) or of the operating system's
  traffic to the TPM, made at the time the KEK was sealed or unsealed. **This is a classical
  algorithm used for storage and transport only**; it does not touch the data's own
  encryption.
- The TPM 2.0 Library Specification version 1.85 adds ML-KEM and ML-DSA (TCG announcement
  of 22 March 2026, "New spec implements PQC measures to mitigate quantum attacks",
  trustedcomputinggroup.org). A salt encapsulated with an ML-KEM storage key would remove
  the classical part of the release path. Whether v1.85 defines ML-KEM salted sessions in
  exactly that form was **not confirmed from the specification text** for this change (only
  the announcement and secondary sources were read); check Part 1 of v1.85 before relying on
  it. It is a follow-up, not implemented: no TPM that ships v1.85 and no tpm2-tss release that
  supports it were available to build and test against.

## Design

### Storage parent

Template v1 (the primary key created on every use; the TPM derives the same key from the owner
seed and the template each time, so nothing has to be persisted in the TPM):

| Field | Value | Why |
|---|---|---|
| type, curve | ECC, NIST P-384 | P-384 is Mandatory "as of Platform TPM Profile 1.04" (PTP v1.06, section 4.3, Table 4); RSA 3072 only "as of PTP version 1.05" (Table 3), and an RSA-3072 primary takes much longer to create. So P-384 is the more widely available strong choice. |
| symmetric | AES-256-CFB | PTP v1.06, Table 3, TPM_ALG_AES: "SHALL support 128- and 256-bit keys and TPM_ALG_CFB at a minimum ... AES 256 support is mandatory as of PTP 1.03" |
| nameAlg | SHA-256 | Mandatory in every PTP version; SHA-384 is optional on older TPMs |
| attributes | fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, restricted, decrypt | a storage key; empty authorization |
| scheme, kdf, unique | NULL, NULL, empty | |

Source of the PTP quotes: "TCG PC Client Platform TPM Profile Specification for TPM 2.0",
Version 1.06 (the document read for this change carries "Revision 12, 2/8/2024, Public
Review" in its footer; it was downloaded from the TCG page of the specification,
<https://trustedcomputinggroup.org/resource/pc-client-platform-tpm/>, file
`TCG-PC-Client-Platform-TPM-Profile-for-TPM-2.0-Version-1.06-Revision-32_5April24.pdf`).

**There is no fallback.** If the TPM cannot create this key (an older TPM without P-384, for
example), `seal` fails with the TPM's error and the hint that tpm-seal does not fall back to
weaker parameters; it never creates an AES-128 parent. The same rules hold for a persistent
parent (`--parent`) and are checked on its public area before anything is sealed: restricted
decryption key with fixedTPM and fixedParent, not a signing key; ECC P-384 or P-521, or RSA of
3072 bits or more; symmetric exactly AES-256-CFB; name algorithm SHA-256, SHA-384 or SHA-512.
The usual SRK (ECC P-256 or RSA-2048 with AES-128-CFB, as most systems provision it at
0x81000001) is refused.

The Name of the parent is stored in the sealed file. On every unseal the parent is opened (or
created) again, the same rules are checked, and its Name must equal the stored one; otherwise
the tool stops before any session is salted to it (another TPM, a `TPM2_Clear` since sealing,
another key at the persistent handle, or a substituted public key).

### Sealed object

`TPM2_Create` under the parent: type keyedHash, scheme NULL, name algorithm SHA-256,
attributes **fixedTPM, fixedParent, adminWithPolicy**, everything else CLEAR:

- `userWithAuth` CLEAR: the USER role (needed for `TPM2_Unseal`) can only be satisfied by the
  policy; the authorization value alone does not release the KEK.
- `adminWithPolicy` SET: the ADMIN role (for example `TPM2_ObjectChangeAuth`) needs the policy
  as well. The policy contains no command code for it, so the authorization value cannot be
  changed; seal again instead.
- `noDA` CLEAR: dictionary-attack protection is on; every wrong authorization value counts
  toward the TPM's lockout.
- `sensitiveDataOrigin` CLEAR: the data (the KEK) comes from the caller.
- `authPolicy` = `TPM2_PolicyPCR` over the selection given with `--pcrs`, and in addition
  `TPM2_PolicyAuthValue` if `--auth-file` was given (the authorization value enters the HMAC
  of the policy session; it is never sent itself).

The policy digest is computed by the tool from the PCR values (TPM 2.0 Library Part 3,
`TPM2_PolicyPCR` and `TPM2_PolicyAuthValue`), read with `TPM2_PCR_Read` through the salted
session with the audit attribute: the TPM puts an HMAC under the session key on the response
and ESAPI checks it, so a value changed in transit is detected. The same policy is then run in
a trial session, and the two digests must agree; otherwise nothing is sealed.

### Sessions

Every session that carries the KEK, or authorizes the parent, is **salted to the parent**
(ECDH on P-384; RSA-OAEP for an RSA parent), **unbound**, has **AES-256-CFB** as its symmetric
algorithm for parameter encryption, and SHA-256 as session hash:

| Command | Session | Attributes |
|---|---|---|
| `TPM2_PCR_Read` | salted HMAC session | audit (response HMAC) |
| `TPM2_Create` | the same session, authorizes the parent | decrypt (the first command parameter, `inSensitive` with the KEK and the authorization value, is encrypted) and encrypt |
| `TPM2_Load` | salted HMAC session | none needed: the private area is already encrypted |
| `TPM2_Unseal` | salted **policy** session | encrypt (the KEK in the response is encrypted). decrypt is not set because `TPM2_Unseal` has no command parameter to encrypt. |

Why salted to the parent and not bound: the salt is the only secret the program and the TPM
share before the session starts; salting to the storage parent means no additional key has to
be created or trusted. Binding would add the parent's authorization value, which is empty, and
so would add nothing.

`TPM2_CreatePrimary` cannot be salted to a parent that does not exist yet: it runs in an
unsalted HMAC session, so that a non-empty owner authorization (`--owner-auth-file`) is not
sent in clear. Its inputs and outputs contain no secret.

### The KEK

32 octets from `nc_randombytes` (the operating system's random generator through the
library), not from `TPM2_GetRandom`. In memory it lives in one stack buffer and in the
structures handed to ESAPI; each of them is wiped with `nc_memzero` on every path, also on
errors, and so are the authorization values, the plaintext key of `wrap` and `unwrap`, and the
`TPM2B_SENSITIVE_DATA` that ESAPI returns. The process sets `RLIMIT_CORE` to 0 and (Linux)
`PR_SET_DUMPABLE` to 0 before it reads any secret, and it fixes the tpm2-tss log level at
`error` (environment variable `TSS2_LOG`), because tpm2-tss logs session keys at the debug
level.

### Interfaces

Only the interfaces the user names are used; there is no search. In particular the tool never
falls back to a simulator on localhost (as the tpm2-tss TCTI loader's default list would):
a local process listening on the simulator port must not be able to pose as the TPM.

## Limits

- **tpm2-tss keeps copies of the KEK that this tool cannot wipe.** ESAPI 4.2.3 decrypts the
  response parameter into a stack array and writes the plaintext back into the System API's
  response buffer (`src/tss2-esys/esys_iutil.c`, function `iesys_decrypt_param`, lines 685 to
  711 of the release). Neither is wiped by tpm2-tss. The tool finalizes the ESAPI context right
  after use and exits; the copies live until that memory is reused. Core dumps are off (above).
- **The parent's public key is trusted on first use.** At seal time the tool salts to the key
  the TPM returns; an active attacker on the bus at that moment could substitute its own key
  and read the KEK. Later unseals compare the parent's Name with the stored one. No
  endorsement-key certificate chain is checked (that would prove the TPM is genuine, and is
  not implemented).
- **PCR policies are brittle.** A firmware, boot loader or Secure Boot database update changes
  the PCRs, and the KEK can no longer be unsealed until the old state is back. There is no
  `TPM2_PolicyAuthorize` (a policy signed by an owner key that can be updated); seal again
  after an expected change, while the old state can still unseal (`unwrap`, then `wrap` with
  the new file), or keep the data keys wrapped a second time to a recovery key (for example
  with HPKE to an offline recipient, `tools/keys/nc_keytool.py`).
- **A KEK sealed in a TPM is lost with the TPM.** `TPM2_Clear` changes the owner seed (the
  primary key changes and every sealed file becomes unusable); a replaced mainboard or TPM
  has another seed. Plan the recovery path above before the data depend on it.
- **The KEK is in process memory while it is used**, as for every back end of the table in
  `src/keys/README.md`. The TPM protects it at rest and gates its release; it does not keep
  it out of the process.
- Dictionary-attack lockout applies to wrong authorization values (noDA is CLEAR); a policy
  that fails because of a PCR does not count. The lockout parameters are the TPM's.
- The fields of the sealed file outside `TPM2B_PRIVATE` are not authenticated by the file
  itself: a change makes the unseal fail (the TPM checks the private area against the public
  area, the policy against the selection and the parent through `fixedParent`), it cannot
  make a wrong KEK appear.
- The SHA-384 and SHA-512 banks are implemented but not covered by the test (swtpm is started
  without `swtpm_setup`, with its default bank).
- Windows: untested, see below.

## File format

Version 1, binary, big-endian, TPM structures in the marshalling of TPM 2.0 Library Part 2:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `NCTPMSL` and one zero octet |
| 8 | 2 | format version, 1 |
| 10 | 1 | parent kind: 1 = primary key of template v1 under the owner hierarchy; 2 = persistent key |
| 11 | 1 | flags: bit 0 = the policy contains `TPM2_PolicyAuthValue`; other bits zero |
| 12 | 4 | persistent handle (kind 2, 0x81000000 .. 0x81FFFFFF), else 0 |
| 16 | | `TPM2B_NAME`: Name of the parent at seal time |
| | | `TPML_PCR_SELECTION`: one bank, `sizeofSelect` 3 |
| | | `TPM2B_DIGEST`: policy digest, 32 octets |
| | | `TPM2B_PUBLIC`: public area of the sealed object |
| | | `TPM2B_PRIVATE`: private area, encrypted by the parent |

Nothing follows the last field. The reader (`src/sealfile.c`) is strict: unknown version,
kind or flags, trailing octets, a sealed object with other attributes, type or policy than the
tool creates, are refused. The file holds no secret in clear and is still created with mode
0600.

## Tests

`test/e2e.sh` (workflow `.github/workflows/tpm-seal.yml`, Linux, swtpm on 127.0.0.1 with a
temporary state directory; never a real TPM):

- seal, check, wrap and unwrap of an ML-KEM-1024 PKCS#8 key (from
  `tests/kat/keys/openssl-3.5.8/`) and of 64 random octets, with byte-identical round trips;
  with and without authorization value, the value also from standard input; mode 0600 of the
  outputs; standard output always empty;
- must fail: after one of the selected PCRs (7) was extended (`check` and `unwrap`, and no key
  file is written); with a wrong authorization value; without the value when one is needed and
  with one when none is; with a persistent parent that has AES-128 (and nothing is written);
  with a modified and with a truncated sealed file; a container under one KEK with another KEK;
  an existing output file; SHA-1, an empty or out-of-range PCR list, an unknown interface, an
  option the command does not take;
- must succeed: a selection (PCR 23) that does not contain the extended PCR; a persistent
  P-384 / AES-256 parent; after a restart of the TPM, the PCR policy holds again and the round
  trip still works (seeds and persistent keys are kept, PCRs are reset).

## Pinned upstreams

Built in CI from source, never vendored. Pins: [`ci/pins.sh`](ci/pins.sh) (also registered in
`.claude/skills/upstream-drift-review/reference/upstreams.yml`). Each archive is accepted only
if its SHA-256 is the pinned one **and** its detached OpenPGP signature verifies with the
pinned key (`ci/build-deps.sh`, `gpgv` with only that key).

| Upstream | Tag | Commit | Signed by (fingerprint) |
|---|---|---|---|
| tpm2-tss | 4.2.3 | `b2d9cc978cd12e6b3782025273e98df8206af278` | Juergen Repp, `7A8F470DA9C8B2CACED1DBAAF1B152D9441A2563` |
| libtpms | v0.10.3 | `e09759c53e2184f5a4865f21aa03ef7036e29bbb` | Stefan Berger, `B818B9CADF9089C2D5CEC66B75AD65802A0B4211` |
| swtpm | v0.10.2 | `32b5a0575991a73398de9749d63cafd847008af2` | Stefan Berger, `B818B9CADF9089C2D5CEC66B75AD65802A0B4211` |

How they were verified (2026-12-30): the GitHub API names these commits for the tags (signed
tag objects, reported as verified); the signatures of the three archives verify with the keys;
the keys come from the GitHub accounts of the release authors (`https://github.com/<login>.gpg`:
JuergenReppSIT for tpm2-tss, whose `RELEASE.md` requires the signing key to be "associated with
the maintainers github account" and on a public key server; stefanberger for libtpms and
swtpm), and keys.openpgp.org serves both fingerprints. tpm2-tss publishes its own release
archive; libtpms and swtpm sign GitHub's archive of the tag, whose bytes the pinned SHA-256
fixes.

## Windows

The code is portable (no POSIX call outside `#ifndef _WIN32`; the TBS interface through
`Tss2_Tcti_Tbs_Init`), and it compiles with MinGW-w64 gcc against the tpm2-tss 4.2.3 headers.
It was **not linked or run on Windows**, and there is no Windows CI job, because tpm2-tss could
not be built there reproducibly:

- the autotools build of tpm2-tss 4.2.3 does not build the TBS TCTI (`tcti-tbs.c` is only in
  `EXTRA_DIST`, `Makefile.am` lines 223 to 227);
- its Visual Studio solution (`tpm2-tss.sln`, with a TBS project) needs the ClangCL toolset and
  an `openssl.props` that the release archive does not contain (`INSTALL.md`, "Windows";
  the projects import it);
- there is no vcpkg port and no MSYS2 package of tpm2-tss (checked on 2026-12-30);
- libnewciphers does not support MSVC (README, "Quick start"), and mixing an MSVC-built tpm2-tss
  with a MinGW-built tool is not something to ship untested;
- swtpm does not run on Windows, so a Windows job could only build, not test.

Until a pinnable Windows build of tpm2-tss exists, Windows is untested and not supported.
