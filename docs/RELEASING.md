# Making a release

A release is a git tag `vX.Y.Z`. Pushing the tag starts the workflow
`.github/workflows/release.yml`, which builds, tests and packages the library for six platforms
(Linux, Windows and macOS, each for x86_64 and arm64) and publishes a GitHub release with the
archives attached. Nothing is built by hand.

Every platform is built by the same script, `tools/release/build.sh`, with the same pinned
compiler (zig 0.17.1, which is clang 22.1.8), on a GitHub runner of that platform. The script,
the compiler pin and everything about running it on your own machine are described in
[`tools/release/README.md`](../tools/release/README.md).

## What a release contains

| File | Content |
|---|---|
| `libnewciphers-<version>-<platform>.zip` / `.tar.gz` | Static libraries, the shared library, headers, CMake package, licences |
| `newciphers_native-<version>-<platform>.zip` | Shared library of the Python native backend, licences |
| `libnewciphers-<version>-<platform>.buildinfo.txt` | Build record: compiler, target, which tests ran on the binaries and where |
| `SHA256SUMS.txt` | Checksums of all files |

Platforms: `linux-x86_64`, `linux-arm64` (glibc 2.28 or newer), `windows-x86_64`,
`windows-arm64` (Windows 10 or newer, MinGW conventions, Universal C run time),
`macos-x86_64`, `macos-arm64` (macOS 11 or newer).

Rules the workflow enforces:

- **Version:** the tag must equal the version in `CMakeLists.txt`, and
  `src_python/newciphers/__init__.py` must carry the same version.
- **Tests:** the complete C test suite and the Python native-backend tests must pass on a
  platform before its files are kept. The workflow sets `NC_TESTS=run`: a job fails if the
  tests cannot be executed on its runner. The build record of each platform says what ran, and
  the release notes repeat it per platform.
- **Static checks:** `tools/release/check_dist.py` must pass on every archive (layout,
  licences, relocatable CMake package, file format and architecture of every object).
- **Compiler:** zig 0.17.1, downloaded by `tools/release/fetch-zig.sh` with a pinned SHA-256.
  `build.sh` refuses another version.
- **Licences:** every archive must contain the MIT licence and the licence files of all
  third-party scheme code. The install rules refuse a scheme that has third-party code but no
  licence file.
- **Pre-release:** every `v0.x` version, and every tag with a suffix such as `v1.0.0-rc1`,
  is published as a pre-release.
- **Options:** binaries are built with the default options only.

## Steps

1. **Check the state.** `LIMITATIONS.md` must describe the commit you release: update the
   verification table and the list of limits if anything changed.
2. **Set the version** in three places, in one commit:
   `CMakeLists.txt` (`project(... VERSION X.Y.Z ...)`),
   `src_python/newciphers/__init__.py` (`__version__`), and the `version` line of every
   `src_rust/nc_*/Cargo.toml`.
3. **Review the notes.** `docs/RELEASE_NOTES_TEMPLATE.md` is the fixed head of every release
   page: the warning, the status table of the schemes, the downloads and the licences. Update
   the status table if a scheme was added, removed, standardised or broken. The list of
   changes is appended automatically from the commits since the previous tag.
4. **Dry run.** On GitHub, open *Actions*, choose *release*, *Run workflow* on the branch.
   This builds, tests and packages on all six platforms and publishes nothing. The archives
   and the per-test logs are attached to the run as artifacts for inspection. Read the six
   `*.buildinfo.txt` files: each must say that the complete C suite and the Python suites
   passed natively.
5. **Tag and push.**

   ```sh
   git tag -a vX.Y.Z -m "libnewciphers vX.Y.Z"
   git push origin vX.Y.Z
   ```

6. **Check the release page:** the pre-release mark, the notes with the per-platform test
   table, six platforms, the checksums.

To make the same archives on your own machine, without publishing (all six platforms from one
machine; only the binaries that machine can execute are tested, the build records say which):

```sh
export NC_ZIG=$(bash tools/release/fetch-zig.sh ~/zig | tail -n 1)
bash tools/release/build.sh all          # archives in build-release/dist
```

## Why native runners, and the same script on each

The alternative is to cross-build all six platforms on one Linux runner, which the script can
do. It was rejected for the release itself: on one Linux runner only `linux-x86_64` runs
natively, `linux-arm64` runs under emulation (hours, and without meaning for timing), and the
Windows and macOS binaries would be published without ever having been executed. On a runner of
each platform the same script runs the complete C suite and the Python suites natively.

GitHub offers a standard hosted runner for each of the six, also for private repositories
(GitHub Docs, "GitHub-hosted runners reference", checked 2026-12-19): `ubuntu-24.04`,
`ubuntu-24.04-arm`, `windows-2022`, `windows-11-arm`, `macos-15-intel`, `macos-15`. Linux and
Windows arm64 runners became available to private repositories on 2026-01-29 (GitHub changelog);
before that they were for public repositories only. `macos-15-intel` is announced to be retired
on 2027-11-29 (actions/runner-images issue 15456); `macos-26-intel` is listed as its successor.
If a platform loses its runner, move its matrix entry to another runner and set `NC_TESTS: auto`
for it: it is then cross-built, the build record and the release notes say "not run", and the
release is honest about it.

The compiler is the same pinned zig on every runner and on a developer machine, so a problem of
the release compiler can be reproduced without the runner, and the binaries do not depend on
the compiler versions of the runner images. The price: the release compiler is not the compiler
the constant-time evidence was gathered with, see `LIMITATIONS.md` and
`tools/release/README.md`, "Complete re-verification on the release compiler".

## Status of this procedure

**The measurements in this section are from the morning snapshot of 2026-12-19 with the
sixteen original schemes. The re-build and the complete re-verification with all libraries is
in progress; it was not finished when this was written.**

**The workflow itself has not run yet.** It cannot be started from a developer machine. What
follows was done on 2026-12-19 on one x86_64 machine (Windows 11 with WSL 2), with the script
the workflow calls, zig 0.17.1, on the sixteen schemes that existed that day (ML-KEM, ML-DSA,
SLH-DSA, Rijndael-256, Accordion, wGCM, Ascon, HQC, FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM,
SDitH, SQIsign). Schemes added later have not been through any of it.

| Platform | Built and packaged | Executed |
|---|---|---|
| `linux-x86_64` | yes | Complete C suite (25 tests) natively: passed. Python native-backend suites: passed. Five programs also against glibc 2.28. A consumer project with `find_package(newciphers)` against the unpacked archive, compiled with GCC and with clang: built and ran |
| `linux-arm64` | yes | Under qemu-user with glibc 2.28: 24 of the 25 tests passed. The 25th, FAEST, was not completed (see below); on an earlier build of the same sources its first two parameter sets passed in 80 minutes before the run was stopped. Python suites: not run (no arm64 Python here). Emulation shows nothing about timing |
| `windows-x86_64` | yes (on Linux) | The cross-built test programs, copied to Windows: complete C suite (25 tests) passed. Python native-backend suites with the cross-built DLL: passed |
| `windows-arm64` | yes (on Linux) | **Never executed.** Static checks only |
| `macos-x86_64` | yes (on Linux) | **Never executed.** Static checks only |
| `macos-arm64` | yes (on Linux) | **Never executed.** Static checks only |

"Static checks" is `tools/release/check_dist.py`: archive layout, licences, relocatable CMake
package, file format and CPU architecture of every object, exported symbols, dependencies,
and for macOS install name, library versions, deployment target and the presence of the
code signature on arm64. A library that passes them can still fail on its first call.
`check_dist.py --work <directory>` removes only its own subdirectories `tgz`, `zip` and
`native` of that directory.

Only a run of the workflow can show:

- that the three platforms above work at all (first execution of their binaries);
- that zig, CMake, Ninja and Python behave on the Windows and macOS runners as they do on
  Linux: `build.sh` has only ever run on Linux. On Windows it runs in Git Bash and depends on
  `cygpath` and on CMake starting `zig.exe` with an argument (`zig cc`);
- whether the FAEST test can pass at all on `linux-arm64` and `macos-arm64`. FAEST has no
  hardware AES there and runs a bit-level portable AES. On x86_64 with AES-NI the whole test
  takes one minute; with AES-NI switched off, the first six of its twelve parameter sets took
  2 hours 39 minutes (busy machine). The workflow multiplies the time limits by 10 for these
  two platforms and allows the job 350 minutes, which is probably not enough: expect these two
  jobs to fail on `faest` in the first dry run. This needs a decision: an AES for arm64 in
  FAEST, or `NC_TEST_FILTER: '!faest'` for the two platforms, which publishes them with
  "NOT the complete suite" in the build record and the release notes. (`NC_TEST_FILTER` and
  `run_tests.py --filter` take shell-style patterns for test names, separated by commas, with
  a leading `!` to exclude; it is not a regular expression.) The slowness is not
  only a test problem: by this measurement one FAEST signature or verification without
  hardware AES takes from tens of seconds (128s) to minutes (256s);
- that the runner labels still exist and that the release job assembles notes and checksums
  from the six artifacts (its shell steps were tried locally with made-up build records).

Expect to fix the workflow in the first dry run. Do the dry run before the first tag.

The constant-time checks were repeated on zig-built binaries the same day, with the commands
of `tools/release/README.md`. Valgrind on `linux-x86_64`, all 55 targets of `ct_check`, normal
mode: 0 findings on 54 targets, SQIsign lvl1 9,491 contexts (the known residual; 9,550 with
clang 22.1 of the distribution), every target finished with exit code 0. dudect on
`windows-x86_64`, level `normal`, on a machine that was running other jobs: no evidence on 24
of 27 targets; the two ML-KEM targets that vary public key material were flagged, as
`docs/CT_EVIDENCE.md` explains; **the 27th target, `ascon_aead128` (Ascon-AEAD128
encryption), was flagged and is not explained.** In repeated runs it gave results between "no
evidence" and "strong evidence": |t| from 1.6 to 12.5 over nine runs of 100,000 samples, and
6.05 at 1,000,000. The MinGW GCC binary, measured in turn with it, showed nothing (0.43 to
2.46), and neither did the zig-built Linux binary (1.04 to 1.99) nor `ascon_aead128_ex_enc`
of the same Windows binary (below 2.3 in two runs). Valgrind finds nothing in Ascon. Whether
this is the measurement (the shortest target, 1,900 cycles) or the machine code that zig's
clang produces for Windows is under investigation and has to be settled on a quiet machine
before a Windows binary is released; until then the Windows release binary has weaker timing
evidence for Ascon than a build with MinGW GCC. There is no timing measurement of any kind
for the arm64 binaries (Linux, Windows, macOS) and none for the macOS x86_64 binary. The
instrumented Valgrind build is `-O2 -g`; zig compiles the release (`-O3` from CMake) with
clang's `-O2` as well, but the instrumented build is not the shipped object code.

A release is public only as far as the repository is: while the repository is private, the
release and its files are visible only to people with access. Private repositories also have
a limited number of free Actions minutes; one run builds the library twice per platform on six
runners, and macOS and Windows minutes are charged at a higher rate than Linux minutes (see
GitHub's billing documentation for the current multipliers).
