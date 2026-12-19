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
- **One exception, FAEST on `linux-arm64` and `macos-arm64`:** the test `faest` is excluded
  from this blocking test run on the two platforms and runs in a separate job that does not
  block the release. FAEST has no hardware AES there and its test takes hours (see "Status
  of this procedure"). All other tests must pass on these platforms as on the others. The
  build record and the release notes of the two platforms say that the blocking run was not
  the complete suite; whether FAEST passed is in the result of the separate job.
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
   passed natively; for `linux-arm64` and `macos-arm64` it is the suite without `faest`, and
   the result of the separate FAEST job has to be read as well.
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

**The results in this section describe the source tree of 2026-12-19, 15:38 CET,
with 24 libraries.** That tree still contained ECDH on P-521 and DHKEM(P-521) in HPKE, which
were removed afterwards; the new default suite of `nc_keys` (MLKEM1024-P384) and
the later changes to the tests were not part of it. The complete re-run on the final tree
had not been done when this was written.

**The workflow itself has not run yet.** It cannot be started from a developer machine. What
follows was done on 2026-12-19 on one x86_64 machine (Windows 11 with WSL 2, Core i9-13905H),
with the script the workflow calls and zig 0.17.1, on the source tree as it was at 15:38 CET
that day: the sixteen original schemes and the eight libraries added since (`nc_hash`,
`nc_kdf`, `nc_aead`, `nc_x25519`, `nc_ecdh`, `nc_hybrid`, `nc_hpke`, `nc_keys`). Anything
added, changed or removed later (the removal of P-521 included) has not been through any of it.

| Platform | Built and packaged | Executed |
|---|---|---|
| `linux-x86_64` | yes | Complete C suite (37 tests) natively: passed. Python native-backend suites (34 and 33 tests, none skipped): passed. Twelve test programs also against glibc 2.28. A consumer project with `find_package(newciphers)` against the unpacked archive, compiled with GCC and with clang, static and shared: built and ran |
| `linux-arm64` | yes | Under qemu-user with glibc 2.28: 36 of the 37 tests passed. The 37th, FAEST, was stopped after 70 minutes with four of its twelve parameter sets passed (see below). Python suites: not run (no arm64 Python here). Emulation shows nothing about timing |
| `windows-x86_64` | yes (on Linux) | The cross-built test programs, copied to Windows: complete C suite (37 tests) passed. Python native-backend suites with the cross-built DLL (34 and 33 tests, none skipped): passed |
| `windows-arm64` | yes (on Linux) | **Never executed.** Static checks only |
| `macos-x86_64` | yes (on Linux) | **Never executed.** Static checks only |
| `macos-arm64` | yes (on Linux) | **Never executed.** Static checks only |

"Static checks" is `tools/release/check_dist.py`: archive layout, licences, relocatable CMake
package, file format and CPU architecture of every object, exported symbols, dependencies,
and for macOS install name, library versions, deployment target and the presence of the
code signature on arm64. All six platforms pass. A library that passes them can still fail on
its first call. `check_dist.py --work <directory>` removes only its own subdirectories `tgz`,
`zip` and `native` of that directory.

The hardware AES code of `nc_aead` was selected at run time in every build that was executed
(AES-NI and PCLMULQDQ on both x86_64 platforms, AES and PMULL for the arm64 library under
qemu). The path an arm64 processor without these instructions takes was not executed.

Only a run of the workflow can show:

- that the three platforms above work at all (first execution of their binaries);
- that zig, CMake, Ninja and Python behave on the Windows and macOS runners as they do on
  Linux: `build.sh` has only ever run on Linux. On Windows it runs in Git Bash and depends on
  `cygpath` and on CMake starting `zig.exe` with an argument (`zig cc`);
- how long the FAEST test takes on `linux-arm64` and `macos-arm64`, and whether it passes
  there. FAEST has no hardware AES on these two platforms: the upstream code has AES-NI code
  for x86 and nothing for ARM, and runs a bit-level generic AES. With AES-NI the whole test
  takes half a minute. On the generic code one signature takes from 0.75 s (128f) to 47 s
  (256s) on an x86_64 core instead of 0.04 s to 0.27 s, and the test, which makes about
  fourteen signatures and verifications per parameter set, was not run to its end: under qemu
  four of twelve sets passed in 50 minutes; the whole test is estimated (not measured) at one
  to two and a half hours on a native core. This is why the workflow keeps `faest` out of the
  blocking test run of these two platforms and runs it in a separate job that does not block
  the release, see "Rules the workflow enforces". (`NC_TEST_FILTER` and
  `run_tests.py --filter` take shell-style patterns for test names, separated by commas, with
  a leading `!` to exclude; it is not a regular expression.) The slowness is not only a test
  problem: a user of FAEST on these platforms waits that long for every signature;
- that the runner labels still exist and that the release job assembles notes and checksums
  from the six artifacts (its shell steps were tried locally with made-up build records).

Expect to fix the workflow in the first dry run. Do the dry run before the first tag.

The constant-time checks were repeated on zig-built binaries of the same tree, with the
commands of `tools/release/README.md`. Valgrind on `linux-x86_64`, all 77 targets of
`ct_check`, normal mode: 0 findings on 76 targets, SQIsign lvl1 9,491 contexts (the known
residual), every target finished with exit code 0. Strict mode and the marking audit were not
run with this compiler. dudect, level `normal`, all 56 targets, on the `windows-x86_64` binary
(pinned to one performance core, and unpinned) and on the `linux-x86_64` binary, on a machine
that was running other jobs: no evidence on 50 targets (largest |t| 3.2). Six targets were
flagged in all three runs: the two ML-KEM targets that vary public key material, as
`docs/CT_EVIDENCE.md` explains, and the four targets that contain an ML-KEM-768
decapsulation with a fresh key pair per sample (`hpke_mlkem_768_open`,
`hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`, `hybrid_x25519mlkem768_decaps_valid`,
|t| between 4.9 and 30). In that run no target varied their secret alone. Secret-only
variants were added afterwards and measured with MinGW GCC: with all public values fixed
they show nothing, and a control that varies only public key data is flagged. The numbers
and the one remaining gap are in `docs/CT_EVIDENCE.md`, section 5.

The flag on `ascon_aead128` reported earlier was a defect of the measurement loop, not of the
library. The loop chose the key of a sample with a jump on the class bit, just before the
timed call. On a performance core of this processor the zig Windows binary then showed |t|
from 8.6 to 16.6 at 100,000 samples (23.5 at 1,000,000), and it showed the same (4.5 to 10.3)
when both classes were given the identical key and plaintext; with the jump removed it showed
0.8 to 1.5. `tests/ct/dudect.c` now selects without a jump; the release binary gives 0.96 to
2.24 at 100,000 samples and 0.95 at 1,000,000. MinGW GCC compiles the old line to the same
jump; there the effect did not appear (1.5 to 3.7), and it did not appear on efficiency cores.

There is no timing measurement of any kind for the arm64 binaries (Linux, Windows, macOS) and
none for the macOS x86_64 binary. The instrumented Valgrind build is `-O2 -g`; zig compiles
the release (`-O3` from CMake) with clang's `-O2` as well, but the instrumented build is not
the shipped object code.

A release is public only as far as the repository is: while the repository is private, the
release and its files are visible only to people with access. Private repositories also have
a limited number of free Actions minutes; one run builds the library twice per platform on six
runners, and macOS and Windows minutes are charged at a higher rate than Linux minutes (see
GitHub's billing documentation for the current multipliers).
