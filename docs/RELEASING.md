# Making a release

A release is a git tag `vX.Y.Z`. Pushing the tag starts the workflow
`.github/workflows/release.yml`, which builds, tests and packages the library for six platforms
(Linux, Windows and macOS, each for x86_64 and arm64) and publishes a GitHub release with the
archives attached. Nothing is built by hand.

Changes reach `main` through pull requests, which are checked by another workflow,
`.github/workflows/ci.yml`; what it covers is in [`CI.md`](CI.md). It does not test macOS,
Windows on arm64 or the release compiler: that is what the dry run below is for.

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
- **No exception for FAEST any more.** Until 2026-12-20 the test `faest` ran outside this
  blocking test run on `linux-arm64` and `macos-arm64`, in a separate job that did not block
  the release, because it took more than an hour without hardware AES. Since the update to
  faest-ref 3.1.0 it takes one to two minutes there and is part of the complete suite on all
  six platforms; the separate job is gone (see "Status of this procedure"). The workflow sets
  `NC_FAEST_REQUIRE_HW=1`: the test fails if the library did not select hardware AES and a
  SIMD field backend on the runner.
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
3. **Close the changelog.** In `CHANGELOG.md` rename the section "Unreleased" to the version
   and the date of the release (`## [X.Y.Z] - YYYY-MM-DD`) and open a new, empty "Unreleased"
   section above it, in the same commit as the version, before tagging. The release notes
   link to the `CHANGELOG.md` of the tag, so a tag whose changes still stand under
   "Unreleased" publishes a changelog that does not name the release.
4. **Review the notes.** `docs/RELEASE_NOTES_TEMPLATE.md` is the fixed head of every release
   page: the warning, the status table of the schemes, the downloads and the licences. Update
   the status table if a scheme was added, removed, standardised or broken. The list of
   changes is appended automatically from the commits since the previous tag.
5. **Dry run.** On GitHub, open *Actions*, choose *release*, *Run workflow* on the branch.
   This builds, tests and packages on all six platforms and publishes nothing. The archives
   and the per-test logs are attached to the run as artifacts for inspection. Read the six
   `*.buildinfo.txt` files: each must say that the complete C suite and the Python suites
   passed natively.
6. **Tag and push.**

   ```sh
   git tag -a vX.Y.Z -m "libnewciphers vX.Y.Z"
   git push origin vX.Y.Z
   ```

7. **Check the release page:** the pre-release mark, the notes with the per-platform test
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

**The results in this section describe the source tree of commit `cc7e61f` (snapshot of
2026-12-19, 23:55 CET), with 24 libraries.** P-521 and Ed25519 are not in this tree; the
default suite of `nc_keys` (MLKEM1024-P384) is. A later commit that only changes
`tools/release/fetch-zig.sh` was not part of the local run. Where a number is older, the
text says which tree it is from.

**When this section was written no release had been published and the workflow had run
only as a dry run** (see "The dry runs on GitHub" below). v0.1.0 was published on 2026-12-20
by run 50622813334 of the workflow, started by the tag. What follows first was done in the night of 2026-12-19 to 2026-12-20
on one x86_64 machine (Windows 11 with WSL 2, Core i9-13905H), with the script the workflow
calls and zig 0.17.1, on the source tree of commit `cc7e61f`: the sixteen original schemes
and the eight libraries added since (`nc_hash`, `nc_kdf`, `nc_aead`, `nc_x25519`, `nc_ecdh`,
`nc_hybrid`, `nc_hpke`, `nc_keys`).

| Platform | Built and packaged | Executed on that machine |
|---|---|---|
| `linux-x86_64` | yes | Complete C suite (37 tests) natively: passed. Python native-backend suites (34 and 33 tests, none skipped): passed. Twelve test programs also against glibc 2.28. A consumer project with `find_package(newciphers)` against the unpacked archive, compiled with GCC and with clang, static and shared: built and ran |
| `linux-arm64` | yes | Under qemu-user with glibc 2.28: 36 of the 37 tests passed; the 37th, FAEST, was left out (see below). Python suites: not run (no arm64 Python here). Emulation shows nothing about timing |
| `windows-x86_64` | yes (on Linux) | The cross-built test programs, copied to Windows: complete C suite (37 tests) passed. Python native-backend suites with the cross-built DLL (34 and 33 tests, none skipped): passed |
| `windows-arm64` | yes (on Linux) | Not executed there. Static checks only |
| `macos-x86_64` | yes (on Linux) | Not executed there. Static checks only |
| `macos-arm64` | yes (on Linux) | Not executed there. Static checks only |

`build.sh build-test linux-x86_64` with `NC_TEST_FILTER=faest`, the form the workflow used
for the separate FAEST job until 2026-12-20, was run once on that machine: it built the tree, ran the one test
and wrote no archive and no build record.

"Static checks" is `tools/release/check_dist.py`: archive layout, licences, relocatable CMake
package, file format and CPU architecture of every object, exported symbols, dependencies,
and for macOS install name, library versions, deployment target and the presence of the
code signature on arm64. All six platforms pass. A library that passes them can still fail on
its first call. `check_dist.py --work <directory>` removes only its own subdirectories `tgz`,
`zip` and `native` of that directory.

The hardware AES code of `nc_aead` was selected at run time in every build that was executed
(AES-NI and PCLMULQDQ on both x86_64 platforms, AES and PMULL for the arm64 library under
qemu). The path an arm64 processor without these instructions takes was not executed.

### The dry runs on GitHub

The workflow was started by hand, with publishing off, on commit `2d6e3b9` and on commit
`cc7e61f` (2026-12-19 and 2026-12-20, runs 50525354314 and 50550202445). Nothing was
published. In both runs:

- The `build` job passed on `ubuntu-24.04` (`linux-x86_64`), `ubuntu-24.04-arm`
  (`linux-arm64`), `macos-15-intel` (`macos-x86_64`) and `macos-15` (`macos-arm64`). It runs
  the complete C suite (on the two arm64 platforms without `faest`) and the Python native
  suites; the build records are attached to the runs. This was the first native execution of
  the `linux-arm64`, `macos-x86_64` and `macos-arm64` binaries.
- The separate `faest` job, which does not block a release, passed on `linux-arm64` in 76 to
  77 minutes and on `macos-arm64` in 89 to 93 minutes.
- Both Windows jobs failed before the build started. First the SHA-256 comparison in
  `fetch-zig.sh` failed: `sha256sum` puts a backslash in front of its output line for a file
  name that contains one. Then Git Bash on the runner had no `unzip`. Both are fixed in the
  scripts (commit `7581b6a`).
- A third dry run on commit `7581b6a` (run 50591644513, 2026-12-20): `windows-x86_64` passed
  on `windows-2022`, which is the first execution of the build script on a Windows runner;
  the other four platforms and both `faest` jobs passed again. `windows-arm64` failed before
  the build: Git Bash on the `windows-11-arm` runner is an emulated x86_64 program, the
  scripts read the processor architecture from its environment, took the machine for x86_64
  and fetched the x86_64 zig. The scripts now read the architecture of the machine from the
  registry.
- A fourth dry run on commit `71982d7` (run 50601380049, 2026-12-20): on `windows-arm64` the
  right zig was fetched, the tree was built and the complete C suite of 37 tests passed,
  which is the first execution of anything on that platform. The job then failed linking
  the Python native library: on this runner, and on no other, CMake sets `MINGW` for the zig
  toolchain, `src_python/native/native.cmake` then added `-static`, and `zig cc -shared
  -static` does not build a DLL. The flag is no longer added when the compiler is zig
  (commit `5069204`). The other five platforms and the `faest` job on `linux-arm64` passed.
- A fifth dry run on commit `5069204` (run 50612059382, 2026-12-20): **all six `build` jobs
  passed**, and both `faest` jobs. `windows-arm64`: complete C suite (37 tests, sum of run
  times 864 s) and the Python native suites (34 and 33 tests) natively on `windows-11-arm`,
  archives checked.
- In the second run the actions were the pinned Node.js 24 releases.
- A sixth and a seventh dry run on the branch `faest-update` (2026-12-20), after FAEST was
  updated to faest-ref 3.1.0. (The commit ids named for these runs are those of the branch
  before it was rebased onto `main` for the merge; they are not in the history of `main`. The
  runs and their logs are found by their run numbers.) Sixth, run 50636475083, commit `12af39f`: workflow unchanged
  (FAEST still in the separate job on the two arm64 platforms); all six `build` jobs and both
  `faest` jobs passed; the test `faest` took 65.6 s on `linux-arm64` and 92.5 s on
  `macos-arm64` and selected `fields=neon aes=armv8-aes simd=neon` on both. Seventh, run
  50639132881, commit `d26bb0d`: the separate job removed, FAEST in the blocking suite everywhere (and
  upstream's VAES code no longer compiled by default): **all six `build` jobs passed with the
  complete C suite of 37 tests**, `linux-x86_64` 56.6 s, `linux-arm64` 65.8 s, `windows-x86_64` 40.4 s, `windows-arm64` 69.8 s, `macos-x86_64` 92.5 s, `macos-arm64` 93.2 s for the test `faest`. Its jobs took 28 minutes from the
  start of the first to the end of the last (the earlier runs: 89 to 107 minutes).

So every platform has been built and tested natively on its GitHub runner at least once;
`windows-arm64` in the fifth run only.

Open after these runs, and closed since:

- the release job itself, which assembles notes and checksums from the six artifacts and
  publishes: it is skipped in a dry run and had not run on GitHub. Its shell steps
  (checksums, release notes) were run locally on 2026-12-20 with the six artifacts of the
  fifth dry run; `gh release create` was not. It ran for the first time for v0.1.0, in run
  50622813334 (job "publish the release": passed).

The complete dry run with six passing platforms that has to precede the first tag is the
fifth one; for a tree that contains faest-ref 3.1.0 it is the seventh, on commit `d26bb0d`.
The commits that followed it on the branch `faest-update` change documentation, the test
program `tests/test_faest.c` (a reduced run for builds whose own AES is the C AES, which no
release platform is), `tests/ct`, `tools/ct` and a comment in `include/nc_faest.h`; they do
not change the library sources. The dry run that was made on the last commit of the branch
before the merge is named in the pull request, not here.

FAEST on `linux-arm64` and `macos-arm64`, history: with faest-ref 3.0.0 (the first five dry
runs) FAEST had no hardware AES on these two platforms. The upstream code had AES-NI code
for x86 and nothing for ARM, and ran a bit-level generic AES: one signature took from 0.75 s
(128f) to 47 s (256s) on an x86_64 core instead of 0.04 s to 0.27 s, and on the native
runners the separate job took 73 to 107 minutes (the test itself 4396.9 s and 5994.4 s in
the fifth run). The workflow therefore kept `faest` out of the blocking test run of these two platforms and ran
it in a separate job that did not block the release. faest-ref 3.1.0 has ARMv8 AES and NEON
code; with it the test takes 65.8 s and 93.2 s there (seventh run), the exception and the
separate job were removed, and a user of FAEST on these platforms no longer waits seconds
to a minute for a signature. What the six runners selected is in
`tools/release/README.md`, "FAEST backends on the six platforms". (`NC_TEST_FILTER` and
`run_tests.py --filter` still exist: shell-style patterns for test names, separated by
commas, with a leading `!` to exclude; it is not a regular expression. A run with a filter
is recorded as incomplete.)

### Constant-time checks on the release compiler

The constant-time checks were repeated on zig-built binaries of the same tree, with the
commands of `tools/release/README.md`. Valgrind on `linux-x86_64`, all 77 targets of
`ct_check`, normal mode: 0 findings on 76 targets, SQIsign lvl1 9,491 contexts (the known
residual), every target finished with exit code 0. Strict mode and the marking audit were not
run with this compiler.

dudect, level `normal`, all 62 targets of the harness of that commit (it has 98 now; the
count per commit is in `docs/CT_EVIDENCE.md`, section 5), on the `windows-x86_64` binary
(pinned to one
performance core; background services of the machine were busy) and on the `linux-x86_64`
binary: no evidence on 54 targets on Windows and 55 on Linux (largest |t| 3.6). Seven targets
were flagged on both: the two ML-KEM targets that vary public key material and the control
that varies only public key data (`mlkem_768_decaps_public`, |t| 91 and 69), and the four
targets that contain an ML-KEM-768 decapsulation with a fresh key pair per sample
(`hpke_mlkem_768_open`, `hybrid_xwing_decaps`, `hybrid_xwing_decaps_valid`,
`hybrid_x25519mlkem768_decaps_valid`, |t| between 19 and 33). Their secret-only variants show
nothing on either binary (|t| at most 3.0). One more target was flagged on Windows only:
`hpke_mlkem1024_p384_open`, the default suite of `nc_keys` with a fresh key pair per sample,
|t| 4.9 at 1,000 samples and 5.7 at 5,000 (2.6 on Linux). Its secret-only variant shows
nothing (1.1 at 1,000, 0.3 at 5,000 samples); controls that vary only its public data were added
afterwards and measured on 2026-12-20. On the MinGW binary `mlkem_1024_decaps_public` is
flagged (max|t| 365 and 624) and `hpke_mlkem1024_p384_open_public` reads 26.1, 7.0 and 7.0 in
three runs, while the secret-only variants stay below 2. Run on the zig-built
`windows-x86_64` and `linux-x86_64` binaries at the level `extreme`, the public-only controls
are flagged as well (`hpke_mlkem1024_p384_open_public` |t| 13 to 32,
`mlkem_1024_decaps_public` 359 to 500) and the secret-only variants are not (at most 2.1), so
the flag on `hpke_mlkem1024_p384_open` is an effect of public data on the release compiler
too; at 50,000 samples that target reads 39 to 41 on Windows. The rebuilt `ct_dudect` links
the libraries of commit `cc7e61f`; only the harness file changed. The numbers are in `docs/CT_EVIDENCE.md`, section 5.

The flag on `ascon_aead128` reported earlier was a defect of the measurement loop, not of the
library (measured on the tree of 2026-12-19, 15:38 CET). The loop chose the key of a sample
with a jump on the class bit, just before the timed call. On a performance core of this processor the zig Windows binary then showed |t|
from 8.6 to 16.6 at 100,000 samples (23.5 at 1,000,000), and it showed the same (4.5 to 10.3)
when both classes were given the identical key and plaintext; with the jump removed it showed
0.8 to 1.5. `tests/ct/dudect.c` now selects without a jump; the release binary gives 0.96 to
2.24 at 100,000 samples and 0.95 at 1,000,000. MinGW GCC compiles the old line to the same
jump; there the effect did not appear (1.5 to 3.7), and it did not appear on efficiency cores.
On the binary of commit `cc7e61f`: 1.7 at 20,000 and 0.93 at 100,000 samples.

There is no timing measurement of any kind for the arm64 binaries (Linux, Windows, macOS) and
none for the macOS x86_64 binary. The instrumented Valgrind build is `-O2 -g`; zig compiles
the release (`-O3` from CMake) with clang's `-O2` as well, but the instrumented build is not
the shipped object code.

The repository is public since 2026-12-20, so a release and its files are visible to
everyone. One run of the workflow builds the library twice per platform on six runners (the
jobs of the seventh dry run took 28 minutes; until the FAEST update a run also ran FAEST
for more than an hour on two runners). If the repository is made private again, a
release is visible only to people with access, and the run counts against a limited number
of Actions minutes, with macOS and Windows minutes charged at a higher rate than Linux
minutes (see GitHub's billing documentation for the current multipliers).
