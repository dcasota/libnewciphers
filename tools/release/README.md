# tools/release: the release binaries

One script builds, tests, packages and checks the binaries of a release for six platforms, with
one pinned compiler:

| Platform | zig target | Oldest system the binaries are built for |
|---|---|---|
| `linux-x86_64` | `x86_64-linux-gnu.2.28` | glibc 2.28 (RHEL 8, Debian 10, Ubuntu 18.10) |
| `linux-arm64` | `aarch64-linux-gnu.2.28` | glibc 2.28 |
| `windows-x86_64` | `x86_64-windows-gnu` | Windows 10 (Universal C run time) |
| `windows-arm64` | `aarch64-windows-gnu` | Windows 10 on ARM |
| `macos-x86_64` | `x86_64-macos.11.0` | macOS 11 |
| `macos-arm64` | `aarch64-macos.11.0` | macOS 11 |

```sh
export NC_ZIG=$(bash tools/release/fetch-zig.sh ~/zig | tail -n 1)   # once
bash tools/release/build.sh all                                      # or one platform
```

The same script runs on a developer machine, where it cross-builds all six and can execute only
the binaries of that machine, and on the CI runners of `.github/workflows/release.yml`, one
runner per platform, where each platform's tests run natively. Nothing here publishes anything.

## The compiler: zig 0.17.1

zig is used as a C toolchain only (`zig cc` is clang 22.1.8 with zig's driver, lld, and the C
library headers and start-up code of every target). No SDK, sysroot or cross-binutils is needed.

- **Pinned version:** 0.17.1. `build.sh` refuses any other version.
- **Download and verification:** `fetch-zig.sh` downloads the archive for the build machine from
  `https://ziglang.org/download/0.17.1/` and compares its SHA-256 with the value pinned in the
  script (the `shasum` fields of `https://ziglang.org/download/index.json`, copied 2026-12-19).
  The minisign signatures that ziglang.org also publishes are not checked.
- **Why glibc 2.28:** the code needs 2.25 (`getrandom()` in `src/common/nc_randombytes.c`);
  2.28 is the oldest glibc of a distribution that is still maintained. `check_dist.py` fails
  if a library needs a glibc symbol version above the target.
- **Changing the version** means: new hashes in `fetch-zig.sh`, `NC_ZIG_VERSION_PINNED` in
  `build.sh`, and every check of the section "Complete re-verification" again. The compiler
  decides whether constant-time source code stays constant-time machine code.

## Prerequisites

- bash, CMake 3.19 or newer, Ninja, Python 3.11 or newer; curl and tar/unzip for `fetch-zig.sh`.
  On Windows: Git Bash (Git for Windows); CMake, Ninja and Python as native Windows programs.
- zig 0.17.1 (`NC_ZIG`, or `zig` on `PATH`).
- Optional: `llvm-nm`, `llvm-readobj`, `llvm-objdump` (any LLVM version) on `PATH`. With them
  `check_dist.py` also checks exported symbols, dependencies, glibc symbol versions and macOS
  code signatures of every platform's binaries; without them it says that it skipped that.
- Only for running the `linux-arm64` tests on another architecture: `qemu-aarch64` (user mode)
  and an arm64 glibc, see below.
- About 1 GB of disk per platform for the build trees (`NC_CLEAN=1` deletes them after
  packaging) and a few hundred MB for zig's cache (`~/.cache/zig`, or `ZIG_GLOBAL_CACHE_DIR`).

## Files

| File | Purpose |
|---|---|
| `build.sh` | The driver. `build.sh` without arguments prints its usage and environment variables |
| `zig-toolchain.cmake` | CMake toolchain file for the six platforms (`-DNC_RELEASE_PLATFORM=...`) |
| `zig-rules-override.cmake` | Corrections of CMake's link rules for zig, loaded by the toolchain file |
| `run_tests.py` | Runs the test suite of a build tree from its own test list (`ctest --show-only=json-v1`): scaled time limits for emulators, one log per test, resumable, and "test bundles" for running a cross-built tree on another machine |
| `check_dist.py` | Static checks of the archives of a platform; nothing is executed |
| `fetch-zig.sh` | Downloads and verifies the pinned zig for the build machine |
| `fetch-glibc-sysroot.sh` | Downloads and verifies glibc 2.28 run-time files (test infrastructure) |

## What `build.sh <platform>` does

1. Configures the source tree with `zig-toolchain.cmake`,
   `-DCMAKE_BUILD_TYPE=Release -DNC_BUILD_SHARED=ON -DNC_PACKAGE_SUFFIX=<platform>` and no
   other option, and builds everything, the tests included.
2. Runs the complete C test suite **if the binaries can be executed**: natively when the
   platform is the build machine, or under the emulator named in `NC_EMULATOR`. Otherwise the
   suite is not run and the build record says so. `NC_TESTS=run` turns "cannot run" into an
   error (the CI setting); `NC_TESTS=skip` never runs anything. The tests are started by
   `run_tests.py`, which reads the list, the commands, the working directories and the time
   limits from the build tree; a test passes when its exit code is 0, as with ctest.
3. `cpack`: `libnewciphers-<version>-<platform>.tar.gz` and `.zip`.
4. Builds the Python native library with `src_python/native/build.py --toolchain ...`
   (the generator step preprocesses `include/nc_*.h` with the same compiler and compares the
   result with the committed `_spec.py`), runs `tests.test_native_backend` and
   `tests.test_native_cross` if the platform is the build machine, and packs
   `newciphers_native-<version>-<platform>.zip` with its `licenses/`.
5. `check_dist.py` on the three archives.
6. Writes `libnewciphers-<version>-<platform>.buildinfo.txt`: compiler, target, and for the C
   suite and the Python suites either "passed, natively on ..." or "not run: ...". The release
   workflow copies these lines into the release notes, so the release page cannot claim a test
   run that did not happen.
7. `SHA256SUMS.txt` over everything in the output directory.

With `NC_TEST_FILTER` set, step 2 runs only the selected tests and step 6 writes
"only the tests matching '...' passed, NOT the complete suite of N tests" instead of "complete C
test suite passed": a filtered run is never recorded as a complete one.

`build.sh build-test <platform>` does steps 1 and 2 only (with `NC_TEST_FILTER` if it is set).
It packages nothing and writes no build record and no checksums: what such a run finds is not
part of what a release states.

## The release workflow and FAEST on arm64

`.github/workflows/release.yml` runs `build.sh <platform>` on a runner of each of the six
platforms; that job (`build`) gates publishing. For four platforms it runs the complete C suite.
For `linux-arm64` and `macos-arm64` it runs the suite **without the test `faest`**
(`NC_TEST_FILTER: '!faest'`, from the `filter` field of the job matrix; the quotes are needed,
a bare `!` starts a YAML tag):

- Why: FAEST has no hardware AES on these two platforms (see "FAEST without hardware AES" under
  "Toolchain notes"); one signature takes 0.75 s to 47 s, and the test is estimated at 1 to 2.5
  hours there. That is an estimate from x86_64 with AES-NI switched off; nobody has measured it
  on an arm64 runner yet.
- What the release says: the build records of these two platforms, and therefore the table in
  the release notes, read "only the tests matching '!faest' passed, NOT the complete suite of N
  tests; natively on ...". The archives of these platforms do contain FAEST.
- Where FAEST is tested: the job `faest-arm64` runs `build.sh build-test <platform>` with
  `NC_TEST_FILTER: 'faest'` on the same two runners, with the same factor on the time limit
  (`NC_TEST_TIMEOUT_SCALE: 10`: 1800 s times 10, five hours, inside the 350 minutes of the job).
  It has `continue-on-error: true` and the job `release` does not depend on it: a failure or a
  timeout there neither fails the run nor holds up a release, and its result appears in **no**
  build record and not in the release notes. Read it on the page of the workflow run (job
  `faest only, does not block (...)`, artifact `test-logs-faest-<platform>`) before stating
  that FAEST passed on arm64.

The workflow has not been run yet with these two jobs; `docs/RELEASING.md` has the state of the
procedure.

## Which platform can be executed where

| Build machine | Runs natively | Runs under emulation | Built, not run |
|---|---|---|---|
| Linux x86_64 | `linux-x86_64` | `linux-arm64` (qemu-user) | both Windows, both macOS (*) |
| CI runner of the platform | that platform | | |

(*) `windows-x86_64` can be run on a Windows machine from a test bundle, see below.

### linux-arm64 under qemu-user

zig links against glibc but does not contain glibc's run-time files, so an x86_64 machine needs
an arm64 dynamic loader and `libc.so.6` for qemu. `fetch-glibc-sysroot.sh` fetches exactly
glibc 2.28, the oldest version the binaries claim to support (from the Debian 10 package, hash
pinned in the script), so the emulated run also tests that floor:

```sh
bash tools/release/fetch-glibc-sysroot.sh arm64 ~/sysroot-arm64
export NC_EMULATOR="qemu-aarch64-static;-L;$HOME/sysroot-arm64"
NC_TESTS_LATER=1 bash tools/release/build.sh linux-arm64       # build and package now
NC_TEST_RESUME=1 NC_TEST_JOBS=6 nohup bash tools/release/build.sh test linux-arm64 > arm64-tests.log 2>&1 &
```

The emulated suite takes half an hour to an hour, depending on `NC_TEST_JOBS`, and one test
takes far longer than the others: FAEST has no hardware AES on arm64 (see "Toolchain notes"),
and its test, half a minute on x86_64 with AES-NI, needs more than an hour on the generic AES
code natively and longer under emulation (one FAEST-128f signature: 0.04 s with AES-NI, 0.75 s
with the generic code on x86_64, 1.2 s for the arm64 library under qemu; the 256s set is sixty
times slower than 128f). Run the rest first with `NC_TEST_FILTER='!faest'` (shell-style
patterns for test names, separated by commas, a leading `!` excludes — not a regular
expression; the build record then says that the suite was not complete), then FAEST alone with
`NC_TEST_RESUME=1`, no filter and a time limit that fits (the limit of the test is 1800 s times
`NC_TEST_TIMEOUT_SCALE`), or stop the run when only `faest` is left; its log shows which
parameter sets passed. `build.sh test` can be interrupted and started again with
`NC_TEST_RESUME=1`: tests that passed are not repeated. Each test has its own log in
`$NC_WORK/linux-arm64/c/release-tests/`, and `results.json` there has status and run time of
each. The build record is rewritten when the run ends. Emulation says nothing about timing.

The files of the sysroot are test infrastructure; nothing from them enters a release binary.
The same script fetches glibc 2.28 for x86_64, to run a `linux-x86_64` program against the
oldest supported glibc on a newer system:

```sh
bash tools/release/fetch-glibc-sysroot.sh x86_64 ~/sysroot-x86_64
~/sysroot-x86_64/lib/x86_64-linux-gnu/ld-2.28.so --library-path ~/sysroot-x86_64/lib/x86_64-linux-gnu ./test_mlkem
```

### windows-x86_64 built on Linux, run on Windows

```sh
# on the build machine
bash tools/release/build.sh export-tests windows-x86_64 /some/dir/win64
# copy /some/dir/win64 to the Windows machine; there, with a checkout of the SAME source tree:
python win64/run_tests.py --bundle win64 --source-dir <checkout> --jobs 2 [--resume]
```

The bundle holds every test executable of the build tree, `libnewciphers.dll`, `ct_dudect.exe`,
the Python library `newciphers_native.dll`, `run_tests.py` and `manifest.json` (the tests, their
arguments and their working directories relative to the source tree, taken from the build
tree: nothing is listed by hand). The tests read their known-answer files from
`tests/kat/<scheme>/` of the checkout. The Python suites against the cross-built library:

```sh
cd <checkout>/src_python
NEWCIPHERS_NATIVE_LIB=<dir>/win64/newciphers_native.dll python -m unittest tests.test_native_backend
NEWCIPHERS_NATIVE_LIB=<dir>/win64/newciphers_native.dll NEWCIPHERS_BACKEND=native+reference python -m unittest tests.test_native_cross
```

The checkout must be the one the library was built from. If the package and the library come
from different headers, both suites skip all their tests and still end with `OK`: read the
line `Ran N tests` (34 and 33 on 2026-12-19, with all 24 scheme libraries) and reject `skipped`. `build.sh` does this for the
runs it starts itself. A run on a second machine is not written into the build record; record
it by hand.

## Complete re-verification on the release compiler

The tests and the constant-time evidence of the library (`docs/CT_EVIDENCE.md`) were made with
GCC and with Linux clang, not with zig. Before a release, and after every change of the zig
version or of a scheme, repeat all checks on the zig-built binaries. Each line is one command;
all of them take their test and target lists from the tree, so new schemes are included.

| Check | Where | Command |
|---|---|---|
| Build, C suite, archives, Python suites: `linux-x86_64` | Linux x86_64 | `NC_TESTS=run bash tools/release/build.sh linux-x86_64` |
| Build, archives: `linux-arm64`; C suite under qemu | Linux x86_64 | the three lines of "linux-arm64 under qemu-user" |
| Build, archives (static checks only): other four | Linux x86_64 | `bash tools/release/build.sh windows-x86_64 windows-arm64 macos-x86_64 macos-arm64` |
| C suite and Python suites: `windows-x86_64` | Windows x86_64 | the commands of "windows-x86_64 built on Linux, run on Windows" |
| Valgrind constant-time check, all targets | Linux x86_64 | `CT_JOBS=2 bash tools/release/build.sh ct linux-x86_64 <workdir>` |
| dudect on the Windows binary | quiet Windows x86_64 | `win64\bin\ct_dudect.exe all normal` |
| dudect on the Linux binary | quiet Linux x86_64 | `$NC_WORK/linux-x86_64/c/ct_dudect all normal` |
| All six natively (the only way to run windows-arm64 and macOS) | GitHub | *Actions*, *release*, *Run workflow* (dry run) |

Notes:

- `build.sh ct` writes a one-file compiler (`zig cc -target x86_64-linux-gnu.2.28`), runs
  `tools/ct/ct_build.sh <workdir>` with it as `CC` and then `tools/ct/ct_run.sh <workdir>`
  (all targets, or the ones named after the work directory). `NC_CT_MODE`, `CT_JOBS`,
  `CT_KEEP` and `CT_CMAKE_ARGS` work as described in those scripts. The instrumented build uses
  `-O2 -g`, as for the other compilers in `docs/CT_EVIDENCE.md`; the release uses `-O3`, so
  this is evidence about the compiler, not a measurement of the shipped object code. The
  measurement of the shipped code is dudect.
- `ct_dudect` is built from `tests/ct/dudect.c` for the x86_64 platforms as part of the normal
  build tree; it is not a ctest and not part of the archives. Its results depend on the load of
  the machine; read section 5 of `docs/CT_EVIDENCE.md` before interpreting them. On a processor
  with performance and efficiency cores, also run it pinned to one performance core
  (`start /b /wait /high /affinity 4 win64\bin\ct_dudect.exe all normal` in `cmd`): the cores
  differ by a factor of 1.5 to 2 in speed, and on 2026-12-19 only the pinned run exposed a
  defect of the measurement loop itself (a jump on the class bit before the timed call, which
  made `ascon_aead128` show max|t| up to 15 with identical inputs in both classes; fixed in
  `tests/ct/dudect.c`, see the comment in `run_target`).
- There is no timing measurement for any arm64 platform: Valgrind and dudect (`rdtsc`) are
  x86_64-only here, and emulation does not reproduce timing.

## What the static checks cover (platforms that are never run locally)

`check_dist.py` reads the archives only. Always: both C archives hold the same files; headers,
one static library per scheme, the shared library under the platform's name, the CMake package
and the licence directory are present, and every licence the index lists exists; the CMake
package contains no absolute path and every library it names is in the archive; every object of
every static library and every shared library is ELF, PE/COFF or Mach-O for the right CPU.
With the LLVM tools: the shared library exports only `nc_*` symbols; the Python library exports
exactly `nc_native_functions`, `nc_native_constants` and `nc_native_api_hash`; external symbols
of the static libraries start with `nc_` (on Windows also `.refptr.nc_*`, the compiler's
indirection cells for those symbols); dependencies are the system C library only; macOS
libraries have an `@rpath/` install name and, on arm64, a code signature (ad-hoc, written by
zig's linker; it is not a Developer ID signature and the files are not notarised).

A library that passes all of this can still crash on its first call. Only a run tells.

## Toolchain notes

- CMake is given `zig;cc` as compiler and `--target=<zig target>`; the archive rules call
  `zig ar` and `zig ranlib` directly. No wrapper script is needed for the build. `build.sh
  cc-wrapper <platform> <dir>` writes a one-file compiler for tools that insist on one.
- The release binaries are CMake's `Release` build (`-O3 -DNDEBUG`). zig 0.17.1 passes `-O2`
  to clang for `-O3` (seen with `zig cc -O3 --verbose`) and keeps frame pointers. It also
  compiles with DWARF debug information unless told otherwise; the toolchain file adds `-g0`
  and strips the shared libraries, otherwise the archives are four times as large and contain
  the source paths of the build machine.
- **Linux x86_64, `__builtin_cpu_supports()`:** with zig 0.17.1 this builtin always answers 0.
  FAEST's upstream code chooses its AES-NI / AVX2 code with it at run time on Linux. The
  toolchain file therefore defines `WITHOUT_BUILTIN_CPU_SUPPORTS` for this platform, upstream's
  switch to its own CPUID detection (what the Windows and macOS builds always use). Without it
  the library is correct but FAEST is more than 50 times slower, and its test does not finish
  within its time limit. Code that is added to the library must not rely on this builtin.
- **FAEST without hardware AES:** on `linux-arm64` and `macos-arm64` FAEST has no accelerated
  AES at all (x86 has AES-NI, Windows uses CNG) and runs upstream's bit-level portable AES.
  Upstream (faest-ref v3.0.0) has no ARMv8 Cryptography Extensions code that could be switched
  on: its only ARM code is a NEON capability flag that nothing reads. This is a property of the
  code, not of zig. Measured on 2026-12-19 on one core of a Core i9-13905H with the same generic
  code (a zig x86_64 build without `WITHOUT_BUILTIN_CPU_SUPPORTS`), one signature / one
  verification: 128f 0.75 s / 0.71 s, 128s 7.7 s / 7.8 s, 192f 3.0 s / 3.1 s, 192s 26 s / 26 s,
  256f 4.5 s / 4.2 s, 256s 47 s / 46 s (EM sets about a third less); with AES-NI the same
  operations take 0.02 s to 0.27 s. The `linux-arm64` library under qemu: 128f 1.2 s / 1.0 s.
  The FAEST test makes about fourteen such pairs per parameter set (the generic build needed
  3 min 32 s for 128s and 22 s for 128f; the whole test takes 27 s with AES-NI), so on this
  path it needs more than an hour instead of half a minute (see `docs/RELEASING.md`).
- **Windows:** zig's MinGW target links the Universal C run time (`api-ms-win-crt-*.dll`),
  `KERNEL32.dll` and `bcrypt.dll`; the MinGW GCC build of the developers links `msvcrt.dll`.
  `-Wl,--strip-debug` also keeps zig from writing a `.pdb` and its path into the DLLs. lld exports
  every external symbol of a DLL without `__declspec(dllexport)`, including three of zig's
  C start-up symbols; `src/common/nc_shared.c` removes them with a linker directive.
- **macOS:** no Apple SDK is involved; `CMAKE_OSX_*` are emptied by the toolchain file.
  zig's Mach-O linker differs from Apple's in four ways that the toolchain files handle or
  that `check_dist.py` tolerates: it ignores `-current_version` / `-compatibility_version`
  unless they are passed with `-Wl,` (`zig-rules-override.cmake`); its default compatibility
  version is 1.0.0, not 0.0.0 (set explicitly); it has no `install_name_tool`, so libraries
  are linked with their final install name `@rpath/...`; and it has no `-exported_symbol`,
  so `newciphers_native.dylib` exports the `nc_*` functions next to its three entry points,
  and every dylib exports the linker symbols `__mh_dylib_header` and `___dso_handle`.
  arm64 dylibs carry the ad-hoc signature zig writes; nothing is notarised.
