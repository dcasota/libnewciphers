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
  `check_dist.py` also checks the exports of the Python library, dependencies, glibc symbol
  versions and macOS code signatures of every platform's binaries; without them it says that
  it skipped that.
- For the export table of the shared C library one tool suffices: `llvm-readobj` or `objdump`
  (Windows binaries), `llvm-nm` or `nm` (Linux; macOS with the `nm` of Xcode). Without one,
  `check_dist.py` skips that check and says so; `NC_REQUIRE_EXPORT_CHECK=1` (set by the
  release workflow) makes that an error.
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

## The release workflow and FAEST

`.github/workflows/release.yml` runs `build.sh <platform>` on a runner of each of the six
platforms; that job (`build`) gates publishing, and on every platform it runs the complete C
suite, FAEST included.

Until 2026-12-20 it did not: with faest-ref 3.0.0 FAEST had no hardware AES on `linux-arm64`
and `macos-arm64`, its test took 73 and 100 minutes there, and the workflow ran it in a
separate job (`faest-arm64`) that did not block a release, while the gating job ran the suite
with `NC_TEST_FILTER: '!faest'`. With faest-ref 3.1.0 the library selects ARMv8 AES and NEON
code there, the test takes one to one and a half minutes, and the exception and the separate
job were removed (see "FAEST backends on the six platforms" under "Toolchain notes").

Two things in the workflow concern FAEST now:

- `NC_FAEST_REQUIRE_HW: 1` in the environment of the test step: `test_faest` fails unless the
  library selected hardware AES and a SIMD field backend on the runner. Without it a broken
  detection would pass on the portable code, only slower.
- The line the test prints first, "implementation selected by the library on this machine:
  ...", is in the artifact `test-logs-<platform>` (`faest.log`). That, not the build
  configuration, is the evidence of what ran on a platform.

`docs/RELEASING.md` has the state of the procedure and the runs.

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

The emulated suite took half an hour to an hour, depending on `NC_TEST_JOBS`, when it was run
on the tree with faest-ref 3.0.0, and one test took far longer than the others: FAEST had no
hardware AES on arm64 then. **The emulated run has not been repeated since the update to
faest-ref 3.1.0**: whether qemu-user reports the AES instructions to the library (through
`getauxval(AT_HWCAP)`), and how long the FAEST test takes under emulation, is not known; if
it does not report them, the test announces a reduced run with the C AES (`tests/test_faest.c`).
To keep one slow test from holding up the others, a part of the suite can be run with
`NC_TEST_FILTER` (shell-style patterns for test names, separated by commas, a leading `!`
excludes, for example `'!faest'` — not a regular expression; the build record then says that
the suite was not complete), and the rest afterwards with `NC_TEST_RESUME=1` and no filter (the
limit of a test is its own limit times `NC_TEST_TIMEOUT_SCALE`; 1800 s for `faest`).
`build.sh test` can be interrupted and started again with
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
| Valgrind on `linux-arm64` and `linux-x86_64`; dudect on all six | GitHub | *Actions*, *ct-evidence*, *Run workflow* (`.github/workflows/ct-evidence.yml`) |

Notes:

- `build.sh ct` writes a one-file compiler (`zig cc -target x86_64-linux-gnu.2.28`), runs
  `tools/ct/ct_build.sh <workdir>` with it as `CC` and then `tools/ct/ct_run.sh <workdir>`
  (all targets, or the ones named after the work directory). `NC_CT_MODE`, `CT_JOBS`,
  `CT_KEEP` and `CT_CMAKE_ARGS` work as described in those scripts. The instrumented build
  passes `-O2 -g`, as for the other compilers in `docs/CT_EVIDENCE.md`, and the release
  passes `-O3`. For zig that is no difference in the code: `zig cc` 0.17.1 compiles C at one
  optimisation level whatever `-O1`, `-O2` or `-O3` it is given (measured, see section 1a of
  `docs/CT_EVIDENCE.md`). The instrumented build still is not the shipped object code: it
  contains the instrumentation (`NC_CT_TESTING`). The measurement of the shipped code is
  dudect.
- The same check runs on `linux-arm64` when the build machine is arm64
  (`build.sh ct linux-arm64 <workdir>`); the workflow `ct-evidence` runs the same scripts on
  a runner. It uses a pinned Valgrind (`tools/ct/fetch-valgrind.sh <root>`, then `VG_ROOT=<root>`): the
  arm64 instructions memcheck can execute depend on its version.
- `ct_dudect` is built from `tests/ct/dudect.c` for all six platforms as part of the normal
  build tree (`tools/ct/dudect_build.sh <platform> <dir>` builds it alone, with the same
  options); it is not a ctest and not part of the archives. Its results depend on the load of
  the machine; read section 5 of `docs/CT_EVIDENCE.md` before interpreting them. On a processor
  with performance and efficiency cores, also run it pinned to one performance core
  (`start /b /wait /high /affinity 4 win64\bin\ct_dudect.exe all normal` in `cmd`): the cores
  differ by a factor of 1.5 to 2 in speed, and on 2026-12-19 only the pinned run exposed a
  defect of the measurement loop itself (a jump on the class bit before the timed call, which
  made `ascon_aead128` show max|t| up to 15 with identical inputs in both classes; fixed in
  `tests/ct/dudect.c`, see the comment in `run_target`).
- arm64 cannot be measured on an x86_64 developer machine (emulation does not reproduce
  timing, and memcheck must run on the target architecture). The workflow `ct-evidence` runs
  Valgrind on a `linux-arm64` runner and dudect on runners of all six platforms. Its dudect
  results come from shared virtual machines: read section 5e of `docs/CT_EVIDENCE.md` for
  what they can and cannot show. No arm64 run on a quiet, dedicated machine exists.

## What the static checks cover (platforms that are never run locally)

`check_dist.py` reads the archives only. Always: both C archives hold the same files; headers,
one static library per scheme, the shared library under the platform's name, the CMake package
and the licence directory are present, and every licence the index lists exists; the CMake
package contains no absolute path and every library it names is in the archive; every object of
every static library and every shared library is ELF, PE/COFF or Mach-O for the right CPU.
The export table of the shared library is compared with `src/common/nc_exports.txt`
(`check_exports.py`): it must be exactly the public functions of `include/nc_*.h` on every
platform (macOS: `nm -gU`, apart from the linker symbols
`__mh_dylib_header` and `___dso_handle`). With the LLVM tools: the Python library exports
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
- **`__builtin_cpu_supports()`:** with zig 0.17.1 this builtin always answers 0 on x86_64
  Linux. No code that is compiled into the library uses it. FAEST's upstream code does, where
  it expects the builtin to work; `src/faest/upstream/cpu.h` (a marked local change) routes
  every check to the shared CPU feature module of the library instead
  (`src/faest/nc_faest_cpu.c`, `src/common/nc_cpu.c`: CPUID, `getauxval`, `sysctl`,
  `IsProcessorFeaturePresent`), with every compiler and on every platform, so the toolchain
  file gives no platform a compiler definition. (With faest-ref 3.0.0 it set upstream's switch
  `WITHOUT_BUILTIN_CPU_SUPPORTS` for `linux-x86_64`; faest-ref 3.1.0 no longer has that
  switch.) A silent fall-back to portable code cannot pass a release: the workflow sets
  `NC_FAEST_REQUIRE_HW=1`, and `test_faest` then fails unless the library selected hardware
  AES and a SIMD field backend. Code that is added to the library must not rely on this
  builtin.
- **FAEST backends on the six platforms** (faest-ref 3.1.0, `src/faest/README.md`). The
  second column is what upstream's unmodified sources would do when built the way this
  library builds them (no meson `config.h`, zig); the third is the line `test_faest` printed
  on the GitHub runner in dry run 50639132881 (commit `d26bb0d`, 2026-12-20), read from the test-log
  artifacts; "before" is run 50612059382 (commit `5069204`, faest-ref 3.0.0).

  | Platform | Upstream's selection alone | Selected by the library on the runner | Test `faest` before | after |
  |---|---|---|---|---|
  | `linux-x86_64` | `__builtin_cpu_supports()`, always 0 with zig: C AES, SSE2 fields, no AVX2 | `fields=avx2 aes=aesni+avx2 simd=avx2` | 30.7 s | 56.6 s |
  | `linux-arm64` | ARMv8 AES code not compiled (no `config.h`, the compiler does not define `__ARM_FEATURE_AES`): C AES | `fields=neon aes=armv8-aes simd=neon` | 4396.9 s | 65.8 s |
  | `windows-x86_64` | CPUID: works | `fields=avx2 aes=aesni+avx2 simd=avx2` | 34.8 s | 40.4 s |
  | `windows-arm64` | ARMv8 AES code not compiled, and no detection for MinGW compilers (upstream tests `_M_ARM64`): Windows CNG | `fields=neon aes=armv8-aes simd=neon` | 106.4 s | 69.8 s |
  | `macos-x86_64` | CPUID: works | `fields=avx2 aes=aesni+avx2 simd=avx2` | 47.6 s | 92.5 s |
  | `macos-arm64` | decided at compile time (`__ARM_FEATURE_AES` is defined for this target): works | `fields=neon aes=armv8-aes simd=neon` | 5994.4 s | 93.2 s |

  The two times are not the same test: since the update the test repeats the known answers
  with every other implementation of the build, and on the non-Windows platforms two of
  these passes use upstream's C AES (linux-x86_64 19.0 s and 19.4 s; linux-arm64 20.0 s and 19.9 s; macos-x86_64 33.9 s and 29.7 s; macos-arm64 32.4 s and 31.9 s). The
  jobs of this run took 28 minutes, from the start of the first to the end of the last; the
  five runs before it took 89 to 107 minutes.
- **FAEST without AES instructions.** The C AES that remains as the fallback is as slow as
  it was: on the development machine (Core i9-13905H, one run on 2026-12-20 while other jobs
  were running, GCC 12.5, AES-NI masked through the test selector) one signature took 0.66 s
  (FAEST-EM-128f) to 80 s (FAEST-256s), against 3 ms to 85 ms with AES-NI. No release
  platform runs this path unless its processor lacks the AES instructions; on Windows the
  fallback is the AES of the operating system (CNG) instead.
- **Windows:** zig's MinGW target links the Universal C run time (`api-ms-win-crt-*.dll`),
  `KERNEL32.dll` and `bcrypt.dll`; the MinGW GCC build of the developers links `msvcrt.dll`.
  `-Wl,--strip-debug` also keeps zig from writing a `.pdb` and its path into the DLLs. Without an
  export list lld exports every external symbol of a DLL that has no `__declspec(dllexport)`,
  three of zig's C start-up symbols (`_CRT_INIT`, `atexit`, `__mingw_module_is_dll`) included;
  `libnewciphers.dll` is linked with a module-definition file generated from
  `src/common/nc_exports.txt` and exports the public functions only. A name in that file that
  the libraries do not define stops the link (lld: "undefined symbol"; GNU ld: "cannot export").
- **macOS:** no Apple SDK is involved; `CMAKE_OSX_*` are emptied by the toolchain file.
  zig's Mach-O linker differs from Apple's in four ways that the toolchain files handle or
  that `check_dist.py` tolerates: it ignores `-current_version` / `-compatibility_version`
  unless they are passed with `-Wl,` (`zig-rules-override.cmake`); its default compatibility
  version is 1.0.0, not 0.0.0 (set explicitly); it has no `install_name_tool`, so libraries
  are linked with their final install name `@rpath/...`; and it has no `-exported_symbol`
  (it accepts `-exported_symbols_list` and ignores it, and rejects `-unexported_symbol` and
  `-unexported_symbols_list`; tried with 0.17.1 on 2026-12-22). `libnewciphers.dylib` is
  therefore restricted by the compiler: its C objects are compiled with `-fvisibility=hidden`
  and force-include `nc_exports_visibility.h`, which `CMakeLists.txt` generates from
  `src/common/nc_exports.txt` and which declares each public function again with default
  visibility (the assembly of ML-KEM and ML-DSA marks its symbols `.private_extern`); it
  exports the public functions only. `newciphers_native.dylib` (built without
  `NC_BUILD_SHARED`) still exports the `nc_*` functions next to its three entry points, and
  every dylib exports the linker symbols `__mh_dylib_header` and `___dso_handle`.
  arm64 dylibs carry the ad-hoc signature zig writes; nothing is notarised.
