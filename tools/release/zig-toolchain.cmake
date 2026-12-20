# CMake toolchain file: zig (its bundled clang, linker and C libraries) as the C toolchain for the
# six release platforms of libnewciphers. Used by tools/release/build.sh; by hand:
#
#   cmake -S . -B build -G Ninja -DCMAKE_TOOLCHAIN_FILE=tools/release/zig-toolchain.cmake \
#         -DNC_RELEASE_PLATFORM=linux-arm64 [-DNC_ZIG=/path/to/zig]
#
# NC_RELEASE_PLATFORM  linux-x86_64 | linux-arm64 | windows-x86_64 | windows-arm64 |
#                      macos-x86_64 | macos-arm64
# NC_ZIG               the zig executable (default: $NC_ZIG, then "zig" on PATH)
#
# The same file is used when the build machine IS the target platform (the CI runners): the
# compiler, its version and the C library version it links against are then still the pinned
# ones, not whatever the runner image ships.

# try_compile() projects read this file again without the cache: forward what it needs.
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES NC_RELEASE_PLATFORM NC_ZIG)

if(NOT NC_RELEASE_PLATFORM)
  set(NC_RELEASE_PLATFORM "$ENV{NC_RELEASE_PLATFORM}")
endif()
if(NOT NC_ZIG)
  if(NOT "$ENV{NC_ZIG}" STREQUAL "")
    set(NC_ZIG "$ENV{NC_ZIG}")
  else()
    find_program(NC_ZIG zig)
  endif()
endif()
if(NOT NC_ZIG)
  message(FATAL_ERROR "zig-toolchain.cmake: zig not found; pass -DNC_ZIG=<path>, set NC_ZIG or put zig on PATH")
endif()
file(TO_CMAKE_PATH "${NC_ZIG}" NC_ZIG)

# Platform -> zig target, CMake system name and processor.
#
# Linux: glibc 2.28 is the oldest C library the binaries load with (RHEL/Alma/Rocky 8, Debian 10,
#   Ubuntu 18.10 and everything newer). The floor set by the code is 2.25 (getrandom(), used by
#   nc_randombytes.c); 2.28 is the oldest glibc of a distribution that is still maintained.
# Windows: the mingw-w64 run time bundled with zig, linked against the Universal CRT
#   (Windows 10 and later; arm64 needs Windows 10 on ARM or later).
# macOS: deployment target 11.0, the first version that exists for both architectures.
if(NC_RELEASE_PLATFORM STREQUAL "linux-x86_64")
  set(NC_ZIG_TARGET "x86_64-linux-gnu.2.28")
  set(CMAKE_SYSTEM_NAME Linux)
  set(CMAKE_SYSTEM_PROCESSOR x86_64)
elseif(NC_RELEASE_PLATFORM STREQUAL "linux-arm64")
  set(NC_ZIG_TARGET "aarch64-linux-gnu.2.28")
  set(CMAKE_SYSTEM_NAME Linux)
  set(CMAKE_SYSTEM_PROCESSOR aarch64)
elseif(NC_RELEASE_PLATFORM STREQUAL "windows-x86_64")
  set(NC_ZIG_TARGET "x86_64-windows-gnu")
  set(CMAKE_SYSTEM_NAME Windows)
  set(CMAKE_SYSTEM_PROCESSOR AMD64)
elseif(NC_RELEASE_PLATFORM STREQUAL "windows-arm64")
  set(NC_ZIG_TARGET "aarch64-windows-gnu")
  set(CMAKE_SYSTEM_NAME Windows)
  set(CMAKE_SYSTEM_PROCESSOR ARM64)
elseif(NC_RELEASE_PLATFORM STREQUAL "macos-x86_64")
  set(NC_ZIG_TARGET "x86_64-macos.11.0")
  set(CMAKE_SYSTEM_NAME Darwin)
  set(CMAKE_SYSTEM_PROCESSOR x86_64)
elseif(NC_RELEASE_PLATFORM STREQUAL "macos-arm64")
  set(NC_ZIG_TARGET "aarch64-macos.11.0")
  set(CMAKE_SYSTEM_NAME Darwin)
  set(CMAKE_SYSTEM_PROCESSOR arm64)
else()
  message(FATAL_ERROR "zig-toolchain.cmake: NC_RELEASE_PLATFORM='${NC_RELEASE_PLATFORM}' is not one of "
    "linux-x86_64 linux-arm64 windows-x86_64 windows-arm64 macos-x86_64 macos-arm64")
endif()

# "zig cc" is clang with zig's own driver. CMake accepts a compiler with one leading argument.
set(CMAKE_C_COMPILER "${NC_ZIG}" cc)
set(CMAKE_C_COMPILER_TARGET "${NC_ZIG_TARGET}")   # passed as --target=<zig target> to every call
# Assembly (.S files, enabled by the root CMakeLists.txt): the same driver and target. Without
# these lines CMake would take the C compiler's executable alone ("zig", without "cc") as the
# assembler. CMake identifies an assembler by running it with --version only, without the "cc";
# "zig --version" prints a bare version number that CMake does not recognise, and without an
# identification CMake loads no rules for the assembler and drops --target (the objects would be
# built for the build machine). The identification is therefore stated: zig cc is clang.
set(CMAKE_ASM_COMPILER "${NC_ZIG}" cc)
set(CMAKE_ASM_COMPILER_ID Clang)
set(CMAKE_ASM_COMPILER_TARGET "${NC_ZIG_TARGET}")

# Archiver: "zig ar" / "zig ranlib" (llvm-ar). CMake wants one executable in CMAKE_AR, so the
# archive rules are spelled out instead; this needs no wrapper script and works on every host.
set(CMAKE_C_ARCHIVE_CREATE "\"${NC_ZIG}\" ar qc <TARGET> <LINK_FLAGS> <OBJECTS>")
set(CMAKE_C_ARCHIVE_APPEND "\"${NC_ZIG}\" ar q <TARGET> <LINK_FLAGS> <OBJECTS>")
set(CMAKE_C_ARCHIVE_FINISH "\"${NC_ZIG}\" ranlib <TARGET>")

# zig compiles with DWARF debug information unless told otherwise, also for CMake's Release
# flags (-O3 -DNDEBUG): the libraries would be four times as large and carry the source paths
# of the build machine. -g0 gives what "Release" means with every other compiler. It comes
# before CMake's own flags on the command line, so a RelWithDebInfo build still gets its -g.
set(CMAKE_C_FLAGS_INIT "-g0")
set(CMAKE_ASM_FLAGS_INIT "-g0")

# zig 0.17.1 defect, for whoever adds code: on x86_64 Linux __builtin_cpu_supports() is always 0
# (zig's compiler-rt never fills __cpu_model; checked with "aes", "avx2", "sse2", also after
# __builtin_cpu_init()). Code that selects an implementation with that builtin silently always
# takes its portable path when built with this toolchain: correct results, wrong speed, and no
# test fails. Nothing in the library uses the builtin: FAEST's upstream code did (faest-ref
# 3.0.0, where this file set upstream's switch WITHOUT_BUILTIN_CPU_SUPPORTS for linux-x86_64);
# since the update to faest-ref 3.1.0 src/faest/upstream/cpu.h routes every check to the shared
# CPU feature module (src/common/nc_cpu.c) on every platform, and the FAEST test fails in the
# release workflow if hardware AES was not selected (NC_FAEST_REQUIRE_HW). No compiler
# definition is needed here any more.

if(CMAKE_SYSTEM_NAME STREQUAL "Windows" OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # The C start-up objects that zig links into every shared library have debug information of
  # their own (with paths of zig's cache); on Windows zig also writes a .pdb next to the DLL and
  # records its absolute path in the DLL. Drop both. With zig this option also removes the
  # static symbol table of an ELF library; the dynamic symbol table (the exports) stays.
  set(CMAKE_SHARED_LINKER_FLAGS_INIT "-Wl,--strip-debug")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  # zig carries the libSystem stubs itself: no SDK, no -isysroot, no -arch.
  set(CMAKE_OSX_SYSROOT "" CACHE STRING "not used with zig" FORCE)
  set(CMAKE_OSX_ARCHITECTURES "" CACHE STRING "set by the zig target" FORCE)
  set(CMAKE_OSX_DEPLOYMENT_TARGET "" CACHE STRING "set by the zig target" FORCE)
  # Install name @rpath/<library> already in the build tree. CMake would otherwise link with
  # the absolute path of the build directory as install name and correct it at install time
  # with install_name_tool, which exists on macOS only. tools/release/check_dist.py verifies
  # the install name of every packaged dylib.
  set(CMAKE_INSTALL_NAME_DIR "@rpath")
  set(CMAKE_BUILD_WITH_INSTALL_NAME_DIR ON)
  # Should a rule call install_name_tool after all, it must fail loudly, not be skipped.
  set(CMAKE_INSTALL_NAME_TOOL "install_name_tool-is-not-available-with-zig" CACHE FILEPATH "unused" FORCE)
  # Apple's linker writes compatibility version 0.0.0 when none is given, and CMake gives none
  # for SOVERSION 0. zig writes 1.0.0 in that case; a program linked against such a library
  # would then refuse a library whose current version is 0.x. State the default explicitly
  # (a later -compatibility_version from CMake, for SOVERSION >= 1, comes after it and wins).
  set(CMAKE_SHARED_LINKER_FLAGS_INIT "-Wl,-compatibility_version,0.0.0")
endif()

# Corrections of CMake's built-in link rules, applied after its platform files.
set(CMAKE_USER_MAKE_RULES_OVERRIDE "${CMAKE_CURRENT_LIST_DIR}/zig-rules-override.cmake")

# Never pick up headers or libraries of the build machine.
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
