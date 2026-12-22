# FAEST (NIST Additional PQC Signatures, round 3) - libnewciphers integration
# Vendored: faest-ref v3.1.0 (see README.md, "Upstream").
set(NC_FAEST_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_FAEST_PARAMS 128s 128f 192s 192f 256s 256f em_128s em_128f em_192s em_192f em_256s em_256f)

# Accelerated code: AES-NI and AES-NI+AVX2 (PRG, OWF), SSE2/AVX2 helpers and the
# SSE2 and AVX2+PCLMULQDQ field arithmetic on x86-64; ARMv8 AES and the NEON helpers and field
# arithmetic on AArch64. All of it is selected at RUN time (nc_faest_cpu.c asks the shared
# CPU feature module src/common/nc_cpu.h, so NC_CPU_DISABLE and its test mask apply; never
# __builtin_cpu_supports(), see the note in upstream/cpu.h), the portable C code stays in the
# library as the fallback and is run by the tests on every platform (nc_faest_internal.h).
# ON by default under the rule of docs/CONVENTIONS.md; README.md, "Backends", says how each of
# the four conditions is met. OFF builds the portable code only (the u64 field arithmetic and
# upstream's C AES, or Windows CNG on Windows).
option(NC_FAEST_HWACCEL "FAEST: build the run-time selected AES/SIMD code for x86-64 and AArch64" ON)
# VAES (256-bit) for the AES of PRG and OWF on x86-64, also selected at run time. OFF, and to be
# left OFF where timing matters: this code has NO TIMING EVIDENCE. The Valgrind in use for the
# constant-time check (3.20) presents a processor without VAES, so the library never selects
# the code there and no ct_check target can execute it (nc_compat/config.h, README.md). It has
# known-answer evidence from one machine only, and the release workflow does not build it.
option(NC_FAEST_VAES "FAEST: also build the VAES code for x86-64. No timing evidence: the Valgrind used for the constant-time check has no VAES processor, so this code was never run under it" OFF)

# The architecture is taken from the compiler, not from CMAKE_SYSTEM_PROCESSOR (which names the
# build machine in some cross and macOS configurations): nc_compat/config.h decides with the
# same macros which code is compiled, and the two must agree.
include(CheckCSourceCompiles)
function(nc_faest_check_arch var macro)
  set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
  check_c_source_compiles("
#if !(defined(${macro}) && (defined(__GNUC__) || defined(__clang__)))
#error no
#endif
#if defined(__aarch64__) && !(defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#error no
#endif
int nc_faest_arch_probe(void) { return 0; }
" ${var})
endfunction()
nc_faest_check_arch(NC_FAEST_IS_X86_64 __x86_64__)
nc_faest_check_arch(NC_FAEST_IS_AARCH64 __aarch64__)

# Field arithmetic backends (GF(2^128), GF(2^192), GF(2^256) and their extensions, and the
# prover / verifier / hash code built on them). Upstream compiles the same sources once per
# backend, each with its own symbol prefix (upstream/field_backend_namespace.h) and, for AVX2,
# with the instruction-set flags for THESE objects only; upstream/field_dispatch.c chooses one
# at run time. "u64" is the portable one: it is always built, it is the fallback of every
# architecture without an own backend, and the tests force it to compare the others with it.
set(NC_FAEST_BACKENDS u64)
set(NC_FAEST_BACKEND_FLAGS_u64 "")
if(NC_FAEST_HWACCEL AND NC_FAEST_IS_X86_64)
  list(APPEND NC_FAEST_BACKENDS sse2 avx2)
  set(NC_FAEST_BACKEND_FLAGS_sse2 "")                  # SSE2 is part of x86-64
  set(NC_FAEST_BACKEND_FLAGS_avx2 -mavx2 -mpclmul)     # only reached after the CPUID check
elseif(NC_FAEST_HWACCEL AND NC_FAEST_IS_AARCH64)
  list(APPEND NC_FAEST_BACKENDS neon)
  set(NC_FAEST_BACKEND_FLAGS_neon "")                  # NEON is part of AArch64
endif()

set(NC_FAEST_BACKEND_SOURCES
  ${NC_FAEST_UP}/field_backend.c
  ${NC_FAEST_UP}/fields.c
  ${NC_FAEST_UP}/leaf_hash.c
  ${NC_FAEST_UP}/universal_hashing.c
  ${NC_FAEST_UP}/vole_hash.c
  ${NC_FAEST_UP}/faest_aes_128.c
  ${NC_FAEST_UP}/faest_aes_192.c
  ${NC_FAEST_UP}/faest_aes_256.c
)

set(NC_FAEST_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest.c
  ${NC_FAEST_UP}/aes.c
  ${NC_FAEST_UP}/bavc.c
  ${NC_FAEST_UP}/compat_explicit_bzero.c
  ${NC_FAEST_UP}/compat_mempcpy.c
  ${NC_FAEST_UP}/compat_timingsafe_bcmp.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest_cpu.c
  ${NC_FAEST_UP}/faest_impl.c
  ${NC_FAEST_UP}/field_dispatch.c
  ${NC_FAEST_UP}/fields_bf2.c
  ${NC_FAEST_UP}/fields_bf64.c
  ${NC_FAEST_UP}/fields_bf8.c
  ${NC_FAEST_UP}/fields_constants.c
  ${NC_FAEST_UP}/instances.c
  ${NC_FAEST_UP}/owf.c
  ${NC_FAEST_UP}/random_oracle.c
  ${NC_FAEST_UP}/utils.c
  ${NC_FAEST_UP}/vole.c
  ${NC_FAEST_UP}/sha3/KeccakHash.c
  ${NC_FAEST_UP}/sha3/KeccakSponge.c
  ${NC_FAEST_UP}/sha3/KeccakP-1600-opt64.c
)
foreach(p ${NC_FAEST_PARAMS})
  list(APPEND NC_FAEST_SOURCES ${NC_FAEST_UP}/faest_${p}.c)
endforeach()

# What every FAEST object is compiled with.
# - HAVE_CONFIG_H: nc_compat/config.h is upstream's <config.h> (which ISA code is compiled).
# - nc_compat first on the include path: its assert.h shadows <assert.h>, so that a false
#   assert() of the upstream code ends the API call with an error (nc_faest.c).
# - FAEST_RUNTIME_FIELDS + FAEST_HAVE_BACKEND_<B>: upstream's run-time dispatch of the fields.
# - nc_faest_namespace.h (force-included): nc_faest_ prefix for every upstream symbol and the
#   tracked heap.
# - No -maes / -mavx2 here. -Wno-psabi: vector types are passed between upstream functions.
set(NC_FAEST_DEFS HAVE_CONFIG_H FAEST_STATIC FAEST_EXPORT= FAEST_RUNTIME_FIELDS)
if(NOT NC_FAEST_HWACCEL)
  list(APPEND NC_FAEST_DEFS NC_FAEST_PORTABLE_ONLY)
elseif(NC_FAEST_VAES AND NC_FAEST_IS_X86_64)
  list(APPEND NC_FAEST_DEFS NC_FAEST_VAES)
endif()
foreach(b ${NC_FAEST_BACKENDS})
  string(TOUPPER ${b} B)
  list(APPEND NC_FAEST_DEFS FAEST_HAVE_BACKEND_${B})
endforeach()
if(NC_CT_TESTING)
  # upstream's faest_declassify() (macros.h) -> NC_CT_DECLASSIFY. What is declassified, and
  # why each value is public, is listed in docs/CT_DECLASSIFICATIONS.md.
  list(APPEND NC_FAEST_DEFS WITH_VALGRIND)
endif()
function(nc_faest_configure target)
  target_include_directories(${target} BEFORE PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/nc_compat)
  target_include_directories(${target} PRIVATE
    ${NC_ROOT_DIR}/include ${NC_ROOT_DIR}/src/common ${CMAKE_CURRENT_SOURCE_DIR} ${NC_FAEST_UP} ${NC_FAEST_UP}/sha3)
  target_compile_definitions(${target} PRIVATE ${NC_FAEST_DEFS})
  target_compile_options(${target} PRIVATE
    -Wno-psabi -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest_namespace.h)
  if(MINGW)
    # Objects refer to data and functions of other FAEST objects (field constants, the backend
    # tables, the upstream API in nc_faest.c). Without this GCC emits global .refptr.<sym>
    # stubs for them, which would show up un-prefixed in nm -g (as in src/hqc).
    target_compile_options(${target} PRIVATE -mcmodel=small)
  endif()
endfunction()

set(NC_FAEST_OBJS)
foreach(b ${NC_FAEST_BACKENDS})
  string(TOUPPER ${b} B)
  add_library(nc_faest_fields_${b} OBJECT ${NC_FAEST_BACKEND_SOURCES} ${NC_FAEST_UP}/fields_${b}.c)
  nc_faest_configure(nc_faest_fields_${b})
  target_compile_definitions(nc_faest_fields_${b} PRIVATE
    FAEST_FIELDS=FAEST_FIELDS_USE_${B} FAEST_FIELD_BACKEND=${b})
  if(NC_FAEST_BACKEND_FLAGS_${b})
    target_compile_options(nc_faest_fields_${b} PRIVATE ${NC_FAEST_BACKEND_FLAGS_${b}})
  endif()
  list(APPEND NC_FAEST_OBJS $<TARGET_OBJECTS:nc_faest_fields_${b}>)
endforeach()

add_library(nc_faest STATIC ${NC_FAEST_SOURCES} ${NC_FAEST_OBJS})
nc_faest_configure(nc_faest)
target_link_libraries(nc_faest PUBLIC nc_common)
if(WIN32)
  # upstream aes.c: Windows CNG (BCrypt) AES-ECB is the AES of PRG and OWF on a Windows machine
  # whose processor has no AES instructions (upstream's own fallback order)
  target_link_libraries(nc_faest PUBLIC bcrypt)
endif()
target_include_directories(nc_faest PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_faest ${NC_ROOT_DIR}/tests/test_faest.c)
  target_link_libraries(test_faest PRIVATE nc_faest)
  # nc_faest_internal.h: the backend selectors (private header, test programs only)
  # nc_cpu.h: the test mask of the shared CPU feature module, which FAEST has to follow
  target_include_directories(test_faest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND NOT APPLE)
    # Allocation-failure test: GNU ld redirects malloc/free of everything linked into the test
    # to the counting wrappers in test_faest.c. No hook exists in the library itself.
    target_link_options(test_faest PRIVATE -Wl,--wrap=malloc -Wl,--wrap=free)
    target_compile_definitions(test_faest PRIVATE NC_FAEST_TEST_WRAP_MALLOC)
  endif()
  # KAT files are opened by relative name from this working directory
  add_test(NAME faest COMMAND test_faest WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/faest)
  set_tests_properties(faest PROPERTIES TIMEOUT 1800)
  # The same program with NC_CPU_DISABLE=all in its environment (it sets the variable itself
  # before its first call into the library): the library's own selection must then be the
  # portable code (u64 fields, C helpers, C AES or Windows CNG) and must reproduce the known
  # answers. With the C AES that is the first record of the six "f" sets.
  add_test(NAME faest_cpu_env COMMAND test_faest cpu-env WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/faest)
  set_tests_properties(faest_cpu_env PROPERTIES TIMEOUT 900)
endif()
