# FAEST (NIST Additional PQC Signatures, round 3) - libnewciphers integration
set(NC_FAEST_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_FAEST_PARAMS 128s 128f 192s 192f 256s 256f em_128s em_128f em_192s em_192f em_256s em_256f)

set(NC_FAEST_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest.c
  ${NC_FAEST_UP}/aes.c
  ${NC_FAEST_UP}/bavc.c
  ${NC_FAEST_UP}/compat.c
  ${NC_FAEST_UP}/cpu.c
  ${NC_FAEST_UP}/faest_aes_128.c
  ${NC_FAEST_UP}/faest_aes_192.c
  ${NC_FAEST_UP}/faest_aes_256.c
  ${NC_FAEST_UP}/faest_impl.c
  ${NC_FAEST_UP}/fields.c
  ${NC_FAEST_UP}/instances.c
  ${NC_FAEST_UP}/owf.c
  ${NC_FAEST_UP}/random_oracle.c
  ${NC_FAEST_UP}/universal_hashing.c
  ${NC_FAEST_UP}/utils.c
  ${NC_FAEST_UP}/vole.c
  ${NC_FAEST_UP}/sha3/KeccakHash.c
  ${NC_FAEST_UP}/sha3/KeccakSponge.c
  ${NC_FAEST_UP}/sha3/KeccakP-1600-opt64.c
)
foreach(p ${NC_FAEST_PARAMS})
  list(APPEND NC_FAEST_SOURCES ${NC_FAEST_UP}/faest_${p}.c)
endforeach()

add_library(nc_faest STATIC ${NC_FAEST_SOURCES})
target_link_libraries(nc_faest PUBLIC nc_common)
if(WIN32)
  # upstream aes.c uses Windows CNG (BCrypt) AES-ECB for its PRG on _WIN32 (as upstream does)
  target_link_libraries(nc_faest PUBLIC bcrypt)
endif()
target_include_directories(nc_faest
  PUBLIC  ${NC_ROOT_DIR}/include
  PRIVATE ${NC_FAEST_UP} ${NC_FAEST_UP}/sha3)
# nc_compat/assert.h shadows <assert.h> for this target: upstream's assert() (its only check of
# allocations and of the AES backend) becomes an error return of the API call, see nc_faest.c.
target_include_directories(nc_faest BEFORE PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/nc_compat)
# No HAVE_* feature macro is set here and no -maes / -mavx2 flag is used, but the build is NOT
# "portable only": on x86 (32 and 64 bit) upstream/compat.h defines HAVE_AESNI, HAVE_SSE2 and
# HAVE_AVX2 by itself when the compiler has the intrinsics headers, the AES-NI / AVX2 functions
# carry target attributes, and aes.c, owf.c and utils.c choose them at RUN time (cpu.h:
# __builtin_cpu_supports() on Linux and BSD, upstream's CPUID code on Windows and macOS and with
# -DWITHOUT_BUILTIN_CPU_SUPPORTS, which tools/release/zig-toolchain.cmake sets for linux-x86_64).
# On every other architecture, arm64 included, upstream has no accelerated AES at all (its only
# ARM code is a NEON capability flag that nothing uses): PRG and OWF then run upstream's
# bit-level generic AES, or Windows CNG (BCrypt) on Windows. With the generic AES FAEST is slower
# by orders of magnitude; see tools/release/README.md, "Toolchain notes", "FAEST without
# hardware AES". There is no HAVE_OPENSSL backend (removed, see README.md); Keccak is opt64 C.
# HAVE_ALIGNED_ALLOC: compat.h then maps faest_aligned_alloc()/faest_aligned_free() to
# aligned_alloc()/free(), which nc_faest_namespace.h redirects to the tracked heap of nc_faest.c.
target_compile_definitions(nc_faest PRIVATE FAEST_STATIC FAEST_EXPORT= HAVE_ALIGNED_ALLOC)
if(NC_CT_TESTING)
  # upstream's faest_declassify() (macros.h) -> VALGRIND_MAKE_MEM_DEFINED, i.e. NC_CT_DECLASSIFY.
  # Upstream declassifies only public-by-design values: the keygen restart flag (whether the two
  # top bits of the AES key are zero), the OWF input/output (= public key) and chall_3 (the
  # Fiat-Shamir challenge, which is part of the signature and drives grinding + BAVC opening).
  target_compile_definitions(nc_faest PRIVATE WITH_VALGRIND)
endif()
target_compile_options(nc_faest PRIVATE
  -Wno-psabi -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_faest_namespace.h)
if(MINGW)
  # nc_faest.c takes the address of the upstream API functions; without this GCC emits global
  # .refptr.<sym> stubs for them, which would show up un-prefixed in nm -g (as in src/hqc)
  set_source_files_properties(${CMAKE_CURRENT_SOURCE_DIR}/nc_faest.c PROPERTIES COMPILE_OPTIONS -mcmodel=small)
endif()

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_faest ${NC_ROOT_DIR}/tests/test_faest.c)
  target_link_libraries(test_faest PRIVATE nc_faest)
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND NOT APPLE)
    # Allocation-failure test: GNU ld redirects malloc/free of everything linked into the test
    # to the counting wrappers in test_faest.c. No hook exists in the library itself.
    target_link_options(test_faest PRIVATE -Wl,--wrap=malloc -Wl,--wrap=free)
    target_compile_definitions(test_faest PRIVATE NC_FAEST_TEST_WRAP_MALLOC)
  endif()
  # KAT files are opened by relative name from this working directory
  add_test(NAME faest COMMAND test_faest WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/faest)
  set_tests_properties(faest PROPERTIES TIMEOUT 1800)
endif()
