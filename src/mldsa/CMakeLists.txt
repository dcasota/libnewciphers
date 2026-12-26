# libnewciphers - ML-DSA (FIPS 204) from pq-code-package mldsa-native v2.1.0.
# nc_mldsa.c builds ML-DSA-44/65/87 from the portable C (one translation unit, all upstream code
# static). With NC_MLDSA_NATIVE, nc_mldsa_native.c and nc_mldsa_native_asm.S add a second build of
# the same upstream code with upstream's x86-64 AVX2 / AArch64 Neon assembly; every operation
# chooses one of the two at run time by CPU features (nc_mldsa_internal.h). On other targets the
# two native files compile to empty objects.
option(NC_MLDSA_NATIVE "ML-DSA: mldsa-native's x86-64 AVX2 / AArch64 Neon assembly, chosen at run time (portable C stays the fallback)" ON)

add_library(nc_mldsa STATIC ${CMAKE_CURRENT_SOURCE_DIR}/nc_mldsa.c)
target_include_directories(nc_mldsa
    PUBLIC ${NC_ROOT_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/upstream ${NC_ROOT_DIR}/src/common)
target_link_libraries(nc_mldsa PUBLIC nc_common)
if(NC_MLDSA_NATIVE)
  if(NC_ASM_ENABLED)
    target_sources(nc_mldsa PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/nc_mldsa_native.c
                                    ${CMAKE_CURRENT_SOURCE_DIR}/nc_mldsa_native_asm.S)
    target_compile_definitions(nc_mldsa PRIVATE NC_MLDSA_NATIVE)
  else()
    message(STATUS "nc_mldsa: NC_MLDSA_NATIVE needs GCC or clang (assembly); portable C only")
  endif()
endif()
# Optional pairwise consistency test in keypair / keypair_internal (FIPS 140-3 IG 10.3.A).
option(NC_MLDSA_KEYGEN_PCT "ML-DSA: run a sign/verify pairwise consistency test after key generation" OFF)
if(NC_MLDSA_KEYGEN_PCT)
  target_compile_definitions(nc_mldsa PRIVATE NC_MLDSA_KEYGEN_PCT)
endif()
# NC_CT_TESTING (root option) is added globally; nc_mldsa_config.h then enables upstream's
# MLD_CONFIG_CT_TESTING_ENABLED hooks, routed to include/nc_ct.h.

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  # The test program uses the private header nc_mldsa_internal.h (which build runs) and the CPU
  # feature mask of nc_common (src/common/nc_cpu.h): it runs every vector on the automatic
  # selection and again on the portable build, and compares the outputs of the two.
  add_executable(test_mldsa ${NC_ROOT_DIR}/tests/test_mldsa.c)
  target_link_libraries(test_mldsa PRIVATE nc_mldsa)
  target_include_directories(test_mldsa PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
  if(NC_MLDSA_NATIVE AND NC_ASM_ENABLED)
    # on x86-64 and AArch64 the test then fails if the native build is missing from the library
    target_compile_definitions(test_mldsa PRIVATE NC_MLDSA_TEST_EXPECT_NATIVE)
  endif()
  # ACVP vector files are opened by fixed basename from this working directory (no path arguments)
  add_test(NAME mldsa COMMAND test_mldsa WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mldsa)
  # The same program with NC_CPU_DISABLE=avx2,asimd in the environment of the process (set by the
  # program itself before its first call into the library): the automatic selection must then be
  # the portable build, and every vector must still pass.
  add_test(NAME mldsa_cpu_env COMMAND test_mldsa cpu-env WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mldsa)
  # The signing mask y = z - c*s1, recovered from signatures (tests/test_mldsa_mask.c): masks of
  # different messages and of different rnd share no polynomial, and no mask polynomial has
  # repeated or zero coefficients beyond chance. SampleInBall needs SHAKE256 from nc_hash
  # (with -DNC_ONLY=mldsa pulled in here, as src/slhdsa does).
  if(NOT TARGET nc_hash)
    add_subdirectory(${NC_ROOT_DIR}/src/hash ${CMAKE_BINARY_DIR}/mldsa-hash)
  endif()
  add_executable(test_mldsa_mask ${NC_ROOT_DIR}/tests/test_mldsa_mask.c)
  target_link_libraries(test_mldsa_mask PRIVATE nc_mldsa nc_hash)
  target_include_directories(test_mldsa_mask PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
  add_test(NAME mldsa_mask COMMAND test_mldsa_mask)
  # Key generation, signing and verification on a thread with a small, fixed stack, with the
  # measured peak of each operation in the log (tests/test_mldsa_stack.c). Exit code 77: no
  # threads with a chosen stack size on this platform.
  add_executable(test_mldsa_stack ${NC_ROOT_DIR}/tests/test_mldsa_stack.c)
  target_link_libraries(test_mldsa_stack PRIVATE nc_mldsa)
  target_include_directories(test_mldsa_stack PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
  if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(test_mldsa_stack PRIVATE Threads::Threads)
  endif()
  add_test(NAME mldsa_stack COMMAND test_mldsa_stack)
  set_tests_properties(mldsa_stack PROPERTIES SKIP_RETURN_CODE 77)
  # Running times of key generation, signing and verification on the native and the portable
  # build, with the processor name, for the log (tests/bench_mldsa.c). It fails only if an
  # operation fails, never because of a time.
  add_executable(bench_mldsa ${NC_ROOT_DIR}/tests/bench_mldsa.c)
  target_link_libraries(bench_mldsa PRIVATE nc_mldsa)
  target_include_directories(bench_mldsa PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
  if(WIN32)
    target_link_libraries(bench_mldsa PRIVATE advapi32)   # RegGetValueA: the processor name
  endif()
  add_test(NAME mldsa_bench COMMAND bench_mldsa)
  # Windows x86-64: the SysV assembly is called from Microsoft-x64 code through sysv_abi
  # prototypes; the test checks that every callee-saved register of the Microsoft convention
  # (rbx, rbp, rdi, rsi, r12-r15, xmm6-xmm15) survives each public function, on both builds,
  # with a negative control (tests/test_mldsa_win64_abi.c; the register helper and the negative
  # control are those of the ML-KEM test, tests/test_mlkem_winabi.S).
  if(WIN32 AND NC_MLDSA_NATIVE AND NC_ASM_ENABLED AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86_64)$")
    add_executable(test_mldsa_win64_abi ${NC_ROOT_DIR}/tests/test_mldsa_win64_abi.c
                                        ${NC_ROOT_DIR}/tests/test_mlkem_winabi.S)
    target_link_libraries(test_mldsa_win64_abi PRIVATE nc_mldsa)
    target_include_directories(test_mldsa_win64_abi PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
    add_test(NAME mldsa_win64_abi COMMAND test_mldsa_win64_abi)
  endif()
  # The assembly in the library must be byte-identical to the machine code that upstream's
  # HOL Light proofs are about: upstream's scripts/check-binary with the hashes of
  # proofs/hol_light/bind.yml (tests/mldsa_asm_check.py also requires that every routine was
  # found). It reads ELF files only, hence Linux; it needs Python 3 and readelf (PyYAML, which
  # check-binary uses, is replaced by a strict parser of bind.yml where it is missing).
  if(NC_MLDSA_NATIVE AND NC_ASM_ENABLED AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(Python3 COMPONENTS Interpreter)
    find_program(NC_MLDSA_READELF NAMES readelf llvm-readelf)
    if(Python3_Interpreter_FOUND AND NC_MLDSA_READELF)
      add_test(NAME mldsa_asm_proved
               COMMAND ${Python3_EXECUTABLE} -I ${NC_ROOT_DIR}/tests/mldsa_asm_check.py
                       ${CMAKE_CURRENT_SOURCE_DIR}/upstream/scripts/check-binary $<TARGET_FILE:nc_mldsa>)
    else()
      message(STATUS "nc_mldsa: test mldsa_asm_proved not registered (needs Python 3 and readelf)")
    endif()
  endif()
endif()

# The root CMakeLists links ct_check only against the schemes in NC_ALL_TEST_NEEDS (defined after
# this directory is processed). Link nc_mldsa into ct_check, if that target exists, at the end of
# the top-level configure step (CMP0079 allows linking a target from another directory).
# ct_check / ct_audit / test_all / ct_dudect link this library via NC_ALL_TEST_NEEDS (root CMakeLists).
