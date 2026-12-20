# libnewciphers - ML-KEM (FIPS 203) via mlkem-native v2.1.0.
# nc_mlkem.c builds ML-KEM-512/768/1024 as a monolithic multi-level build of upstream's portable
# C code; all upstream symbols are static (see nc_mlkem_config.h). With the native backend
# (option NC_MLKEM_NATIVE, below) nc_mlkem_native.c and nc_mlkem_native_asm.S build the same
# source a second time with upstream's x86_64 AVX2 / AArch64 assembly, and each public function
# chooses one of the two builds at run time (nc_mlkem_internal.h, README.md "Native backends").
set(NC_MLKEM_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream/mlkem)

add_library(nc_mlkem STATIC ${CMAKE_CURRENT_SOURCE_DIR}/nc_mlkem.c)
target_compile_definitions(nc_mlkem PRIVATE MLK_CONFIG_FILE="nc_mlkem_config.h")
target_include_directories(nc_mlkem PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_mlkem PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_MLKEM_UP}
                                            ${NC_ROOT_DIR}/src/common)   # nc_cpu.h
target_link_libraries(nc_mlkem PUBLIC nc_common)
# Optional pairwise consistency test in keypair / keypair_derand (FIPS 140-3 IG 10.3.A).
option(NC_MLKEM_KEYGEN_PCT "ML-KEM: run an encaps/decaps pairwise consistency test after key generation" OFF)
if(NC_MLKEM_KEYGEN_PCT)
  target_compile_definitions(nc_mlkem PRIVATE NC_MLKEM_KEYGEN_PCT)
endif()

# Native backend: upstream's assembly for x86_64 (AVX2, BMI2, POPCNT) and AArch64 (Neon),
# selected per operation by run-time CPU detection (src/common/nc_cpu.h); the portable build stays
# the fallback and is what runs on every other processor. ON by default under the rule of
# docs/CONVENTIONS.md for accelerated paths. The two sources are added wherever CMake can
# assemble .S files (NC_ASM_ENABLED, root CMakeLists.txt: GCC and clang); nc_mlkem_internal.h
# then decides from the compilation target whether they contain anything (x86_64 and
# little-endian AArch64 do, every other target gets empty objects and the portable build only).
option(NC_MLKEM_NATIVE "ML-KEM: x86_64 AVX2 / AArch64 Neon assembly from mlkem-native, chosen at run time" ON)
if(NC_MLKEM_NATIVE AND NC_ASM_ENABLED)
  target_sources(nc_mlkem PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/nc_mlkem_native.c
                                  ${CMAKE_CURRENT_SOURCE_DIR}/nc_mlkem_native_asm.S)
  target_compile_definitions(nc_mlkem PRIVATE NC_MLKEM_NATIVE_ALLOWED)
elseif(NC_MLKEM_NATIVE)
  message(STATUS "nc_mlkem: no assembler for this compiler (${CMAKE_C_COMPILER_ID}): portable code only")
endif()

# ct_check / ct_audit / test_all / ct_dudect link this library via NC_ALL_TEST_NEEDS (root CMakeLists).

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_mlkem ${NC_ROOT_DIR}/tests/test_mlkem.c)
  target_link_libraries(test_mlkem PRIVATE nc_mlkem)
  # nc_mlkem_internal.h and nc_cpu.h (private): the test runs every vector on both builds
  target_include_directories(test_mlkem PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_ROOT_DIR}/src/common)
  if(NC_MLKEM_NATIVE AND NC_ASM_ENABLED)
    # the test compares the kernels' machine code with the proved bytes, so it names them
    target_compile_definitions(test_mlkem PRIVATE NC_MLKEM_NATIVE_ALLOWED)
  endif()
  if(WIN32 AND NC_ASM_ENABLED)
    # windows-x86_64: calls every public function under the Microsoft x64 convention and checks
    # the callee-saved registers (the file is empty for any other target)
    target_sources(test_mlkem PRIVATE ${NC_ROOT_DIR}/tests/test_mlkem_winabi.S)
  endif()
  # ACVP vector files are opened by relative name from this working directory
  add_test(NAME mlkem COMMAND test_mlkem WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mlkem)
  # The same program with NC_CPU_DISABLE=avx2,asimd in the environment of the process (the
  # program sets it before its first call into the library): the variable must select the
  # portable build, and every vector must still pass.
  add_test(NAME mlkem_cpu_env COMMAND test_mlkem cpu-env WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mlkem)
  # Running times of keygen / encaps / decaps on both builds, for the record (prints a table; it
  # fails only if an operation fails, never because of a time).
  add_test(NAME mlkem_bench COMMAND test_mlkem bench WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mlkem)
endif()
