# libnewciphers - SLH-DSA (FIPS 205) via pq-code-package/slhdsa-c, portable C.
# slhdsa-c handles all 12 parameter sets through run-time parameter descriptors, so the
# upstream sources are compiled once; nc_slhdsa_api.c emits the per-set entry points.
set(NC_SLHDSA_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
set(NC_SLHDSA_NS ${CMAKE_CURRENT_SOURCE_DIR}/nc_slhdsa_namespace.h)

add_library(nc_slhdsa STATIC
    ${NC_SLHDSA_UP}/sha2_256.c
    ${NC_SLHDSA_UP}/sha2_512.c
    ${NC_SLHDSA_UP}/sha3_api.c
    ${NC_SLHDSA_UP}/sha3_f1600.c
    ${NC_SLHDSA_UP}/slh_dsa.c
    ${NC_SLHDSA_UP}/slh_prehash.c
    ${NC_SLHDSA_UP}/slh_sha2.c
    ${NC_SLHDSA_UP}/slh_shake.c
    ${CMAKE_CURRENT_SOURCE_DIR}/nc_slhdsa_api.c)
target_include_directories(nc_slhdsa PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_slhdsa PRIVATE ${NC_SLHDSA_UP})
# SLH_CONFIG_CUSTOM_ZEROIZE: slh_zeroize() is mapped to nc_memzero() by the namespace header
target_compile_definitions(nc_slhdsa PRIVATE SLH_CONFIG_CUSTOM_ZEROIZE)
target_compile_options(nc_slhdsa PRIVATE -include ${NC_SLHDSA_NS})
if(MINGW)
  # avoid global .refptr.<sym> stubs for extern data (nm prefix check)
  target_compile_options(nc_slhdsa PRIVATE -mcmodel=small)
endif()
target_link_libraries(nc_slhdsa PUBLIC nc_common)
# libnewciphers: the SHA-256 compression of slhdsa-c (upstream/sha2_256.c) uses the hardware
# compression of nc_hash (SHA-NI / ARMv8 SHA-256, chosen at run time, NC_HASH_HWACCEL) through
# the private entry point nc_hash_internal_sha256_hw_compress() of src/hash/nc_hash_internal.h.
# With -DNC_ONLY=slhdsa nc_hash is pulled in here, as src/kdf does.
if(NOT TARGET nc_hash)
  add_subdirectory(${NC_ROOT_DIR}/src/hash ${CMAKE_BINARY_DIR}/slhdsa-hash)
endif()
target_link_libraries(nc_slhdsa PUBLIC nc_hash)
target_include_directories(nc_slhdsa PRIVATE ${NC_ROOT_DIR}/src/hash)   # nc_hash_internal.h

# tests/ct/ct_check (defined in the root CMakeLists after all schemes) has slhdsa targets:
# link nc_slhdsa into it once the root directory has been processed.
# ct_check / ct_audit / test_all / ct_dudect link this library via NC_ALL_TEST_NEEDS (root CMakeLists).

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  add_executable(test_slhdsa ${NC_ROOT_DIR}/tests/test_slhdsa.c)
  target_link_libraries(test_slhdsa PRIVATE nc_slhdsa)
  # private headers: nc_hash_internal.h (which SHA-256 compression is selected), nc_cpu.h (the
  # test mask that selects the portable one), and the namespace header with upstream's
  # sha2_api.h (the differential test calls slhdsa-c's SHA-256 and its compression directly)
  target_include_directories(test_slhdsa PRIVATE ${NC_ROOT_DIR}/src/hash ${NC_ROOT_DIR}/src/common
                             ${CMAKE_CURRENT_SOURCE_DIR} ${NC_SLHDSA_UP})
  # ACVP vector files are opened by fixed basename from this working directory (no path arguments).
  # slhdsa: every test and vector on the SHA-256 compression the library selects (the hardware
  # one where the processor has it), then a differential test of hardware against portable.
  add_test(NAME slhdsa COMMAND test_slhdsa WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/slhdsa)
  # slhdsa_cpu_env: the same tests and vectors with NC_CPU_DISABLE=sha_ni,sha2 in the environment
  # of the process (the program sets it before its first call into the library): the portable
  # compression must be selected, and every vector must still pass.
  add_test(NAME slhdsa_cpu_env COMMAND test_slhdsa cpu-env WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/slhdsa)
  # slhdsa_bench: running times of keygen, sign and verify of the six SHA2 sets on both
  # compressions, for the record (fails only on a wrong result, never because of a time).
  add_test(NAME slhdsa_bench COMMAND test_slhdsa bench WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/slhdsa)
  set_tests_properties(slhdsa slhdsa_cpu_env slhdsa_bench PROPERTIES TIMEOUT 600)
  # Machine-code check (tools/ct/disasm_audit.py --absent): libnc_slhdsa.a contains no SHA-256
  # instruction, so the hardware compression slhdsa-c runs is the one in libnc_hash.a that
  # hash_hw_disasm audits. Registered exactly where hash_hw_disasm is (src/hash/CMakeLists.txt
  # publishes the command line as a global property), with the same Python and disassembler.
  get_property(_nc_disasm_cmd GLOBAL PROPERTY NC_HASH_DISASM_AUDIT_CMD)
  if(_nc_disasm_cmd)
    add_test(NAME slhdsa_hw_disasm
             COMMAND ${_nc_disasm_cmd} --absent nc_slhdsa_sha2_256_compress ${NC_HASH_OBJDUMP}
                     $<TARGET_FILE:nc_slhdsa>)
  endif()
endif()
