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
target_include_directories(nc_slhdsa PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_include_directories(nc_slhdsa PRIVATE ${NC_SLHDSA_UP})
# SLH_CONFIG_CUSTOM_ZEROIZE: slh_zeroize() is mapped to nc_memzero() by the namespace header
target_compile_definitions(nc_slhdsa PRIVATE SLH_CONFIG_CUSTOM_ZEROIZE)
target_compile_options(nc_slhdsa PRIVATE -include ${NC_SLHDSA_NS})
if(MINGW)
  # avoid global .refptr.<sym> stubs for extern data (nm prefix check)
  target_compile_options(nc_slhdsa PRIVATE -mcmodel=small)
endif()
target_link_libraries(nc_slhdsa PUBLIC nc_common)

# tests/ct/ct_check (defined in the root CMakeLists after all schemes) has slhdsa targets:
# link nc_slhdsa into it once the root directory has been processed.
# ct_check / ct_audit / test_all / ct_dudect link this library via NC_ALL_TEST_NEEDS (root CMakeLists).

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  add_executable(test_slhdsa ${CMAKE_SOURCE_DIR}/tests/test_slhdsa.c)
  target_link_libraries(test_slhdsa PRIVATE nc_slhdsa)
  # ACVP vector files are opened by fixed basename from this working directory (no path arguments)
  add_test(NAME slhdsa COMMAND test_slhdsa WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/slhdsa)
  set_tests_properties(slhdsa PROPERTIES TIMEOUT 600)
endif()
