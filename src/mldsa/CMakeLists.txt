# libnewciphers - ML-DSA (FIPS 204) from pq-code-package mldsa-native v2.1.0, portable C only.
# One translation unit (nc_mldsa.c) builds ML-DSA-44/65/87; all upstream code is static.
add_library(nc_mldsa STATIC ${CMAKE_CURRENT_SOURCE_DIR}/nc_mldsa.c)
target_include_directories(nc_mldsa
    PUBLIC ${NC_ROOT_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/upstream)
target_link_libraries(nc_mldsa PUBLIC nc_common)
# Optional pairwise consistency test in keypair / keypair_internal (FIPS 140-3 IG 10.3.A).
option(NC_MLDSA_KEYGEN_PCT "ML-DSA: run a sign/verify pairwise consistency test after key generation" OFF)
if(NC_MLDSA_KEYGEN_PCT)
  target_compile_definitions(nc_mldsa PRIVATE NC_MLDSA_KEYGEN_PCT)
endif()
# NC_CT_TESTING (root option) is added globally; nc_mldsa_config.h then enables upstream's
# MLD_CONFIG_CT_TESTING_ENABLED hooks, routed to include/nc_ct.h.

if(NC_BUILD_TESTS)
  enable_testing()  # root calls it only after add_subdirectory()
  add_executable(test_mldsa ${NC_ROOT_DIR}/tests/test_mldsa.c)
  target_link_libraries(test_mldsa PRIVATE nc_mldsa)
  # ACVP vector files are opened by fixed basename from this working directory (no path arguments)
  add_test(NAME mldsa COMMAND test_mldsa WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mldsa)
endif()

# The root CMakeLists links ct_check only against the schemes in NC_ALL_TEST_NEEDS (defined after
# this directory is processed). Link nc_mldsa into ct_check, if that target exists, at the end of
# the top-level configure step (CMP0079 allows linking a target from another directory).
# ct_check / ct_audit / test_all / ct_dudect link this library via NC_ALL_TEST_NEEDS (root CMakeLists).
