# libnewciphers - ML-KEM (FIPS 203) via mlkem-native v2.1.0, portable C backend only.
# One translation unit (nc_mlkem.c) builds ML-KEM-512/768/1024 as a monolithic
# multi-level build; all upstream symbols are static (see nc_mlkem_config.h).
set(NC_MLKEM_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream/mlkem)

add_library(nc_mlkem STATIC ${CMAKE_CURRENT_SOURCE_DIR}/nc_mlkem.c)
target_compile_definitions(nc_mlkem PRIVATE MLK_CONFIG_FILE="nc_mlkem_config.h")
target_include_directories(nc_mlkem PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_mlkem PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${NC_MLKEM_UP})
target_link_libraries(nc_mlkem PUBLIC nc_common)
# Optional pairwise consistency test in keypair / keypair_derand (FIPS 140-3 IG 10.3.A).
option(NC_MLKEM_KEYGEN_PCT "ML-KEM: run an encaps/decaps pairwise consistency test after key generation" OFF)
if(NC_MLKEM_KEYGEN_PCT)
  target_compile_definitions(nc_mlkem PRIVATE NC_MLKEM_KEYGEN_PCT)
endif()

# tests/ct/ct_check (defined in the root CMakeLists after all schemes) has mlkem targets:
# link nc_mlkem into it once the root directory has been processed.
# ct_check / ct_audit / test_all / ct_dudect link this library via NC_ALL_TEST_NEEDS (root CMakeLists).

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_mlkem ${NC_ROOT_DIR}/tests/test_mlkem.c)
  target_link_libraries(test_mlkem PRIVATE nc_mlkem)
  # ACVP vector files are opened by relative name from this working directory
  add_test(NAME mlkem COMMAND test_mlkem WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/mlkem)
endif()
